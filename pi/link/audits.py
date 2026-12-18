"""NAS audits: USB whitelist, network, integrity, malware.

D4: integrity audit compares all manifest files + extra section.
D5: rkhunter timeout=fault, scoped tests <25s, root_listeners implemented, USB block-dev check.
"""
import os
import json
import hashlib
import subprocess
import time
import glob
import pwd
from pathlib import Path

USB_WHITELIST_PATH = "/etc/nas/usb-whitelist.json"
MANIFEST_PATH = "/etc/nas/manifest.json"

ALLOWED_IFACES = {"lo", "eth0", "wlan0", "tailscale0"}

def _owner() -> str:
    """Login user whose crontab and authorized_keys are tracked (upload_owner in link.conf)."""
    try:
        with open(os.environ.get("NAS_LINK_CONF", "/etc/nas/link.conf")) as f:
            return json.load(f).get("upload_owner", "nas")
    except (OSError, json.JSONDecodeError):
        return "nas"


# Block devices allowed at boot
ALLOWED_BLOCK_PREFIXES = ("mmcblk0", "sda", "dm-", "loop", "zram", "ram")


def _read(p: str) -> str:
    try:
        return Path(p).read_text().strip()
    except OSError:
        return ""


def sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _stat_mode_owner(p):
    st = os.stat(p)
    return {"mode": oct(st.st_mode & 0o7777), "owner": st.st_uid, "group": st.st_gid}


# ===================================================================
# USB
# ===================================================================
def _usb_devices():
    devs = []
    base = Path("/sys/bus/usb/devices")
    if not base.is_dir():
        return devs
    for d in base.iterdir():
        vp = d / "idVendor"
        pp = d / "idProduct"
        if not (vp.is_file() and pp.is_file()):
            continue
        vid = _read(str(vp)).strip()
        pid = _read(str(pp)).strip()
        if not vid or not pid:
            continue
        serial = _read(str(d / "serial")).strip() or None
        port = _read(str(d / "devpath")).strip() or None
        devs.append({"vid": vid, "pid": pid, "serial": serial, "port": port, "dev": d.name})
    return devs


def load_usb_whitelist(path=USB_WHITELIST_PATH) -> list:
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _whitelist_matches(entry, dev) -> bool:
    if entry.get("vid", "").lower() != dev["vid"].lower():
        return False
    if entry.get("pid", "").lower() != dev["pid"].lower():
        return False
    if entry.get("serial") is not None and entry["serial"] != dev["serial"]:
        return False
    if entry.get("port") is not None and entry["port"] != dev["port"]:
        return False
    return True


def _block_dev_audit():
    """D5: check for unexpected block devices."""
    violations = []
    base = Path("/sys/block")
    if not base.is_dir():
        return violations
    for d in base.iterdir():
        name = d.name
        if any(name.startswith(p) for p in ALLOWED_BLOCK_PREFIXES):
            continue
        violations.append(f"unexpected block device: {name}")
    return violations


def usb_audit(path=USB_WHITELIST_PATH) -> list:
    violations = []
    wl = load_usb_whitelist(path)
    for dev in _usb_devices():
        if any(_whitelist_matches(e, dev) for e in wl):
            continue
        violations.append(
            f"USB {dev['vid']}:{dev['pid']} serial={dev['serial']} port={dev['port']} ({dev['dev']})"
        )
    # D5: block device check
    violations.extend(_block_dev_audit())
    return violations


# ===================================================================
# Network
# ===================================================================
def _network_interfaces():
    ifaces = set()
    for n in Path("/sys/class/net").iterdir():
        if n.is_dir():
            ifaces.add(n.name)
    return ifaces


def network_audit() -> list:
    violations = []
    for iface in _network_interfaces():
        if iface not in ALLOWED_IFACES:
            violations.append(f"unknown interface {iface}")
    out = _read("/proc/net/route").splitlines()
    for line in out[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "00000000":
            iface = parts[0]
            if iface not in ALLOWED_IFACES:
                violations.append(f"default route via unknown interface {iface}")
    return violations


# ===================================================================
# Integrity (D4)
# ===================================================================
_MANIFEST_FILES = [
    "/etc/fstab",
    "/boot/firmware/config.txt",
    "/boot/firmware/cmdline.txt",
]

_MANIFEST_GLOBS = [
    "/opt/nas/*.py",
    "/opt/nas/templates/*",
    "/opt/nas-link/*",
    "/etc/systemd/system/nas*.service",
    "/etc/systemd/system/nas*.timer",
    "/etc/systemd/system/rfkill-block-bt.service",
    "/etc/ssh/sshd_config.d/*",
    "/etc/sudoers",
    "/etc/sudoers.d/*",
]

_MANIFEST_SECRET_PATHS = [
    "/etc/nas.env",
    "/etc/nas/pair.key",
]


def _expand_globs(glob_list):
    """Re-expand all manifest globs to get the current file set."""
    result = set()
    for g in glob_list:
        for p in sorted(glob.glob(g)):
            if os.path.isfile(p):
                result.add(p)
    return result


def _diff_files(manifest_files, actual_files):
    """Compare manifest files with actual files. Detect new, missing, changed."""
    changed = []
    actual_set = set(actual_files)
    manifest_set = set(manifest_files.keys())
    # missing files
    for p in sorted(manifest_set - actual_set):
        changed.append(f"missing {p}")
    # changed files
    for p in sorted(manifest_set & actual_set):
        if sha256_file(p) != manifest_files[p]:
            changed.append(f"changed {p}")
    # new files
    for p in sorted(actual_set - manifest_set):
        changed.append(f"new file {p}")
    return changed


def _diff_extra(manifest_extra, current_extra):
    """Compare every extra item."""
    changes = []
    # enabled units
    if set(manifest_extra.get("enabled_units", [])) != set(current_extra.get("enabled_units", [])):
        removed = set(manifest_extra.get("enabled_units", [])) - set(current_extra.get("enabled_units", []))
        added = set(current_extra.get("enabled_units", [])) - set(manifest_extra.get("enabled_units", []))
        if removed:
            changes.append(f"disabled units: {', '.join(sorted(removed)[:5])}")
        if added:
            changes.append(f"newly enabled units: {', '.join(sorted(added)[:5])}")
    # root crontab
    if manifest_extra.get("root_crontab", "") != current_extra.get("root_crontab", ""):
        changes.append("root crontab changed")
    # owner crontab
    if manifest_extra.get("owner_crontab", "") != current_extra.get("owner_crontab", ""):
        changes.append("owner crontab changed")
    # SUID/SGID: compare known list + cheap check for new in standard dirs
    manifest_suid = set(manifest_extra.get("suid_sgid", []))
    current_suid = set(current_extra.get("suid_sgid", []))
    new_suid = current_suid - manifest_suid
    if new_suid:
        changes.append(f"new SUID/SGID files: {', '.join(sorted(new_suid)[:5])}")
    missing_suid = manifest_suid - current_suid
    if missing_suid:
        changes.append(f"SUID/SGID removed: {', '.join(sorted(missing_suid)[:5])}")
    # authorized_keys
    for user in set(list(manifest_extra.get("authorized_keys", {}).keys()) +
                    list(current_extra.get("authorized_keys", {}).keys())):
        mh = manifest_extra.get("authorized_keys", {}).get(user)
        ch = current_extra.get("authorized_keys", {}).get(user)
        if mh != ch:
            changes.append(f"authorized_keys changed for {user}")
    # shadow
    ms = manifest_extra.get("shadow", {})
    cs = current_extra.get("shadow", {})
    if ms != cs:
        changes.append(f"shadow mtime/mode changed: {cs} != {ms}")
    # passwd/group users
    mp = set(manifest_extra.get("passwd_users", []))
    cp = set(current_extra.get("passwd_users", []))
    if mp != cp:
        added_u = cp - mp
        if added_u:
            changes.append(f"new users: {', '.join(sorted(added_u)[:5])}")
        removed_u = mp - cp
        if removed_u:
            changes.append(f"removed users: {', '.join(sorted(removed_u)[:5])}")
    # sudoers files
    msd = set(manifest_extra.get("sudoers_hashes", {}))
    csd = set(current_extra.get("sudoers_hashes", {}))
    for p in sorted(msd | csd):
        mh = manifest_extra.get("sudoers_hashes", {}).get(p)
        ch = current_extra.get("sudoers_hashes", {}).get(p)
        if p not in msd:
            changes.append(f"new sudoers file: {p}")
        elif p not in csd:
            changes.append(f"missing sudoers file: {p}")
        elif mh != ch:
            changes.append(f"changed sudoers file: {p}")
    return changes


def _collect_extra():
    """Collect current extra state for comparison."""
    extra = {}
    # enabled units
    r = subprocess.run(["systemctl", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager"],
                       capture_output=True, text=True, timeout=10)
    extra["enabled_units"] = sorted(r.stdout.splitlines())
    # root crontab
    r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
    extra["root_crontab"] = r.stdout if r.returncode == 0 else ""
    # owner crontab
    r = subprocess.run(["crontab", "-u", _owner(), "-l"], capture_output=True, text=True, timeout=5)
    extra["owner_crontab"] = r.stdout if r.returncode == 0 else ""
    # SUID/SGID: cheap check — stat known + find in standard dirs only
    suid = []
    for d in ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"]:
        if os.path.isdir(d):
            try:
                for fn in os.listdir(d):
                    p = os.path.join(d, fn)
                    try:
                        st = os.stat(p, follow_symlinks=False)
                        if st.st_mode & 0o6000:
                            suid.append(p)
                    except OSError:
                        pass
            except OSError:
                pass
    extra["suid_sgid"] = sorted(suid)
    # authorized_keys
    extra["authorized_keys"] = {}
    for u in ["root", _owner()]:
        ak = f"/home/{u}/.ssh/authorized_keys" if u != "root" else "/root/.ssh/authorized_keys"
        if os.path.isfile(ak):
            extra["authorized_keys"][u] = sha256_file(ak)
    # shadow
    st = os.stat("/etc/shadow")
    extra["shadow"] = {"mtime": st.st_mtime, "mode": oct(st.st_mode & 0o7777)}
    # passwd users
    users = []
    try:
        for line in open("/etc/passwd"):
            users.append(line.split(":")[0])
    except OSError:
        pass
    extra["passwd_users"] = sorted(users)
    # sudoers hashes
    sudoers = {}
    for p in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        if os.path.isfile(p):
            sudoers[p] = sha256_file(p)
    extra["sudoers_hashes"] = sudoers
    return extra


def build_manifest() -> dict:
    m = {"files": {}, "secrets": {}, "extra": {}}
    for p in _MANIFEST_FILES:
        if os.path.isfile(p):
            m["files"][p] = sha256_file(p)
    for g in _MANIFEST_GLOBS:
        for p in sorted(glob.glob(g)):
            if os.path.isfile(p):
                m["files"][p] = sha256_file(p)
    for p in _MANIFEST_SECRET_PATHS:
        if os.path.exists(p):
            m["secrets"][p] = _stat_mode_owner(p)
    m["extra"] = _collect_extra()
    # full SUID/SGID scan for baseline (not at boot)
    r = subprocess.run(["find", "/usr", "/bin", "/sbin", "/lib", "-type", "f", "-perm", "/6000"],
                       capture_output=True, text=True, timeout=30)
    m["extra"]["suid_sgid_full"] = sorted(r.stdout.splitlines())
    return m


def integrity_audit(path=MANIFEST_PATH) -> list:
    try:
        with open(path) as f:
            manifest = json.load(f)
    except (OSError, json.JSONDecodeError):
        return ["manifest missing/unreadable"]
    violations = []
    # D4: re-expand globs and compare
    actual_files = _expand_globs(_MANIFEST_GLOBS)
    for p in _MANIFEST_FILES:
        if os.path.isfile(p):
            actual_files.add(p)
    violations.extend(_diff_files(manifest.get("files", {}), actual_files))
    # secrets: mode/owner only
    for p, expected in manifest.get("secrets", {}).items():
        if os.path.exists(p):
            cur = _stat_mode_owner(p)
            if cur != expected:
                violations.append(f"secret {p} mode/owner changed: {cur} != {expected}")
    # D4: compare extra section (at boot: cheap SUID only, not full)
    current_extra = _collect_extra()
    manifest_extra = dict(manifest.get("extra", {}))
    # don't replace suid_sgid with suid_sgid_full at boot — compare cheap vs cheap
    manifest_extra.pop("suid_sgid_full", None)
    violations.extend(_diff_extra(manifest_extra, current_extra))
    return violations


# ===================================================================
# Malware (D5)
# ===================================================================
def _find_executables_in(dirs):
    hits = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for root, _, files in os.walk(d):
            for fn in files:
                p = os.path.join(root, fn)
                if os.access(p, os.X_OK):
                    hits.append(p)
    return hits


def _root_listeners():
    """D5: find listening sockets owned by root whose executable is suspicious."""
    violations = []
    try:
        r = subprocess.run(["ss", "-tulpnH"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return violations
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        # extract process name and pid
        users_part = " ".join(parts[5:])
        if "((" not in users_part:
            continue
        # parse: users:(("name",pid=123,fd=45))
        try:
            import re
            m = re.search(r'\(\("([^"]+)",pid=(\d+)', users_part)
            if not m:
                continue
            proc_name = m.group(1)
            pid = int(m.group(2))
        except (ValueError, IndexError):
            continue
        # check if process exe is in a temp dir
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            if exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
                violations.append(f"root listener {proc_name} (pid {pid}) exe in temp dir: {exe}")
        except OSError:
            pass
    return violations


# D5: rkhunter test groups for fast scan
RKHUNTER_TESTS = "rootkits,trojans,additional_roots,additional_tools,commontrojans,commonrkhunters"


def malware_audit(timeout=20, rkhunter_cmd=None, skip_rkhunter=False):
    """D5: at boot skip rkhunter (slow on Pi with 1TB HDD); only fast checks.
    Full rkhunter scan runs in nas-audit --full via malware_audit_full()."""
    result = {"rkhunter": "", "rkhunter_rc": 0, "executables": [], "root_listeners": []}
    if not skip_rkhunter:
        rk_bin = rkhunter_cmd or "/usr/bin/rkhunter"
        if os.path.exists(rk_bin):
            try:
                r = subprocess.run(
                    [rk_bin, "--check", "--sk", "--rwo",
                     "--enable", "known_rkts,loaded_modules,hidden_ports",
                     "--disable", "all"],
                    capture_output=True, text=True, timeout=timeout)
                result["rkhunter"] = r.stdout.strip()
                result["rkhunter_rc"] = r.returncode
            except subprocess.TimeoutExpired:
                result["rkhunter"] = "TIMEOUT"
                result["rkhunter_rc"] = -1
            except OSError:
                result["rkhunter"] = "rkhunter error"
                result["rkhunter_rc"] = -1
    result["executables"] = _find_executables_in(["/tmp", "/var/tmp", "/dev/shm"])
    result["root_listeners"] = _root_listeners()
    return result


def malware_audit_full(rkhunter_cmd=None):
    """Full malware audit for nas-audit — includes rkhunter."""
    return malware_audit(timeout=120, rkhunter_cmd=rkhunter_cmd)


def malware_violations(audit_result: dict) -> list:
    v = []
    rk = audit_result.get("rkhunter", "")
    rc = audit_result.get("rkhunter_rc", 0)
    # D5: timeout or error = fault, not clean
    if rk == "TIMEOUT":
        v.append("rkhunter timeout")
    elif rk == "rkhunter error":
        v.append("rkhunter execution error")
    elif rk:
        v.append(f"rkhunter: {rk}")
    for e in audit_result.get("executables", []):
        v.append(f"executable in temp dir: {e}")
    for rl in audit_result.get("root_listeners", []):
        v.append(f"suspicious root listener: {rl}")
    return v


def run_all_audits() -> dict:
    """Boot-time audit — fast, skips rkhunter (runs in nas-audit --full)."""
    return {
        "usb": usb_audit(),
        "net": network_audit(),
        "fs": integrity_audit(),
        "mal": malware_violations(malware_audit(skip_rkhunter=True)),
    }


if __name__ == "__main__":
    import sys
    if "--build-manifest" in sys.argv:
        m = build_manifest()
        json.dump(m, open(MANIFEST_PATH, "w"), indent=2)
        os.chmod(MANIFEST_PATH, 0o600)
        print(f"manifest: {len(m['files'])} files, {len(m['extra'])} extra items")
    elif "--full" in sys.argv:
        r = run_all_audits()
        r["mal_full"] = malware_violations(malware_audit_full())
        for k, v in r.items():
            print(f"{k}: {'CLEAN' if not v else v}")
    else:
        r = run_all_audits()
        for k, v in r.items():
            print(f"{k}: {'CLEAN' if not v else v}")
