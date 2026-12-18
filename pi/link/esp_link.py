#!/usr/bin/env python3
"""NAS ESP link daemon: state machine, unlock, audits, start, lockdown, telemetry.

B3: adopt-on-restart, telemetry thread, lock timing, integrity audit.
B4 E1: real poweroff (simulate_poweroff flag for tests only).
B4 E2: second HALT when already locked — still send HALTED + poweroff.
B4 E3: interruptible MAINT drain — abrupt HALT pre-empts.
B4 E4: pair key retry, thread restart on crash.
"""
import os
import sys
import json
import time
import queue
import ctypes
import logging
import traceback
import threading
import subprocess

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import proto
import audits

CONFIG_PATH = "/etc/nas/link.conf"
STATE_DIR = "/var/lib/nas-link"
RUN_DIR = "/run/nas-link"
HALT_POWEROFF_FLAG = "/run/nas-link/simulated-poweroff"

log = logging.getLogger("nas-link")


def load_config(path=CONFIG_PATH):
    with open(path) as f:
        return json.load(f)


# ---------------- state ----------------
_lock = threading.Lock()
_lock_lock = threading.Lock()
_locked = False
_abrupt_requested = threading.Event()   # E3: set by serial thread on abrupt HALT
_abrupt_en = None                        # E3: nonce of the abrupt HALT
_esp_status = {
    "state": "", "sensors": "", "relays": "", "power_source": "",
    "vac": 0, "vbat": 0, "battery_pct": 0, "charging": False,
    "armed": False, "panic_latched": False, "panic_reason": "",
    "uptime": 0, "fw_version": "", "boot_id": "", "seq": 0, "ts": 0.0,
}

_state = {
    "stage": "BOOT",
    "last_ping_ts": 0.0,
    "bad_frames": 0,
    "disk_open": False,
    "fault": None,
    "draining": False,
}

_unlock_q = queue.Queue()
_halt_q = queue.Queue()
_serial_fd = None


def set_stage(s):
    with _lock:
        old = _state["stage"]
        _state["stage"] = s
    if old != s:
        log.info("stage %s -> %s", old, s)


def get_stage():
    with _lock:
        return _state["fault"] or _state["stage"]


def _disk_open():
    with _lock:
        return _state["disk_open"]


def _set_disk_open(v):
    with _lock:
        _state["disk_open"] = v


def _is_locked():
    with _lock:
        return _locked


def _set_locked():
    global _locked
    with _lock:
        _locked = True


def _read(p):
    try:
        with open(p) as f:
            return f.read().strip()
    except OSError:
        return ""


_pairkey_cache = None

def _load_pairkey():
    global _pairkey_cache
    if config.get("pair_key_hex"):
        return bytes.fromhex(config["pair_key_hex"])
    raw = _read(config.get("pair_key", "/etc/nas/pair.key"))
    if not raw:
        raise ValueError("pair key file is empty or missing")
    key = bytes.fromhex(raw)
    if len(key) != 32:
        raise ValueError(f"pair key is {len(key)} bytes, expected 32")
    _pairkey_cache = key
    return key


# ---------------- telemetry (D2) ----------------
_telemetry = {
    "lan_ip": "", "ts_ip": "", "disk_used": 0, "disk_total": 0,
    "cpu": 0, "ram": 0, "temp": 0, "up_kbps": 0, "down_kbps": 0,
}
_telemetry_lock = threading.Lock()
_cpu_prev = {"ts": 0.0, "idle": 0, "total": 0}
_ts_cache = {"ts": 0.0, "ip": "", "fail_ts": 0.0}


def _refresh_lan_ip():
    for line in _read("/proc/net/route").splitlines()[1:]:
        p = line.split()
        if len(p) >= 2 and p[1] == "00000000":
            r = subprocess.run(["ip", "-4", "addr", "show", p[0]],
                               capture_output=True, text=True, timeout=2)
            for l in r.stdout.splitlines():
                if "inet " in l:
                    return l.split("inet ")[1].split("/")[0].strip()
    return ""


def _refresh_tailscale():
    now = time.monotonic()
    if now - _ts_cache.get("fail_ts", 0) < 30.0 and not _ts_cache["ip"]:
        return ""
    if now - _ts_cache["ts"] < 30.0:
        return _ts_cache["ip"]
    _ts_cache["ts"] = now
    try:
        r = subprocess.run(["tailscale", "ip", "-4"],
                           capture_output=True, text=True, timeout=3)
        ip = r.stdout.strip()
        _ts_cache["ip"] = ip
        if not ip:
            _ts_cache["fail_ts"] = now
        return ip
    except (subprocess.TimeoutExpired, OSError):
        _ts_cache["fail_ts"] = now
        return ""


def _refresh_disk():
    try:
        st = os.statvfs(config.get("mountpoint", "/mnt/storage"))
    except OSError:
        return
    total = st.f_blocks * st.f_frsize
    used = total - st.f_bavail * st.f_frsize
    with _telemetry_lock:
        _telemetry["disk_total"] = int(total / 2**30)
        _telemetry["disk_used"] = int(used / 2**30)


def _refresh_cpu():
    try:
        parts = _read("/proc/stat").splitlines()[0].split()
        idle = int(parts[4]); total = sum(int(x) for x in parts[1:])
        now = time.monotonic()
        if _cpu_prev["ts"] > 0:
            dt = now - _cpu_prev["ts"]
            didle = idle - _cpu_prev["idle"]
            dtotal = total - _cpu_prev["total"]
            cpu = int((1 - didle / dtotal) * 100) if dtotal > 0 else 0
        else:
            cpu = 0
        _cpu_prev.update(ts=now, idle=idle, total=total)
        with _telemetry_lock:
            _telemetry["cpu"] = cpu
    except (OSError, ValueError, IndexError):
        pass


def _refresh_ram():
    m = {}
    try:
        for line in open("/proc/meminfo"):
            p = line.split()
            if len(p) >= 2:
                m[p[0].rstrip(":")] = int(p[1])
    except OSError:
        return
    t = m.get("MemTotal", 0); a = m.get("MemAvailable", 0)
    with _telemetry_lock:
        _telemetry["ram"] = int((t - a) / t * 100) if t else 0


def _refresh_temp():
    t = _read("/sys/class/thermal/thermal_zone0/temp")
    with _telemetry_lock:
        _telemetry["temp"] = int(t) // 1000 if t else 0


def _refresh_transfer():
    try:
        d = json.loads(_read("/run/nas/transfer.json"))
        with _telemetry_lock:
            _telemetry["up_kbps"] = int(d.get("up_bps", 0) or 0) // 1024
            _telemetry["down_kbps"] = int(d.get("down_bps", 0) or 0) // 1024
    except (json.JSONDecodeError, OSError):
        pass


def telemetry_loop():
    """E4: wrapped in try/except for crash recovery."""
    counters = {"lan": 0, "ts": 0, "disk": 0, "fast": 0}
    while True:
        try:
            if counters["lan"] % 10 == 0:
                try:
                    ip = _refresh_lan_ip()
                    with _telemetry_lock:
                        _telemetry["lan_ip"] = ip
                except Exception:
                    pass
            if counters["ts"] % 30 == 0:
                try:
                    ts_ip = _refresh_tailscale()
                    with _telemetry_lock:
                        _telemetry["ts_ip"] = ts_ip
                except Exception:
                    pass
            if counters["disk"] % 5 == 0:
                _refresh_disk()
            _refresh_cpu()
            _refresh_ram()
            _refresh_temp()
            _refresh_transfer()
            counters["lan"] += 1; counters["ts"] += 1; counters["disk"] += 1; counters["fast"] += 1
        except Exception:
            log.error("telemetry loop crashed:\n%s", traceback.format_exc())
        time.sleep(1.0)


def build_pong(en_hex):
    stage = get_stage()
    if stage in ("BOOT", "KEY"):
        return f"PONG:{en_hex}:{stage}:::::::::"
    with _telemetry_lock:
        t = dict(_telemetry)
    f = [stage, t["lan_ip"], t["ts_ip"], t["disk_used"], t["disk_total"],
         t["cpu"], t["ram"], t["temp"], t["up_kbps"], t["down_kbps"]]
    return f"PONG:{en_hex}:" + ":".join(str(x) for x in f)


# ---------------- serial ----------------
_serial_lock = threading.Lock()


def serial_write(data: bytes):
    global _serial_fd
    try:
        with _serial_lock:
            if _serial_fd is not None:
                _serial_fd.write(data); _serial_fd.flush()
    except Exception:
        pass


_serial_was_open = False


def _open_serial():
    global _serial_fd, _serial_was_open
    import serial
    try:
        _serial_fd = serial.Serial(config.get("device", "/dev/nas-esp"),
                                   config.get("baud", 115200), timeout=0.1)
        if not _serial_was_open:
            log.info("serial opened: %s", config.get("device", "/dev/nas-esp"))
            _serial_was_open = True
        return True
    except Exception:
        if _serial_was_open:
            log.warning("serial lost: %s", config.get("device", "/dev/nas-esp"))
            _serial_was_open = False
        _serial_fd = None
        return False


def _parse_stat(parts):
    """Parse ESP STAT telemetry frame."""
    # STAT:<bid>:<seq>:<state>:<sens>:<relays>:<src>:<vac10>:<vbat10>:<pct>:<chg>:<armed>:<latched>:<reason>:<up_s>:<fw>
    try:
        with _lock:
            _esp_status["boot_id"] = parts[1] if len(parts) > 1 else ""
            _esp_status["seq"] = int(parts[2]) if len(parts) > 2 else 0
            _esp_status["state"] = parts[3] if len(parts) > 3 else ""
            _esp_status["sensors"] = parts[4] if len(parts) > 4 else ""
            _esp_status["relays"] = parts[5] if len(parts) > 5 else ""
            _esp_status["power_source"] = parts[6] if len(parts) > 6 else ""
            vac = int(parts[7]) if len(parts) > 7 and parts[7] else -1
            vbat = int(parts[8]) if len(parts) > 8 and parts[8] else -1
            _esp_status["vac"] = vac / 10.0 if vac >= 0 else 0
            _esp_status["vbat"] = vbat / 10.0 if vbat >= 0 else 0
            pct = int(parts[9]) if len(parts) > 9 and parts[9] else -1
            _esp_status["battery_pct"] = pct if pct >= 0 else 0
            _esp_status["charging"] = parts[10] == "1" if len(parts) > 10 else False
            _esp_status["armed"] = parts[11] == "1" if len(parts) > 11 else False
            _esp_status["panic_latched"] = parts[12] == "1" if len(parts) > 12 else False
            _esp_status["panic_reason"] = parts[13] if len(parts) > 13 else ""
            _esp_status["uptime"] = int(parts[14]) if len(parts) > 14 and parts[14] else 0
            _esp_status["fw_version"] = parts[15] if len(parts) > 15 else ""
            _esp_status["ts"] = time.time()
    except (ValueError, IndexError) as e:
        log.warning("STAT parse error: %s", e)


def _handle_frame(body, nonces):
    parts = body.split(":")
    cmd = parts[0]
    pairkey = _load_pairkey()
    if cmd == "PING" and len(parts) >= 2:
        en = parts[1]
        if nonces.seen(en):
            return
        with _lock:
            _state["last_ping_ts"] = time.time()
        serial_write(proto.make_frame(pairkey, build_pong(en)))
    elif cmd == "UNLOCK" and len(parts) >= 4:
        _unlock_q.put((parts[1], parts[2], parts[3]))
    elif cmd == "NOKEY":
        pass
    elif cmd == "STAT" and len(parts) >= 4:
        _parse_stat(parts)
    elif cmd == "HALT" and len(parts) >= 3:
        en = parts[1]; reason = parts[2]
        if nonces.seen(en):
            return
        # E3: set abrupt flag + nonce for physical alarms during MAINT drain
        if reason in ("TAMPER", "LIGHT", "MOTION", "QUAR"):
            global _abrupt_en
            _abrupt_en = en
            _abrupt_requested.set()
        _halt_q.put((reason, en))


def serial_loop():
    """E4: retry pair key load every 5s; crash recovery."""
    global _serial_fd
    pairkey = None
    nonces = proto.NonceCache()
    buf = b""
    last_bad_log = 0.0
    while True:
        try:
            if pairkey is None:
                try:
                    pairkey = _load_pairkey()
                    log.info("pair key loaded")
                    # clear FAULT if it was set by a previous key failure
                    with _lock:
                        if _state["fault"] == "FAULT" and _state["stage"] == "FAULT":
                            _state["fault"] = None
                            _state["stage"] = "BOOT"
                except (ValueError, OSError) as e:
                    log.error("cannot load pair key: %s — retrying in 5s", e)
                    with _lock:
                        _state["fault"] = "FAULT"
                        _state["stage"] = "FAULT"
                    time.sleep(5.0)
                    continue
            if _serial_fd is None:
                if not _open_serial():
                    time.sleep(1.0)
                    continue
            data = _serial_fd.read(256)
            if not data:
                continue
            buf += data
            if len(buf) > 1024:
                idx = buf.find(b"\n")
                if idx >= 0:
                    buf = buf[idx + 1:]
                else:
                    buf = b""
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                body = proto.parse_frame(pairkey, line)
                if body is None:
                    with _lock:
                        _state["bad_frames"] += 1
                    now = time.time()
                    if now - last_bad_log > 60.0:
                        with _lock:
                            bc = _state["bad_frames"]
                        log.warning("bad frames: %d", bc)
                        last_bad_log = now
                    continue
                _handle_frame(body, nonces)
        except Exception:
            log.error("serial loop crashed:\n%s", traceback.format_exc())
            _serial_fd = None
            time.sleep(1.0)


# ---------------- unlock / lock ----------------
def _wipe(buf):
    for i in range(len(buf)):
        buf[i] = 0


def _open_luks(key):
    dev = config["luks_device"]; mapper = config["mapper"]; mp = config["mountpoint"]
    set_stage("UNLOCK")
    r = subprocess.run(["cryptsetup", "open", "--type", "luks2", dev, mapper, "--key-file=-"],
                       input=bytes(key), capture_output=True, timeout=30)
    _wipe(key)
    if r.returncode != 0:
        log.error("cryptsetup open failed rc=%d", r.returncode)
        set_stage("FAULT"); return False
    _set_disk_open(True)
    r = subprocess.run(["e2fsck", "-p", f"/dev/mapper/{mapper}"], capture_output=True, timeout=60)
    if r.returncode >= 2:
        log.error("e2fsck rc=%d", r.returncode)
        subprocess.run(["cryptsetup", "close", mapper], timeout=10)
        _set_disk_open(False); set_stage("FAULT"); return False
    r = subprocess.run(["mount", "-o", "noatime,nodiratime,errors=remount-ro",
                        f"/dev/mapper/{mapper}", mp], capture_output=True, timeout=30)
    if r.returncode != 0:
        log.error("mount failed rc=%d", r.returncode)
        subprocess.run(["cryptsetup", "close", mapper], timeout=10)
        _set_disk_open(False); set_stage("FAULT"); return False
    # Remove immutable flag from mounted volume root so the app can write
    subprocess.run(["chattr", "-i", mp], capture_output=True, timeout=5)
    owner = config.get("upload_owner", "nas")
    subprocess.run(["chown", owner + ":" + owner, mp], capture_output=True, timeout=5)
    uploads = config.get("upload_dir", f"{mp}/uploads")
    os.makedirs(uploads, exist_ok=True)
    try:
        owner = config.get("upload_owner", "nas")
        subprocess.run(["chown", "-R", f"{owner}:{owner}", uploads], timeout=10)
    except Exception:
        pass
    return True


def _adopt_existing():
    mapper = config["mapper"]
    mp = config["mountpoint"]
    mapper_dev = f"/dev/mapper/{mapper}"
    if not os.path.exists(mapper_dev):
        return False
    r = subprocess.run(["findmnt", "-n", "-o", "SOURCE", mp],
                       capture_output=True, text=True, timeout=5)
    mounted_src = r.stdout.strip() if r.returncode == 0 else ""
    if mounted_src == mapper_dev:
        log.info("adopting existing open volume (mapper=%s, mounted)", mapper)
        _set_disk_open(True)
        # Ensure immutable flag is removed from mounted root
        subprocess.run(["chattr", "-i", mp], capture_output=True, timeout=5)
        owner = config.get("upload_owner", "nas")
        subprocess.run(["chown", owner + ":" + owner, mp], capture_output=True, timeout=5)
        return True
    if mounted_src and mounted_src != mapper_dev:
        log.error("mountpoint %s has source %s, expected %s", mp, mounted_src, mapper_dev)
        set_stage("FAULT")
        with _lock:
            _state["fault"] = "FAULT"
        return "fault"
    log.info("mapper %s exists but not mounted — mounting", mapper)
    _set_disk_open(True)
    r = subprocess.run(["e2fsck", "-p", mapper_dev], capture_output=True, timeout=60)
    if r.returncode >= 2:
        log.error("e2fsck rc=%d on adopt", r.returncode)
        set_stage("FAULT"); return "fault"
    r = subprocess.run(["mount", "-o", "noatime,nodiratime,errors=remount-ro",
                        mapper_dev, mp], capture_output=True, timeout=30)
    if r.returncode != 0:
        log.error("mount failed on adopt rc=%d", r.returncode)
        set_stage("FAULT"); return "fault"
    # Remove immutable flag from mounted volume root
    subprocess.run(["chattr", "-i", mp], capture_output=True, timeout=5)
    owner = config.get("upload_owner", "nas")
    subprocess.run(["chown", owner + ":" + owner, mp], capture_output=True, timeout=5)
    uploads = config.get("upload_dir", f"{mp}/uploads")
    os.makedirs(uploads, exist_ok=True)
    try:
        owner = config.get("upload_owner", "nas")
        subprocess.run(["chown", "-R", f"{owner}:{owner}", uploads], timeout=10)
    except Exception:
        pass
    return True


def do_unlock():
    if _is_locked():
        return False
    try:
        pairkey = _load_pairkey()
    except (ValueError, OSError) as e:
        log.error("cannot load pair key in do_unlock: %s", e)
        with _lock:
            _state["fault"] = "FAULT"
        return False
    for _ in range(5):
        if _is_locked():
            return False
        set_stage("KEY")
        pn = proto.new_nonce()
        serial_write(proto.make_frame(pairkey, f"HELLO:{proto.nonce_hex(pn)}"))
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                pn_hex, en_hex, ct_hex = _unlock_q.get(timeout=0.5)
            except queue.Empty:
                continue
            if pn_hex != proto.nonce_hex(pn):
                continue
            key = bytearray(proto.unwrap_key(pairkey, pn, bytes.fromhex(en_hex), bytes.fromhex(ct_hex)))
            return _open_luks(key)
    return False


def lock_sequence(abrupt=True):
    with _lock_lock:
        app = config.get("app_service", "nas.service")
        if abrupt:
            subprocess.run(["systemctl", "kill", "-s", "SIGKILL", app], timeout=10)
            subprocess.run(["systemctl", "stop", "--no-block", app], timeout=10)
        else:
            subprocess.run(["systemctl", "stop", app], timeout=15)
        mp = config["mountpoint"]
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if subprocess.run(["umount", mp], capture_output=True, timeout=5).returncode == 0:
                break
            time.sleep(0.1)
        else:
            subprocess.run(["umount", "-l", mp], timeout=5)
        # G2: only chattr +i if the mountpoint is NOT still mounted
        # (lazy umount -l can leave it mounted; +i would land on the fs root)
        if not os.path.ismount(mp):
            subprocess.run(["chattr", "+i", mp], capture_output=True, timeout=5)
        mapper = config["mapper"]
        if subprocess.run(["cryptsetup", "close", mapper], timeout=10).returncode != 0:
            subprocess.run(["dmsetup", "remove", "--force", "--retry", mapper], timeout=10)
        _set_disk_open(False)


def send_alert(code):
    pairkey = _load_pairkey()
    for _ in range(3):
        n = proto.new_nonce()
        serial_write(proto.make_frame(pairkey, f"ALERT:{proto.nonce_hex(n)}:{code}"))
        time.sleep(0.1)


# G1: graceful poweroff for all panic reasons; flag file only in test mode
def _do_poweroff(reason):
    """G1: graceful poweroff (systemctl poweroff) with forced fallback."""
    if config.get("simulate_poweroff", False):
        flag = config.get("poweroff_flag", HALT_POWEROFF_FLAG)
        try:
            open(flag, "w").write(f"{reason}:{time.time()}")
        except OSError:
            pass
        log.warning("poweroff SIMULATED (%s) via flag file", reason)
        return
    if reason == "QUAR":
        return  # QUAR: no poweroff
    # G1: graceful first, forced fallback
    log.info("poweroff invoked (graceful) reason=%s", reason)
    r = subprocess.run(["systemctl", "poweroff"], capture_output=True, timeout=10)
    if r.returncode != 0:
        log.warning("graceful poweroff failed rc=%d, forcing", r.returncode)
        subprocess.run(["poweroff", "-f"], timeout=5)


def _volume_closed():
    """Cheap check: is the volume closed?"""
    mapper_dev = f"/dev/mapper/{config['mapper']}"
    return not os.path.exists(mapper_dev)


def handle_halt(reason, en):
    # E2: if already locked, still send HALTED + poweroff
    if _is_locked():
        pairkey = _load_pairkey()
        # cheap check: if volume still open, log warning (lockdown is closing it)
        if not _volume_closed():
            log.warning("HALT %s received while volume not yet closed — lockdown in progress", reason)
            # HALTED lets the guard cut disk power, so give the close up to 2 s to finish
            deadline = time.monotonic() + 2.0
            while not _volume_closed() and time.monotonic() < deadline:
                time.sleep(0.05)
        serial_write(proto.make_frame(pairkey, f"HALTED:{en}"))
        if reason in ("TAMPER", "LIGHT", "MOTION", "MAINT", "UNKNOWN", ""):
            _do_poweroff(reason)
        # QUAR: just HALTED, no poweroff
        return

    _set_locked()
    pairkey = _load_pairkey()

    if reason == "MAINT":
        # E3: interruptible drain — check _abrupt_requested every 100ms
        deadline = time.monotonic() + 15
        with _lock:
            _state["draining"] = True
        while time.monotonic() < deadline:
            if _abrupt_requested.is_set():
                # E3: physical alarm pre-empted MAINT
                log.warning("MAINT drain interrupted by abrupt HALT")
                break
            try:
                d = json.loads(_read("/run/nas/transfer.json"))
                if d.get("active_uploads", 0) == 0 and d.get("active_downloads", 0) == 0:
                    break
            except Exception:
                break
            time.sleep(0.1)
        with _lock:
            _state["draining"] = False

        if _abrupt_requested.is_set():
            # E3: abrupt lock, send HALTED for the abrupt nonce
            lock_sequence(abrupt=True)
            log.info("volume closed (abrupt pre-empt)")
            halted_en = _abrupt_en if _abrupt_en else en
            serial_write(proto.make_frame(pairkey, f"HALTED:{halted_en}"))
            log.info("HALTED sent (abrupt)")
            _do_poweroff("TAMPER")
        else:
            lock_sequence(abrupt=False)
            log.info("volume closed (MAINT graceful)")
            serial_write(proto.make_frame(pairkey, f"HALTED:{en}"))
            log.info("HALTED sent (MAINT)")
            _do_poweroff("MAINT")
    elif reason in ("TAMPER", "LIGHT", "MOTION"):
        log.info("HALT received %s", reason)
        lock_sequence(abrupt=True)
        log.info("volume closed")
        serial_write(proto.make_frame(pairkey, f"HALTED:{en}"))
        log.info("HALTED sent")
        _do_poweroff(reason)
    elif reason == "QUAR":
        lock_sequence(abrupt=True)
        set_stage("FAULT")
        with _lock:
            _state["fault"] = "FAULT"
        serial_write(proto.make_frame(pairkey, f"HALTED:{en}"))
    else:
        log.info("HALT received unknown:%s", reason)
        lock_sequence(abrupt=True)
        log.info("volume closed")
        serial_write(proto.make_frame(pairkey, f"HALTED:{en}"))
        log.info("HALTED sent")
        _do_poweroff("UNKNOWN")


def handle_lockdown(code):
    if _is_locked():
        return
    _set_locked()
    set_stage(code)
    with _lock:
        _state["fault"] = code
    try:
        send_alert(code)
    except (ValueError, OSError):
        log.error("cannot send alert — pair key unavailable")
    lock_sequence(abrupt=True)


def worker_loop():
    """E4: wrapped in try/except for crash recovery."""
    while True:
        try:
            reason, en = _halt_q.get()
            handle_halt(reason, en)
        except Exception:
            log.error("worker loop crashed:\n%s", traceback.format_exc())
            time.sleep(1.0)


def usb_monitor():
    """E4: wrapped in try/except."""
    wl = config.get("usb_whitelist", audits.USB_WHITELIST_PATH)
    while True:
        try:
            time.sleep(1.0)
            if _disk_open() and not _is_locked():
                if audits.usb_audit(wl):
                    handle_lockdown("USB")
        except Exception:
            log.error("usb monitor crashed:\n%s", traceback.format_exc())
            time.sleep(1.0)


def net_monitor():
    """E4: wrapped in try/except."""
    while True:
        try:
            time.sleep(5.0)
            if _disk_open() and not _is_locked():
                if audits.network_audit():
                    handle_lockdown("NET")
        except Exception:
            log.error("net monitor crashed:\n%s", traceback.format_exc())
            time.sleep(1.0)


def run_audits():
    set_stage("AUDIT")
    r = audits.run_all_audits()
    if r["usb"]:
        return "USB"
    if r["net"]:
        return "NET"
    if r["fs"]:
        return "FS"
    if r["mal"]:
        return "MAL"
    return None


def start_app():
    if _is_locked():
        return False
    set_stage("START")
    subprocess.run(["systemctl", "start", config.get("app_service", "nas.service")], timeout=10)
    # the app can take about two minutes to start on the encrypted volume
    deadline = time.monotonic() + config.get("app_start_timeout_s", 300)
    import urllib.request
    while time.monotonic() < deadline:
        if _is_locked():
            return False
        try:
            urllib.request.urlopen("http://127.0.0.1:8000/healthz", timeout=2)
            set_stage("OK")
            return True
        except Exception:
            time.sleep(0.5)
    return False


def _thread_wrapper(name, target):
    """E4: wrap a thread target with crash recovery + restart."""
    def wrapper():
        while True:
            try:
                target()
            except Exception:
                log.error("thread %s crashed:\n%s", name, traceback.format_exc())
            log.warning("thread %s restarting in 1s", name)
            time.sleep(1.0)
    return wrapper


def main():
    global config, _abrupt_en
    config = load_config(sys.argv[1]) if len(sys.argv) > 1 else load_config(
        os.environ.get("NAS_LINK_CONF", CONFIG_PATH))
    os.makedirs(STATE_DIR, exist_ok=True)
    os.makedirs(RUN_DIR, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(f"{RUN_DIR}/daemon.log"), logging.StreamHandler()],
    )
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.mlockall(1 | 2)

    for name, target in [("serial", serial_loop), ("telemetry", telemetry_loop),
                          ("worker", worker_loop), ("usb", usb_monitor),
                          ("net", net_monitor)]:
        t = threading.Thread(target=_thread_wrapper(name, target), daemon=True, name=name)
        t.start()

    set_stage("BOOT")

    adopted = _adopt_existing()
    if adopted == "fault":
        while True:
            _write_status(); time.sleep(1.0)
    elif adopted:
        pass
    else:
        while not do_unlock():
            if _is_locked():
                break
            with _lock:
                if _state["fault"]:
                    break
            _write_status()
            time.sleep(5.0)

    if not _is_locked():
        with _lock:
            already_faulted = _state["fault"] is not None
        if not already_faulted:
            fault = run_audits()
            if fault:
                handle_lockdown(fault)
            elif not start_app():
                if not _is_locked():
                    handle_lockdown("FAULT")

    while True:
        _write_status()
        time.sleep(1.0)


def _write_status():
    try:
        with _lock:
            status = {
                "stage": _state["fault"] or _state["stage"],
                "last_ping_ts": _state["last_ping_ts"],
                "bad_frames": _state["bad_frames"],
                "disk_open": _state["disk_open"],
                "fault": _state["fault"],
                "esp": dict(_esp_status) if _esp_status.get("ts") else None,
            }
        json.dump(status, open(f"{RUN_DIR}/status.json", "w"))
    except OSError:
        pass


if __name__ == "__main__":
    main()
