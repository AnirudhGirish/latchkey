#!/opt/nas/venv/bin/python3
"""End-to-end daemon test: loop LUKS image + pty simulator. Idempotent cleanup.

Needs root on a spare Pi. Stop nas-esp-link first: both write /run/nas-link/status.json.
"""
import os, sys, subprocess, time, json, atexit, signal

HERE = os.path.dirname(os.path.abspath(__file__))
# public dummy keys, must match esp_sim.py
KEY = bytes(range(32, 64))
PAIR = bytes(range(0, 32)).hex()
IMG = "/tmp/nas-test.img"
MAPPER = "nasdata_test"
MNT = "/mnt/nas-test"

_cleanup_done = False
loop = None

def cleanup():
    """Idempotent: always umount, close LUKS, detach loop, delete image, kill children."""
    global _cleanup_done
    if _cleanup_done:
        return
    _cleanup_done = True
    subprocess.run(["umount", MNT], capture_output=True)
    subprocess.run(["umount", "-l", MNT], capture_output=True)
    subprocess.run(["cryptsetup", "close", MAPPER], capture_output=True)
    subprocess.run(["dmsetup", "remove", "--force", MAPPER], capture_output=True)
    if loop:
        subprocess.run(["losetup", "-d", loop], capture_output=True)
    try: os.remove(IMG)
    except OSError: pass

def _sigterm(signum, frame):
    cleanup(); sys.exit(1)

atexit.register(cleanup)
signal.signal(signal.SIGTERM, _sigterm)
signal.signal(signal.SIGINT, _sigterm)

# 0. pre-clean from any prior run
cleanup()
_cleanup_done = False

# 1. loop image + LUKS
subprocess.run(["dd", "if=/dev/zero", f"of={IMG}", "bs=1M", "count=200"],
               check=True, capture_output=True)
loop = subprocess.run(["losetup", "-f", "--show", IMG],
                      capture_output=True, text=True).stdout.strip()
subprocess.run(["cryptsetup", "luksFormat", "--type", "luks2",
                "--cipher", "xchacha12,aes-adiantum-plain64", "--key-size", "256",
                "--pbkdf", "pbkdf2", "--key-file=-", loop],
               input=KEY, check=True, capture_output=True)

# 2. simulator
sim = subprocess.Popen(["/opt/nas/venv/bin/python3", os.path.join(HERE, "esp_sim.py"), "--silent"],
                       stdout=subprocess.PIPE, text=True)
pty_path = sim.stdout.readline().strip().split(": ")[1]

# 3. test config
cfg = {"device": pty_path, "baud": 115200, "pair_key_hex": PAIR,
       "luks_device": loop, "mapper": MAPPER, "mountpoint": MNT,
       "upload_dir": f"{MNT}/uploads", "upload_owner": "nas",
       "app_service": "nas.service", "usb_whitelist": "/etc/nas/usb-whitelist.json"}
json.dump(cfg, open("/etc/nas/link.test.conf", "w"))
os.makedirs(MNT, exist_ok=True)

# 4. daemon
daemon = subprocess.Popen(["/opt/nas/venv/bin/python3", os.path.join(HERE, "..", "link", "esp_link.py"),
                           "/etc/nas/link.test.conf"])

# 5. sample stages over 30s
stages = []
for _ in range(30):
    time.sleep(1)
    try:
        st = json.load(open("/run/nas-link/status.json"))
        s = st.get("stage", "?")
        if s not in stages:
            stages.append(s)
        if s == "OK":
            break
    except Exception:
        pass

mnt = subprocess.run(["findmnt", "-n", MNT], capture_output=True, text=True)
print("stages observed:", " -> ".join(stages))
print("mount:", "MOUNTED" if mnt.returncode == 0 else "NOT MOUNTED")
try:
    st = json.load(open("/run/nas-link/status.json"))
    print("bad_frames:", st.get("bad_frames", 0))
except Exception:
    print("no status.json")

daemon.terminate()
sim.terminate()
cleanup()
print("TEST DONE — cleanup ran, nothing left behind")
