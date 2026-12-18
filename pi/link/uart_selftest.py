#!/opt/nas/venv/bin/python3
"""uart_selftest: --loopback (adapter TX jumpered to RX) or --ping (answer ESP PINGs).

E4: --ping refuses if nas-esp-link is active (two readers on one port).
"""
import serial, os, time, sys, json, subprocess

sys.path.insert(0, "/opt/nas-link")
import proto

CONFIG = "/etc/nas/link.conf"


def get_device():
    conf = os.environ.get("NAS_LINK_CONF", CONFIG)
    with open(conf) as f:
        return json.load(f).get("device", "/dev/nas-esp")


def check_daemon_not_running():
    """E4: refuse if nas-esp-link is active."""
    r = subprocess.run(["systemctl", "is-active", "nas-esp-link.service"],
                       capture_output=True, text=True)
    if r.stdout.strip() == "active":
        print("ERROR: nas-esp-link.service is active — stop it first:")
        print("  sudo systemctl stop nas-esp-link")
        return False
    return True


def loopback():
    dev = get_device()
    frame = os.urandom(200)
    ser = serial.Serial(dev, 115200, timeout=1.0)
    errors = 0
    lat = []
    for _ in range(100):
        ser.flushInput()
        t0 = time.monotonic()
        ser.write(frame)
        rx = ser.read(200)
        lat.append((time.monotonic() - t0) * 1000)
        if rx != frame:
            errors += 1
    ser.close()
    print(f"port {dev}: 100 frames x 200B @115200")
    print(f"errors: {errors}, avg rtt {sum(lat)/len(lat):.1f} ms, max {max(lat):.1f} ms")
    return 0 if errors == 0 else 1


def ping():
    # E4: refuse if nas-esp-link is active
    if not check_daemon_not_running():
        return 1
    dev = get_device()
    pairkey_file = "/etc/nas/pair.key"
    if not os.path.exists(pairkey_file):
        print(f"ERROR: {pairkey_file} not found")
        return 1
    pairkey = bytes.fromhex(open(pairkey_file).read().strip())
    ser = serial.Serial(dev, 115200, timeout=0.2)
    nonces = proto.NonceCache()
    buf = b""
    end = time.time() + 30
    answered = 0
    print(f"listening on {dev} for PINGs (30s)...")
    print("NOTE: this must NOT send HELLO. It only answers PINGs with PONG.")
    while time.time() < end:
        try:
            data = ser.read(256)
        except Exception:
            break
        if data:
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                body = proto.parse_frame(pairkey, line)
                if body and body.startswith("PING:"):
                    en = body.split(":")[1]
                    if not nonces.seen(en):
                        ser.write(proto.make_frame(pairkey, f"PONG:{en}:BOOT:::::::::"))
                        answered += 1
                        print(f"answered PING {en}")
    ser.close()
    print(f"answered {answered} PINGs")
    return 0


if __name__ == "__main__":
    if "--loopback" in sys.argv:
        sys.exit(loopback())
    elif "--ping" in sys.argv:
        sys.exit(ping())
    else:
        print("usage: uart_selftest.py --loopback | --ping")
        sys.exit(1)
