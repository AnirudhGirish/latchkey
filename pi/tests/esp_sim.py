#!/opt/nas/venv/bin/python3
"""ESP simulator: pty-backed, implements the exact protocol with the test pair key.

B3 updates: tracks HELLO count (for D1 test), supports --chaos, control FIFO for HALT injection.
"""
import os, sys, time, random, threading, select, signal, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "link"))
import proto

# public dummy keys, for tests only
PAIRKEY = bytes(range(0, 32))
LUKSKEY = bytes(range(32, 64))

CHAOS = "--chaos" in sys.argv
SILENT = "--silent" in sys.argv
HELLO_COUNT_FILE = "/tmp/sim_hello_count"
HALT_FIFO = "/tmp/sim_halt_fifo"

def log(*a):
    if not SILENT:
        print(*a, flush=True)


def main():
    master_fd, slave_fd = os.openpty()
    slave_name = os.ttyname(slave_fd)
    os.set_blocking(master_fd, False)
    print(f"SIMULATOR SLAVE: {slave_name}", flush=True)

    hello_count = 0
    halted_count = 0
    alert_count = 0
    pings = 0
    buf = b""
    last_ping = 0

    # Control FIFO for HALT injection (T4-T6 tests)
    if os.path.exists(HALT_FIFO):
        os.remove(HALT_FIFO)
    try:
        os.mkfifo(HALT_FIFO)
        halt_fd = os.open(HALT_FIFO, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        halt_fd = None

    def write_hello_count():
        try:
            with open(HELLO_COUNT_FILE, "w") as f:
                f.write(str(hello_count))
        except OSError:
            pass

    def signal_handler(signum, frame):
        write_hello_count()
        sys.exit(0)

    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)

    while True:
        if CHAOS:
            time.sleep(random.uniform(0.0, 0.2))
        # send a PING every 2 s
        now = time.time()
        if now - last_ping >= 2.0:
            last_ping = now
            en = proto.new_nonce()
            try:
                os.write(master_fd, proto.make_frame(PAIRKEY, f"PING:{proto.nonce_hex(en)}"))
            except OSError:
                pass
            pings += 1

        # check control FIFO for HALT injection (non-blocking)
        if halt_fd is not None:
            try:
                r2, _, _ = select.select([halt_fd], [], [], 0)
                if r2:
                    data = os.read(halt_fd, 256).decode().strip()
                    if data:
                        reason = data.split(":", 1)[1] if ":" in data else data
                        en = proto.new_nonce()
                        frame = proto.make_frame(PAIRKEY, f"HALT:{proto.nonce_hex(en)}:{reason}")
                        try:
                            os.write(master_fd, frame)
                        except OSError:
                            pass
                        log(f"[sim] injected HALT:{reason}")
            except (OSError, ValueError):
                pass

        # read available frames
        r, _, _ = select.select([master_fd], [], [], 0.1)
        if not r:
            continue
        try:
            data = os.read(master_fd, 4096)
        except OSError:
            continue
        if not data:
            continue
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if CHAOS and random.random() < 0.1:
                continue  # drop a frame
            body = proto.parse_frame(PAIRKEY, line)
            if body is None:
                log("[sim] bad frame ignored")
                continue
            parts = body.split(":")
            cmd = parts[0]
            if cmd == "HELLO":
                hello_count += 1
                write_hello_count()
                pn = parts[1]
                en = proto.new_nonce()
                ct = proto.wrap_key(PAIRKEY, bytes.fromhex(pn), en, LUKSKEY)
                os.write(master_fd, proto.make_frame(PAIRKEY, f"UNLOCK:{pn}:{en.hex()}:{ct.hex()}"))
                log("[sim] HELLO -> UNLOCK")
            elif cmd == "PONG":
                log(f"[sim] PONG received ({len(parts)} tokens)")
            elif cmd == "HALT":
                log(f"[sim] HALT {parts[2] if len(parts) > 2 else '?'}")
            elif cmd == "HALTED":
                halted_count += 1
                log("[sim] HALTED received")
            elif cmd == "ALERT":
                alert_count += 1
                log(f"[sim] ALERT {parts[2] if len(parts) > 2 else '?'}")
            elif cmd == "NOKEY":
                log("[sim] NOKEY")


if __name__ == "__main__":
    main()
