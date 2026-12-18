#!/usr/bin/env python3
"""Run the dashboard on any computer with sample files and simulated hardware readings.

    python3 pi/tests/demo_server.py      then open http://127.0.0.1:8000 (demo / demo)

Files go to a temporary folder that is deleted on exit.
"""
import io
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))
os.environ.update(NAS_USERNAME="demo", NAS_PASSWORD="demo")
import main
import storage_engine as se
import uvicorn

GIB = 1024 ** 3
SAMPLES = {
    "Workshop/relay-notes.txt": b"Relay module: VCC 3.3 V, JD-VCC 5 V, jumper removed.\n" * 40,
    "Workshop/power-budget.csv": b"rail,volts\nlogic,5.00\npi,5.20\ndisk,5.03\n" * 400,
    "Backups/laptop-october.zip": os.urandom(6_400_000),
    "Backups/laptop-november.zip": os.urandom(8_900_000),
    "Documents/wiring-checklist.pdf": os.urandom(740_000),
    "Documents/parts-list.xlsx": os.urandom(88_000),
    "Videos/first-boot.mp4": os.urandom(12_300_000),
    "Music/session.flac": os.urandom(9_100_000),
}
started = time.time()


def guard_status():
    """The reading the link daemon would publish from the guard's STAT frames."""
    return {"esp": {"state": "ONLINE", "sensors": "000", "relays": "11", "power_source": "A",
                    "vac": 12.1, "vbat": 8.2, "battery_pct": 91, "charging": True, "armed": True,
                    "panic_latched": False, "panic_reason": "NONE",
                    "uptime": 5400 + int(time.time() - started), "fw_version": "v3.3.1"}}


def system_status():
    return {"cpu_temp_c": 51.5, "cpu_freq_mhz": 1400, "cpu_governor": "ondemand", "cpu_cores": 4,
            "cpu_percent": 7, "load_1m": 0.18, "load_5m": 0.12, "load_15m": 0.09,
            "mem_total_mb": 905, "mem_used_mb": 244, "mem_avail_mb": 661, "mem_percent": 27.0,
            "swap_total_mb": 905, "swap_used_mb": 0, "uptime_seconds": 5400, "uptime_str": "0d 1h 30m",
            "throttle": {"raw": "0x0"}, "network": {}, "smart_status": "passed"}


def device_info():
    return {"device_model": "Simulated Raspberry Pi 3B+", "hostname": "latchkey-demo", "username": "demo",
            "os": "Debian GNU/Linux 13", "disk_size_gb": 932}


def demo_open(path, *args, **kwargs):
    if path == "/run/nas-link/status.json":
        return io.StringIO(json.dumps(guard_status()))
    return open(path, *args, **kwargs)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="latchkey-demo-") as tmp:
        root = Path(tmp)
        se.STORAGE_ROOT, se.UPLOAD_DIR = root, root / "uploads"
        se.METADATA_FILE, se.ZIP_TMP_DIR = root / "metadata.json", se.UPLOAD_DIR / "._nas-zip-tmp"
        se.TRANSFER_JSON_FILE = root / "transfer.json"
        for age, (name, data) in enumerate(SAMPLES.items()):
            target = se.UPLOAD_DIR / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            os.utime(target, (started - (age + 1) * 9000,) * 2)
        se.storage_available = lambda: True
        se._disk_stats_cached = lambda: (916 * GIB, 861 * GIB)
        se._gather_system_kpis, se._gather_device_info = system_status, device_info
        main._AUTH_STATE_DIR = root
        main._AUTH_STATE_FILE, main._AUTH_AUDIT_FILE = root / "auth.json", root / "auth.log"
        main.open = demo_open
        uvicorn.run(main.app, host="127.0.0.1", port=int(os.environ.get("PORT", "8000")), log_level="warning")
