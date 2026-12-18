#!/usr/bin/env python3
"""G1 unit test: verify poweroff argv for each reason. FIXED: keeps mock for all calls."""
import sys, os, subprocess, json, io, logging
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "link"))
import esp_link

results = []
def check(name, cond, detail=""):
    results.append((name, cond))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))

print("=== G1: Poweroff argv unit test ===\n")

captured = []
original_run = subprocess.run

def mock_run(argv, **kwargs):
    captured.append(list(argv))
    rc = 1 if argv == ["systemctl", "poweroff"] and getattr(mock_run, "fail_first", False) else 0
    return subprocess.CompletedProcess(args=argv, returncode=rc, stdout=b"", stderr=b"")

# Keep subprocess.run mocked for the ENTIRE test
subprocess.run = mock_run

# Test 1: simulate mode
esp_link.config = {"simulate_poweroff": True, "poweroff_flag": "/tmp/test-poff-g1"}
try: os.remove("/tmp/test-poff-g1")
except OSError: pass
captured.clear()
esp_link._do_poweroff("TAMPER")
check("simulate: flag file written", os.path.exists("/tmp/test-poff-g1"))
check("simulate: no subprocess", len(captured) == 0)
try: os.remove("/tmp/test-poff-g1")
except OSError: pass

# Test 2-4: production mode — all panic reasons use systemctl poweroff
esp_link.config = {"simulate_poweroff": False}
for reason in ["TAMPER", "MAINT", "UNKNOWN"]:
    captured.clear()
    esp_link._do_poweroff(reason)
    check(f"{reason}: systemctl poweroff", captured and captured[-1] == ["systemctl", "poweroff"],
          f"got {captured[-1] if captured else 'nothing'}")

# Test 5: QUAR — no poweroff
captured.clear()
esp_link._do_poweroff("QUAR")
check("QUAR: no poweroff", len(captured) == 0, f"got {captured}")

# Test 6: fallback — systemctl poweroff fails -> poweroff -f
mock_run.fail_first = True
captured.clear()
esp_link._do_poweroff("TAMPER")
check("fallback: systemctl poweroff attempted", ["systemctl", "poweroff"] in captured)
check("fallback: poweroff -f as fallback", captured and captured[-1] == ["poweroff", "-f"],
      f"got {captured[-1] if captured else 'nothing'}")
mock_run.fail_first = False

# Test 7: logging
log_stream = io.StringIO()
handler = logging.StreamHandler(log_stream)
esp_link.log.addHandler(handler)
esp_link.log.setLevel(logging.INFO)
captured.clear()
esp_link._do_poweroff("TAMPER")
log_output = log_stream.getvalue()
esp_link.log.removeHandler(handler)
check("logging: 'poweroff invoked (graceful)'", "poweroff invoked (graceful)" in log_output)
check("logging: reason in log", "TAMPER" in log_output)

# Restore
subprocess.run = original_run

passed = sum(1 for _, r in results if r)
total = len(results)
print(f"\n=== G1 Summary: {passed}/{total} passed ===")
sys.exit(0 if passed == total else 1)
