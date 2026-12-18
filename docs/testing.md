# Testing

| Test | Where it was run |
|---|---|
| Cold boot to working NAS | Hardware |
| Maintenance, shutdown, arm and exit | Hardware |
| Tamper alarm, ordered shutdown, reset | Hardware |
| Serial adapter unplugged and replugged | Hardware |
| Mains removed, battery takes over | Hardware |
| Link daemon restarted while unlocked | Hardware |
| Forged and replayed messages | Software harness |
| Changed files, new users, units and SUID files detected | Audit run on the Pi |
| Alarm during an upload | Software harness |
| Unknown network interface | Software harness |
| Alarm during a maintenance shutdown | Software harness |
| Unknown USB device | No test record kept; uses the same lockdown code as the network check |
| Real power cut during an upload | No test record kept |

The software harness emulated the guard, so its results don't include the real relays or serial wiring.

## Tests in this repository

These run on any computer with Python and the packages in `pi/requirements.txt`:

```
python3 pi/tests/test_vectors.py
python3 pi/tests/test_daemon.py
python3 pi/tests/test_poweroff.py
```

GitHub runs these on every push and also compiles the firmware. The compiled firmware uses 76% of program space and 15% of RAM.

`test_e2e.py` needs root on a spare Pi. It creates a temporary encrypted image and uses `esp_sim.py` in place of the guard. It has not been rerun since the code was recovered.

## More measurements

| Measurement | Result |
|---|---|
| Disk unlock and filesystem check (loop image) | 2.3 to 2.5 s |
| Adiantum encrypt / decrypt | 137.8 / 148.3 MiB/s |
| AES-XTS encrypt | 26.4 MiB/s |
| Lock request to disk locked, median of 3 (harness) | 0.27 s |
| Boot to link daemon | about 37.8 s |
| First audit version | about 85 s |
| Boot-time audits, final | 3.7 s |
| `PONG` latency, 99th percentile of 257 (harness) | 18.3 ms |
| Power-on to usable NAS | 70 to 90 s, read off the status screens |
| App start on the encrypted disk | about 110 s in an earlier note, which conflicts with the figure above |
| Upload, one 1 MB file | 16.7 MB/s; too small to show sustained speed |
| CP2102 loopback | 100 of 100 frames, no errors |
| Pi memory at idle | about 244 MB |

## Not measured

Download speed, battery runtime, total power draw, false alarms over a long run, and sense-divider accuracy against a reference meter.
