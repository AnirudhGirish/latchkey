# Operation

## Guard states

| State | Meaning | Disk | Pi |
|---|---|---|---|
| `PROVISION` | No secrets stored yet | Off | Off |
| `SELF_CHECK` | 12 s sensor check | Off | Off |
| `POWERING` | Disk on, then Pi 1.2 s later | On | Turning on |
| `AWAIT_PI` | Pi boots, unlocks and audits (5 min limit) | On | On |
| `ONLINE` | Normal running | On | On |
| `MAINT_WEB` | Maintenance login open for 3 min | On | On |
| `MAINT_SHUTDOWN_WAIT` | Pi is shutting down | On | On |
| `MAINT_ACTIVE` | Safe to open; sensors disarmed | Off | Off |
| `PANIC_HALT` | Sensor alarm; Pi is locking the disk | On until cut | On until cut |
| `QUARANTINE` | Software alarm | Off | On |
| `LOCKED_OUT` | Alarm latched until reset | Off | Off |

## Sensor alarm

1. The guard writes the alarm to flash, so a power loss can't clear it.
2. It sends `HALT`. The Pi stops the app, unmounts and locks the disk, replies `HALTED`, then shuts down.
3. The guard cuts power 12 s after `HALTED`, or after 5 s if the Pi never replies.

The PIR needs 60 s to settle after power-on, so motion is ignored until then.

## Maintenance

Press the button once, join the guard's `NAS-Sec` Wi-Fi and log in at `192.168.4.1`. Transfers get up to 15 s to finish before shutdown. The sensors then stay disarmed for 10 minutes, extendable to 30. **Arm and exit** runs the full start-up again.

## Reset after an alarm

Fix the cause, press the button three times (less than 0.8 s apart), then log in with the separate reset account. The guard refuses if a sensor is still tripped.

## Pi commands

| Command | Purpose |
|---|---|
| `sudo nas-status` | Stage, link health and faults |
| `sudo nas-audit` | Run the audits |
| `sudo nas-audit --accept-baseline` | Accept intended file changes. Run it after every update, or the next boot raises a file alarm |
| `sudo nas-admin-unlock` | Unlock with the offline key if the guard is dead (stop the daemon first) |
| `journalctl -u nas-esp-link` | Link daemon log |
