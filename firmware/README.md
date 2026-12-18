# ESP32 firmware

`latchkey_guard/latchkey_guard.ino` is the guard firmware, v3.3.1.

## Flash

1. Install the **esp32** board package by Espressif, version **3.3.13**. Version 4.0 doesn't work, because it removed a crypto header this firmware uses.
2. Open the sketch in the Arduino IDE and select **ESP32 Dev Module**.
3. Install **LiquidCrystal_I2C** by Frank de Brabander. The other libraries come with the ESP32 board package.
4. Check the settings at the top of the file, then upload.

| Setting | Default | Meaning |
|---|---|---|
| `RELAY_ACTIVE_HIGH` | `0` | `0` for an active-low module, as in this build. [Must match the wiring](../docs/hardware.md#relay-drive) |
| `INTEGRATION_TEST_MODE` | `0` | `1` waits 30 minutes for the Pi instead of 5; use it for the first setup |
| `LUKS_ENFORCED` | `1` | Requires a stored disk key |

## Provision

Generate two different keys with `openssl rand -hex 32` and keep offline copies. Open the serial monitor at 115200 baud:

```
setpair <64 hex digits>
setkey <64 hex digits>
setmaint <user> <password>
setreset <user> <password>
setap <wifi password>
status
commit
```

`status` prints a short fingerprint of the disk key. It must match the one the Pi shows when formatting the disk.

**If the ESP32 fails and you have no copy of the disk key, the data is gone.**
