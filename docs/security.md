# Security

## Designed to handle

| Attack | Result |
|---|---|
| Disk stolen | Data is encrypted and the key is not on the disk |
| Pi's SD card read | The disk key is not stored there |
| Case opened while running | Disk locked, then power cut |
| Forged or replayed serial messages | Rejected by the HMAC and nonce checks |
| Unknown USB device or network interface | Disk locked and unpowered |
| Portal password guessing | Lockout after 5 failures, doubling each time and surviving reboots |

## Not protected

- **Whole box stolen:** the ESP32 flash is not encrypted and secure boot is off, so the key can be extracted.
- **Pi compromised while unlocked:** an attacker can read open files, and the key is in RAM.
- **Maintenance window:** the sensors are off by design.
- **Sensor bypass:** these are simple sensors, and someone who knows the layout may defeat them.

## Worth hardening

- Enable ESP32 flash encryption and secure boot.
- Protect against an attacker who controls the Pi as root: they can also rewrite the file baseline.
- Raise the portal's PBKDF2 count, currently 4000.
- Use SSH keys only, remove passwordless sudo and add a firewall.
- Use the Tailscale HTTPS address; the LAN side is plain HTTP with Basic authentication.
