# Raspberry Pi software

Tested setup: Raspberry Pi 3B+, 64-bit Debian 13, Python 3.13.

| Folder | Installs to | Contents |
|---|---|---|
| `app/` | `/opt/nas` | File app and dashboard |
| `link/` | `/opt/nas-link` | Link daemon, audits and admin commands |
| `configs/` | See below | Services, udev rule and settings |
| `tests/` | Not installed | Tests, guard simulator and demo server |

## Install

These steps were put together from build notes and have not been run from start to finish on a fresh Pi. They assume your login user is `nas`. For another name, change `nas.service`, `nas.tmpfiles.conf` and `upload_owner` in `link.conf`.

Run from this folder:

```bash
sudo apt install python3-venv cryptsetup smartmontools rkhunter
sudo mkdir -p /opt/nas /opt/nas-link /etc/nas /mnt/storage
sudo python3 -m venv /opt/nas/venv
sudo /opt/nas/venv/bin/pip install -r requirements.txt

sudo cp -r app/main.py app/storage_engine.py app/templates /opt/nas/
sudo cp link/* /opt/nas-link/
sudo ln -s /opt/nas-link/nas-{audit,status,luks-init,admin-unlock} /usr/local/bin/
sudo cp app/nas-smart-poll /usr/local/bin/

sudo cp configs/link.conf configs/usb-whitelist.json /etc/nas/
sudo cp configs/*.service configs/*.timer /etc/systemd/system/
sudo cp configs/90-nas-esp.rules /etc/udev/rules.d/
sudo cp configs/nas.tmpfiles.conf /etc/tmpfiles.d/nas.conf
sudo install -m 600 configs/nas.env.example /etc/nas.env
```

Then edit these files for your hardware:

- **`/etc/nas.env`**: dashboard username and password.
- **`/etc/nas/link.conf`**: your disk partition from `/dev/disk/by-id/`.
- **`/etc/nas/usb-whitelist.json`**: your USB devices. Compare with `lsusb -t`, and replace each `<USB_SERIAL>` with the real serial, or `null` to skip that check.
- **`/etc/udev/rules.d/90-nas-esp.rules`**: the USB socket used by the serial adapter (`1-1.1.2` here).

Store the pairing secret without leaving it in your shell history:

```bash
read -rs K; echo "$K" | sudo tee /etc/nas/pair.key >/dev/null; unset K
sudo chmod 600 /etc/nas/pair.key
sudo systemd-tmpfiles --create
sudo udevadm control --reload && sudo udevadm trigger
sudo systemctl daemon-reload
```

## First start

Use a guard build with `INTEGRATION_TEST_MODE` set to `1`, so it doesn't time out while you work. The disk must already have a partition.

1. Run `sudo nas-luks-init`. **This erases the partition.** Check that the key fingerprint matches the guard's.
2. Run `sudo chattr +i /mnt/storage` so nothing is written to the SD card while the disk is locked.
3. Copy `/var/lib/nas-link/luks-header.img` off the Pi.
4. Run `sudo systemctl enable nas-esp-link nas-smart-poll.timer rfkill-block-bt`. Leave `nas.service` disabled, because the daemon starts it.
5. Run `sudo nas-audit --accept-baseline`, then `sudo nas-audit`. It should report `CLEAN`.
6. Run `sudo systemctl start nas-esp-link` and follow it with `journalctl -fu nas-esp-link`.
7. Power-cycle the whole system, then flash the guard again with `INTEGRATION_TEST_MODE` set to `0`.

## Recovered code

The Pi was no longer available when this repository was made, so the code comes from saved copies. `main.py`, `storage_engine.py` and `nas-smart-poll` were rebuilt from a source dump.

**Changed for this repository:**

- Guard telemetry was added back with the original patch scripts.
- App start limit raised from 30 s to 300 s (`app_start_timeout_s`), and timeouts no longer depend on the system clock. Notes say the final build had both.
- Fixed: the daemon never remembered that it was locked. It now does, and replies `HALTED` to a repeated `HALT` only after the disk closes, or after 2 s.
- Fixed: blank dashboard credentials were accepted if the environment file had no values.
- Fixed three dashboard bugs: off-centre dialogs, a stray "null" after uploads, and small files shown as 0 B.
- The username is configurable, and private identifiers were removed.
- `nas.tmpfiles.conf` and the two `nas-smart-poll` units were rewritten from notes.

These changes pass the local tests but have not been run on the Pi.

**Final-build behaviour not included:**

- Notes say the final build rebuilt the file baseline automatically when a file changed. Here a changed file raises an alarm, which is safer.
- Notes say it ran a full `e2fsck -f -y` at every boot. Here it runs `e2fsck -p`, and stops if the disk needs manual repair.
- Notes say it retried when the app failed to start. Here it locks the disk.
- The `smartd` failure hook was not recovered.
