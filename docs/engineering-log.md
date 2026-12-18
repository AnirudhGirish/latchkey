# Engineering log

The problems I ran into while building Latchkey, what caused them, and how I solved them.

## Hardware

### Relays that would not switch, then would not stop

**Problem.** The original relay boards were 5 V active-low types. Each attempt to drive them from the ESP32's 3.3 V pins failed differently:

| Attempt | Result |
|---|---|
| Board powered from 3.3 V | Did not pull in reliably |
| Board powered from 5 V | Would not turn off, because a 3.3 V "high" is too low for a 5 V input |
| BC547 transistor on each input | Relays chattered |
| **Opto-isolated module** | **Clean switching, with no transistors** |

**Fix.** The final module has separate supplies for its inputs and its coils. `VCC` gets 3.3 V, which matches the ESP32, and `JD-VCC` gets 5 V for the coils. This removed the voltage mismatch, so the transistors came out too.

The firmware also sets each relay pin as an output only once, in an order checked on the hardware to be free of glitches.

### Disk spin-up took the Pi down

**Problem.** With the disk powered from the Pi's USB port, its start-up current caused under-voltage on the Pi.

**Fix.** The disk got its own relay, boost converter and buck converter. The 5 V wire in the USB cable is cut, and only data and ground still reach the Pi. This also lets the guard cut power to the disk alone.

### Short current spikes on the Pi

**Problem.** The Pi's demand can jump faster than the converter and wiring can follow, and the voltage dips.

**Fix.** The supply is set to 5.2 V to cover wiring loss, with 1000 µF at the converter and 470 µF right at the Pi's power pins.

### Steady 5 V from a sagging battery

**Problem.** A buck converter needs its input well above its output. On battery the main rail starts near 8 V and falls, with the worst sag when the loads start.

**Fix.** Each load has a boost stage to 14 V and then a buck stage to 5 V. The output is the same on mains and battery. The cost is some efficiency and heat.

### A dead serial pin

**Problem.** The plan was to use the Pi's header UART, but its transmit pin turned out to be shorted to ground on this board.

**Fix.** A CP2102 USB-to-serial adapter. SPI and I2C were ruled out because the Pi can't act as the slave, and Bluetooth because it is wireless and less reliable. A 1 kΩ resistor in the ESP32's transmit line limits current into the adapter when the Pi is off.

The adapter has a generic serial number, so the Pi identifies it by USB socket instead.

### Power changeover and start-up surge

Two Schottky diodes let the higher source feed the rail, so the battery takes over without a switch and can't feed back into the adapter. The guard turns on the disk first and the Pi 1.2 s later, so the two surges don't overlap.

## Performance

### Encryption was going to be the bottleneck

**Problem.** The Pi 3B+ has no AES hardware. AES-XTS ran at 26.4 MiB/s, below the 35 to 40 MB/s the USB 2.0 disk can deliver.

**Fix.** Adiantum, a cipher built for processors like this one.

| Cipher | Encrypt |
|---|---|
| AES-XTS | 26.4 MiB/s |
| **Adiantum (XChaCha12)** | **137.8 MiB/s** |

That is 5.2 times faster, and it moves the limit back to the disk.

The disk key is 32 random bytes, so a slow password-hashing step adds no security. Using PBKDF2 instead of Argon2id avoids about 207 MB of memory use on a 1 GB machine.

### Security checks that took over a minute

**Problem.** The first version of the audit took about 85 s. `rkhunter` alone ran past 90 s in a later test.

**Fix.** Boot runs targeted checks: USB devices, network interfaces, file hashes, programs in temporary folders and suspicious listeners. They take 3.7 s. The full `rkhunter` scan is no longer part of boot.

### Replies that must never be late

**Problem.** The guard expects an answer to every ping. Gathering status data runs slow system commands.

**Fix.** A background thread collects the data, and the reply only reads the latest copy. Across 257 pings, 99% were answered within 18.3 ms.

### SD card wear

Login tracking is kept in memory and saved at most once every 5 s. Swap uses compressed memory, and the main volume is mounted without access-time updates.

## Reliability

### A clock that jumps

**Problem.** The Pi has no battery-backed clock, so its time jumps when it syncs. One start-up timeout based on that clock got stuck for 22 hours.

**Fix.** Timeouts use the system's monotonic clock, which never jumps.

### Restarting the daemon raised a false alarm

**Problem.** If the daemon restarted while the disk was open, it asked for the key again and could end in quarantine.

**Fix.** It now detects the open disk and carries on without a new key request.

### Shutting down without damaging the SD card

**Problem.** The first design forced the Pi off during an alarm, which risks corrupting its card.

**Fix.** Order matters: lock the disk, tell the guard, then shut down normally. The guard waits 12 s before cutting power, or 5 s if the Pi never answers.

### Power loss during an upload

Uploads go to a temporary file, are flushed to disk, then renamed. A partial file never appears under its final name, and leftovers are removed at the next start.

### Writing to the wrong disk

If the encrypted disk is locked, its mount folder is an empty folder on the SD card. That folder is marked immutable, so nothing can be written there by mistake.

### Bugs found while preparing this repository

- **The lock flag never took effect.** A missing `global` meant the daemon forgot it had locked the disk. Fixed, with tests that fail on the old code.
- **An early "disk locked" reply.** A second alarm could be answered while the disk was still closing. The reply now waits for the close, for up to 2 s.
- **Blank logins were accepted** if the credentials file had no values. They are now refused.

## Design decisions

| Decision | Why |
|---|---|
| Two computers | The networked machine should not control the key or the power |
| Relays, not just software locks | Code on the Pi can't bypass an open relay |
| Alarm saved to flash before anything else | Cutting the power can't clear it |
| Separate maintenance and reset logins | One password can't do both jobs |
| The guard's own Wi-Fi portal, open only on a button press | A hacked Pi can't disarm the guard |
| Software alarms leave the Pi running | Someone has to investigate, and the disk is already locked |
| Normally-open relay contacts | If the guard loses power, the loads turn off |
| Always-on 5 V rail for the guard | It keeps watching while everything else is off |
