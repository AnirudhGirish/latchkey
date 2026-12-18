# Latchkey

**A tamper-aware, encrypted home file server that does not trust its own computer with the key.**

[![CI](https://github.com/AnirudhGirish/latchkey/actions/workflows/ci.yml/badge.svg)](https://github.com/AnirudhGirish/latchkey/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![ESP32](https://img.shields.io/badge/guard-ESP32-informational)
![Raspberry Pi 3B+](https://img.shields.io/badge/server-Raspberry%20Pi%203B%2B-informational)
![LUKS2](https://img.shields.io/badge/disk-LUKS2%20%2F%20Adiantum-informational)

I designed and built Latchkey from the circuit up to the security model. A Raspberry Pi serves the files. A separate ESP32 holds the disk key, watches the enclosure and controls the power. If someone opens the box, the disk is locked first and then loses power.

![Animation: the guard checks its sensors, powers the disk and server, and sends the key. When the case opens, the disk locks and the power is cut.](docs/images/hero.gif)

*Simplified animation. See the [real build](docs/build-process.md#4-assembly-and-bring-up) and the [full schematic](docs/hardware.md).*

| 0.27 s | 5.2x | 85 s to 3.7 s | 18 ms |
|---|---|---|---|
| from lock request to locked disk | faster encryption than AES-XTS on this CPU | boot-time security audit | 99th-percentile reply to the guard |

Lock and reply times come from a software test harness; the other two were measured on the Pi. [How each was measured](docs/testing.md).

## The idea

On a typical DIY encrypted NAS, the key sits on the same machine as the disk, and nothing notices when the case is opened. Latchkey splits the job between two computers:

- **The Pi is capable but exposed.** It runs Linux and is on the network, so it never stores the disk key and can't override the power switches.
- **The ESP32 is simple and isolated.** It has no connection to the home network. It releases the key only to a signed request, and only while every sensor is clear.

### Power-on

![Animation of the power-on sequence](docs/images/boot.gif)

### Case opened

![Animation of the tamper response](docs/images/tamper.gif)

*These are illustrations, not recordings. The LCD text is taken from the firmware, and long waits are shortened.*

## Dashboard

![Dashboard recording: upload, preview and hardware status](docs/images/dashboard.gif)

*Recorded from this repository's code with sample files and simulated hardware readings.* Try it without any hardware:

```bash
pip install -r pi/requirements.txt
python3 pi/tests/demo_server.py    # http://127.0.0.1:8000, login demo / demo
```

## Architecture

```mermaid
flowchart LR
    User["Browser<br/>LAN or Tailscale"] --> App
    subgraph Pi["Raspberry Pi 3B+"]
        App["File app<br/>FastAPI"]
        Daemon["Link daemon<br/>unlock, audits, lockdown"]
    end
    subgraph Guard["ESP32 guard"]
        FSM["State machine<br/>disk key, reset portal"]
    end
    Sensors["Tamper, light, motion"] --> FSM
    Daemon <-->|"HMAC-signed UART"| FSM
    Daemon --> App
    App <--> Disk[("1 TB disk<br/>LUKS2")]
    FSM --> Relays["Opto-isolated relays"]
    Relays -->|"5.2 V"| Pi
    Relays -->|"5.03 V"| Disk
    Supply["12 V adapter<br/>2S battery backup"] --> Relays
    Supply -->|"5 V, always on"| Guard
```

The [architecture document](docs/architecture.md) covers trust boundaries, network design and optimisation.

| Event | Response |
|---|---|
| Power on | Sensor check, disk on, Pi on, key released, disk unlocked, audits run, app starts |
| Case opened, light or motion | Disk locked, Pi shut down, both relays opened; stays locked until reset |
| Unknown USB device, new network interface, changed program file | Disk locked and unpowered; Pi stays on for investigation |
| Mains lost | Battery takes over through the diodes |
| Maintenance | Transfers finish, clean shutdown, sensors disarmed for a limited time |

## Engineering highlights

| Problem | Solution |
|---|---|
| Relays would not switch reliably from 3.3 V, then chattered with transistor drivers | Opto-isolated module with separate logic and coil supplies, driven directly by the ESP32 |
| Disk spin-up browned out the Pi | Separate relay, boost and buck supply for the disk |
| Battery voltage sags under load | Boost to 14 V first, then step down to a steady 5 V |
| The Pi's serial pin was shorted to ground | Moved the link to a CP2102 USB adapter, pinned to one USB socket |
| AES was slower than the disk | Benchmarked and chose Adiantum: 137.8 MiB/s against 26.4 |
| The security scan delayed every boot | Fast targeted checks at boot; the full scan is run on demand |
| The daemon could be cut off from the guard while busy | Telemetry moved to its own thread, so replies never wait |

The full stories, including what failed first, are in the **[engineering log](docs/engineering-log.md)**.

## What this project covers

| Area | Work |
|---|---|
| Power electronics | Dual-source supply, battery backup, separate regulated branches, start-up sequencing |
| Embedded firmware | State machine, sensors, displays, flash storage, Wi-Fi portal |
| Hardware security | Independent guard, intrusion sensing, physical power isolation, latched alarms |
| Software security | Disk encryption, signed protocol, key wrapping, system audits, service sandboxing |
| Networking | Private remote access, isolated maintenance network, no open router ports |
| Performance | Cipher benchmarking, caching, background telemetry, fast boot checks |

## Documentation

| | |
|---|---|
| [Architecture](docs/architecture.md) | Trust boundaries, security layers, network and optimisation |
| [Build process](docs/build-process.md) | Component selection, breadboard, perfboard, assembly and a photo of the build |
| [Engineering log](docs/engineering-log.md) | Problems, causes, fixes and design decisions |
| [Hardware](docs/hardware.md) | Parts, schematic, pin map and power design |
| [Protocol](docs/protocol.md) | Serial messages and key release |
| [Operation](docs/operation.md) | Guard states, alarms, maintenance and reset |
| [Security](docs/security.md) | What it protects against, and what it doesn't |
| [Testing](docs/testing.md) | What was tested, where, and what wasn't |

## Build one

1. Wire the circuit in [hardware](docs/hardware.md).
2. [Flash and provision the guard](firmware/README.md).
3. [Install the Pi software and format the disk](pi/README.md). **Formatting erases the disk.**

Keep offline copies of both keys.

```
firmware/     ESP32 guard (Arduino C++)
pi/app/       File app and dashboard (FastAPI, plain JavaScript)
pi/link/      Link daemon, audits and admin commands (Python)
pi/configs/   systemd, udev and example settings
pi/tests/     Tests, guard simulator and demo server
docs/         Documentation and images
```

## Status and limits

The hardware was built and worked. The firmware is the final v3.3.1. The Pi code was recovered from saved copies and then fixed, and this exact version [has not been run on the Pi](pi/README.md#recovered-code).

- The ESP32 flash is not encrypted, so someone with the whole box and the right tools could read the key.
- The key is in the Pi's memory while the disk is unlocked.
- There is one disk, so keep backups.
- There is no graceful shutdown on low battery yet.

## About this project

Latchkey is designed and built by **[Anirudh Girish](https://github.com/AnirudhGirish)**. The concept, system architecture, security model and engineering decisions are mine. So is all of the hardware: component selection, power design, breadboard testing, perfboard soldering and assembly.

I used AI tools to speed up parts of the firmware and Pi software, working to my design.

Released under the [MIT License](LICENSE).
