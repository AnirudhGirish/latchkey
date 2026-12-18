# Architecture

I started with one question: if the networked computer is the part most likely to be attacked, why should it hold the key? Everything here follows from that.

## Trust boundaries

```mermaid
flowchart TB
    subgraph Z1["Exposed: the network"]
        Browser["Browser"]
    end
    subgraph Z2["Useful, not fully trusted: Raspberry Pi"]
        App["File app<br/>unprivileged and sandboxed"]
        Daemon["Link daemon<br/>root"]
    end
    subgraph Z3["Trusted: ESP32 guard"]
        Key["Disk key"]
        Power["Power control"]
        Portal["Maintenance and reset portal"]
    end
    Browser -->|"HTTPS over Tailscale,<br/>or HTTP on the LAN"| App
    Daemon -->|"starts and stops"| App
    Daemon <-->|"signed serial messages"| Key
    Power -->|"relays"| Z2
    Person["Person at the box"] -->|"button, then temporary Wi-Fi"| Portal
```

| Part | Can do | Cannot do |
|---|---|---|
| File app | Serve files while the disk is open | Unlock the disk or reach the guard |
| Pi | Ask for the key, raise an alarm | Read the key from its own storage, override a relay, clear an alarm |
| Guard | Release the key, cut power, hold an alarm | Read the files, or be reached from the home network |

## Security in layers

| Layer | Protection |
|---|---|
| Enclosure | Tamper switch, light sensor and motion sensor |
| Power | The guard controls separate normally-open relays for the Pi and the disk |
| Storage | LUKS2 encryption, with the key stored only on the guard |
| Serial link | HMAC-SHA256 on each message, single-use random numbers, and a key wrapped for one request |
| Operating system | USB, network, file and process checks; locked memory for the link daemon |
| Application | Read-only system, no capabilities, login rate limit, path checks |
| Network | Tailscale for remote access, so no router ports are opened |

Hardware and software back each other up. The Pi can lock the disk cleanly but could be compromised. The guard can't lock the disk itself, but it can remove the power. An alarm uses both: a clean lock first, then a power cut whether or not the Pi answers.

### Two kinds of alarm

- **Physical alarm:** someone is at the box. Lock the disk, shut the Pi down and cut all power.
- **Software alarm:** something is wrong on the Pi. Lock the disk and cut its power, but leave the Pi running so it can be investigated.

## Network and connectivity

| Connection | Used for | Protection |
|---|---|---|
| Tailscale | Remote access | Private encrypted network, HTTPS, no port forwarding |
| Home LAN | Local access | Password and rate limit; plain HTTP, so Tailscale is the safer route |
| Guard Wi-Fi `NAS-Sec` | Maintenance and reset | WPA2, opened by a physical button, closes after 3 minutes without a login |
| USB serial | Pi and guard | Signed messages, adapter tied to one USB socket |

The guard's Wi-Fi is never joined to the home network. Maintenance needs someone standing at the box, so a compromised Pi can't disarm it.

The app's health check answers only to the Pi itself and rejects forwarded requests.

## Optimisation

The Pi 3B+ has 1 GB of memory, USB 2.0 and no AES hardware, so I designed around those limits.

| Limit | Choice |
|---|---|
| Slow AES | Adiantum at 137.8 MiB/s instead of AES-XTS at 26.4 |
| 1 GB of memory | One server process, compressed swap, and PBKDF2 for the random key |
| Many small disk calls | 4 MB upload and 8 MB download blocks |
| Repeated folder scans | File list kept in memory and updated on each change |
| Slow status commands | Collected by a background thread |
| SD card wear | Fewer writes, batched login records |
| CPU cost of ZIP files | Lowest compression level |

## When something fails

| Failure | Result |
|---|---|
| Guard loses power | Relays open and the loads turn off |
| Pi doesn't answer an alarm | Power is cut after 5 s |
| Serial link broken at start-up | The key is never released |
| Pi doesn't finish starting in 5 minutes | Disk is powered off |
| Mains lost | Battery takes over through the diodes |
| Link daemon restarts | It picks up the open disk without asking for the key |

See [security](security.md) for the limits of this design and the [engineering log](engineering-log.md) for how it got here.
