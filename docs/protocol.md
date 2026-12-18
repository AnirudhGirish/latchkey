# Serial protocol

The ESP32 and Pi talk over UART at 115200 baud. Each message is one ASCII line:

```
BODY*HMAC
```

`HMAC` is the HMAC-SHA256 of `BODY`, using a 256-bit pairing secret known only to the two boards. Messages with a bad HMAC are dropped without a reply.

| From | Message | Meaning |
|---|---|---|
| Pi | `HELLO` | Asks for the disk key; carries a fresh 8-byte nonce |
| ESP32 | `UNLOCK` | Disk key, wrapped for this request only |
| ESP32 | `PING` | Sent every 2 s |
| Pi | `PONG` | Reply within 1 s, with boot stage and telemetry |
| ESP32 | `STAT` | Sensors, relays, power and alarm state |
| ESP32 | `HALT` | Lock the disk: `MAINT`, `TAMPER`, `LIGHT`, `MOTION` or `QUAR` |
| Pi | `HALTED` | Disk is locked; echoes the `HALT` nonce |
| Pi | `ALERT` | `USB`, `NET`, `MAL` or `FS` problem, sent three times |

## Key release

```mermaid
sequenceDiagram
    participant P as Pi
    participant E as ESP32
    P->>E: HELLO (nonce)
    E->>E: Check HMAC, nonce and state
    E->>P: UNLOCK (wrapped key)
    P->>P: Unlock, check and mount disk
    P->>P: Run audits, start app
    P->>E: PONG (OK)
```

The key is wrapped with AES-256-CTR. The one-time wrapping key is an HMAC over the label `ENC` and both nonces. The guard releases the disk key only while waiting for the Pi or online, and at most three times per power cycle.

The Pi passes the key to `cryptsetup` on standard input, then wipes its own copy.
