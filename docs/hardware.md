# Hardware

![Schematic](images/schematic.svg)

## Parts

| Part | Qty | Purpose |
|---|---|---|
| Raspberry Pi 3B+ (1 GB) | 1 | File server |
| ESP32 DevKit (WROOM) | 1 | Guard |
| 2.5" 1 TB SATA HDD + JM20329 USB 2.0 bridge | 1 | Encrypted storage |
| 2-channel 5 V opto-isolated relay module, active-low | 1 | Switch Pi and disk power |
| LM2596 buck | 3 | 5 V logic, 5.2 V Pi, 5.03 V disk |
| XL6009 boost | 2 | 14 V intermediate rails |
| 12 V 5 A adapter | 1 | Main supply |
| 18650 cells, HW391 2S BMS, TP5100 charger | 2, 1, 1 | Battery backup |
| 1N5822 Schottky diode | 2 | Adapter/battery OR-ing |
| CP2102 USB-UART adapter | 1 | Serial link |
| PIR, LDR module, tamper switch | 1 each | Sensors |
| 16x2 I2C LCD | 3 | Status |
| PCF8574T board with 6 LEDs | 1 | Status lights |
| Buzzer, push button | 1 each | Alarm and operator input |

Capacitors: 1000 µF on the main rail and each 5 V output, 470 µF at the Pi's power pins, 100 µF and 470 µF at the charger input and output, and 100 nF on the sense pins.

## ESP32 pins

| GPIO | Connected to |
|---|---|
| 14 | Buzzer (active-low) |
| 16 (RX2) | CP2102 TXD |
| 17 (TX2) | CP2102 RXD, through 1 kΩ |
| 21 / 22 | I2C SDA / SCL |
| 25 | Disk relay |
| 26 | Pi relay |
| 27 | Tamper switch |
| 32 | LDR module |
| 33 | Push button |
| 34 | Battery voltage, 100k / 22k divider |
| 35 | PIR |
| 36 | Charger CHG pad, 100k / 100k divider |
| 39 | Adapter voltage, 100k / 22k divider |

I2C addresses: ESP status LCD `0x27`, Pi/disk LCD `0x26`, power LCD `0x25`, LED board `0x23`.

## Power

The adapter and battery each feed the main rail through a diode, so the higher voltage wins: about 12 V on mains, about 8 V on battery.

- **Logic rail:** one buck converter makes 5 V for the ESP32, sensors, displays and relay boards. It is always on.
- **Pi and disk branches:** relay, boost to 14 V, then buck to 5.2 V or 5.03 V. Boosting first keeps the 5 V output steady as the battery drains.

Each relay is wired **COM to the main rail and NO to the converter**, so a load is off unless the guard turns it on.

## Relay drive

<img src="images/relay-module.jpg" alt="Two-channel opto-isolated relay module" width="280">

The ESP32 drives the module's inputs directly, with no transistors. The module is active-low: pulling an input to ground turns that relay on.

- `VCC` gets 3.3 V, to match the ESP32 pins.
- `JD-VCC` gets 5 V, for the relay coils.

**Remove the `JD-VCC` to `VCC` jumper** (still fitted in the photo). Otherwise it connects 5 V to the ESP32's 3.3 V supply.

The firmware default, `RELAY_ACTIVE_HIGH 0`, matches this wiring. A wrong setting makes "off" turn the loads on, so test with the Pi and disk disconnected first. [Why this module was chosen](engineering-log.md#relays-that-would-not-switch-then-would-not-stop).

## Build notes

- **Give the disk its own supply.** Spinning it up from the Pi's USB port caused brown-outs. The red USB wire in the bridge cable is cut and the bridge's 5 V pad is fed from the disk converter. Data and ground stay connected.
- **Put 470 µF right at Pi header pins 2 and 6.** It absorbs short current spikes. Powering through the header bypasses the Pi's input protection, so set the converter voltage before connecting it.
- **Leave CP2102 VCC disconnected.** Connect only TX, RX and ground.
- **Keep the CP2102 in the same USB socket.** The Pi identifies it by socket and treats a move as an unknown device.
- **Check the CHG pad voltage before connecting GPIO36.** It was not measured on this build. With a 100k / 100k divider, anything above 6.6 V at the pad puts more than 3.3 V on the pin.
