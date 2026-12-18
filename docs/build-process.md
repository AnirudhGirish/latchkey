# From idea to finished build

I took the hardware from component selection to a working unit in an enclosure, by hand.

## 1. Choosing the parts

| Need | Choice | Reason |
|---|---|---|
| File server | Raspberry Pi 3B+ | Runs Linux and has enough speed for a USB 2.0 disk |
| Independent guard | ESP32 | Spare pins, flash for secrets, cryptography support and its own Wi-Fi |
| Steady power from a battery | XL6009 boost and LM2596 buck for each load | Holds the output as the battery drains |
| Backup power | 2S 18650 pack, BMS and TP5100 charger | Rechargeable, with cell protection |
| Source switching | 1N5822 Schottky diodes | Automatic, with no control logic |
| Serial link | CP2102 | Works around the Pi's damaged serial pin |
| Load switching | Opto-isolated relay module | Works directly from 3.3 V signals |
| Status | Three I2C LCDs and an LED board | Four devices on two wires |

## 2. Breadboard

I tested the design on a breadboard first, so wiring and parts could change easily.

## 3. Perfboard

I then moved the circuit to hand-soldered perfboard (zero PCB), split by job:

- Power input, battery charging and voltage sensing
- Boost and buck converters for the Pi and disk
- ESP32, its 5 V supply and the sensor connections

Soldered joints matter most on the disk supply, because a loose jumper can cut power in the middle of a write.

## 4. Assembly and bring-up

![The finished interior](images/build-annotated.jpg)

The disk and the Pi have their own supplies, and all grounds are common. The LCDs sit in cut-outs in the enclosure wall.

Bring-up exposed the problems that a diagram can't show: relay chatter, disk start-up current and a dead serial pin. The [engineering log](engineering-log.md) covers each one.

## What I would do next

- A custom PCB to replace the perfboard and most of the wiring
- ESP32 flash encryption and secure boot
- Graceful shutdown on low battery
- A second disk or automatic backups
