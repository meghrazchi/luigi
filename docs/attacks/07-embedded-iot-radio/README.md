# Embedded / IoT / radio

[← All categories](../README.md) · Part I — Low-level attacks · 8 attacks

Embedded and IoT devices often ship with exposed debug interfaces, unencrypted storage, and
weakly protected wireless links. With physical access to the hardware or proximity to its
radio, an attacker can extract firmware, read secrets, or manipulate the device.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Serial (UART) console access](01-serial-uart-console-access.md) | High | Many embedded boards ship with a development UART console still enabled. |
| [Firmware dumping via SPI / I²C flash](02-firmware-dumping-via-spi-i-c-flash.md) | High | A device's firmware usually sits on an external SPI or I²C flash chip that anyone with physical access can read with an inexpensive programmer. |
| [RF replay / jamming / signal injection](03-rf-replay-jamming-signal-injection.md) | High | With an inexpensive software-defined radio, an attacker can record a wireless command (key fob, garage remote, sensor beacon) and replay it, jam a frequency to deny service, or inject crafted frames. |
| [Bus sniffing (CAN, I²C, SPI)](04-bus-sniffing-can-i-c-spi.md) | High | Internal buses such as CAN, I²C and SPI were designed for trusted enclosures, so frames carry no authentication and any node can transmit. |
| [Bluetooth / BLE attacks](05-bluetooth-ble-attacks.md) | High | Bluetooth and BLE stacks are large, historically buggy, and their pairing schemes have had protocol weaknesses. |
| [Wi-Fi attacks (deauth / evil twin / KRACK)](06-wi-fi-attacks-deauth-evil-twin-krack.md) | High | Classic 802.11 management frames were unauthenticated, so anyone could forcibly disconnect clients and lure them to an "evil twin" AP advertising the same SSID, often with a captive portal that phishes credentials. |
| [GPS spoofing](07-gps-spoofing.md) | High | Civilian GPS signals are unauthenticated and extremely weak at the receiver, so a transmitter broadcasting counterfeit satellite signals slightly stronger than the real ones can make a receiver compute a false position or a false time. |
| [NFC / RFID relay](08-nfc-rfid-relay.md) | Medium | Contactless cards and keys answer any reader in range. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
