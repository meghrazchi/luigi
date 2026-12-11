# Wireless

[← All categories](../README.md) · Part II — Common attacks · 12 attacks

Wireless attacks exploit the open medium and historically weak 802.11/Bluetooth protections
to eavesdrop, impersonate networks, or disrupt connectivity.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Evil twin AP](01-evil-twin-ap.md) | High | An evil twin is an attacker-controlled access point that mimics a legitimate SSID so clients connect through it. |
| [Wi-Fi deauthentication](02-wi-fi-deauthentication.md) | Medium | Classic 802.11 management frames such as deauthentication and disassociation were unauthenticated, so anyone in range can forge them to knock clients off a network. |
| [WPA/WPA2 handshake cracking](03-wpa-wpa2-handshake-cracking.md) | High | On WPA/WPA2-Personal networks, anyone in range can capture the 4-way handshake (passively, or by forcing a reconnect) and then guess the passphrase offline at GPU speed with no further interaction with the network. |
| [WPS PIN attack](04-wps-pin-attack.md) | High | Wi-Fi Protected Setup (WPS) lets a device join with an 8-digit PIN instead of the passphrase. |
| [Bluetooth attacks](05-bluetooth-attacks.md) | High | Bluetooth stack bugs and pairing weaknesses let attackers within radio range take over devices or downgrade encryption. |
| [Rogue access point](06-rogue-access-point.md) | High | A rogue access point is an unauthorized AP attached to the corporate network, whether a careless employee's consumer router or an attacker's implant. |
| [KRACK and FragAttacks](07-krack-and-fragattacks.md) | High | KRACK (Key Reinstallation Attacks, 2017) and FragAttacks (Fragmentation and Aggregation Attacks, 2021) are two families of flaws in the IEEE 802.11 standard and its implementations, both published by Mathy Vanhoef. |
| [PMKID attack](08-pmkid-attack.md) | High | The PMKID attack, published in 2018 by the hashcat project, recovers a value from a WPA/WPA2-Personal access point that can be cracked offline to reveal the pre-shared key. |
| [Karma and probe-request attacks](09-karma-and-probe-request-attacks.md) | Medium | Wi-Fi clients remember networks they have joined and look for them using probe requests. |
| [WPA3 Dragonblood](10-wpa3-dragonblood.md) | Medium | Dragonblood is a set of weaknesses in WPA3-Personal's Simultaneous Authentication of Equals (SAE, the "Dragonfly" handshake) and in EAP-pwd, published by Mathy Vanhoef and Eyal Ronen in 2019. |
| [Captive portal bypass](11-captive-portal-bypass.md) | Medium | Captive portals gate guest and hotspot Wi-Fi behind a sign-in, payment or terms page, but they usually identify the client only by MAC and IP address and often leave some traffic open before sign-in. |
| [Zigbee and Z-Wave attacks](12-zigbee-and-z-wave-attacks.md) | High | Zigbee (IEEE 802.15.4) and Z-Wave (sub-GHz) are low-power mesh protocols used in smart buildings, door locks, alarm sensors, lighting, HVAC and smart meters. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
