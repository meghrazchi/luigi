# Firmware / hardware

[← All categories](../README.md) · Part I — Low-level attacks · 10 attacks

These attacks sit below the operating system, often requiring physical access or
supply-chain compromise. Because they run before or beneath the OS, they can be extremely
persistent and invisible to software-based defenses.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [UEFI / BIOS implants and firmware rootkits](01-uefi-bios-implants-and-firmware-rootkits.md) | Critical | A firmware implant is malicious code written into the SPI flash that holds a machine's UEFI/BIOS. |
| [Bootloader attacks (defeating secure boot)](02-bootloader-attacks-defeating-secure-boot.md) | Critical | Bootloader attacks subvert the Secure Boot chain — via a vulnerable but still-trusted signed bootloader, a verification flaw, or abused signing keys — to run unsigned code before the OS and defeat every protection above it. |
| [JTAG / SWD debug port access](03-jtag-swd-debug-port-access.md) | High | JTAG and SWD are a chip's manufacturing and debug interfaces; if left enabled on production hardware, anyone with brief physical access can halt the CPU, read and write all memory, and dump or replace the firmware — bypassing every software control. |
| [Chip glitching / fault injection](04-chip-glitching-fault-injection.md) | High | Fault injection deliberately disturbs a chip's supply voltage, clock, or exposes it to an electromagnetic or laser pulse at a precise moment so that one instruction misexecutes — turning a failed PIN or signature check into success, or unlocking a protected memory read. |
| [DMA attacks](05-dma-attacks.md) | High | Direct Memory Access lets peripherals read and write system RAM without the CPU mediating; a malicious device on a Thunderbolt, USB4 or PCIe port can therefore pull disk-encryption keys and credentials from memory, or patch the kernel, in seconds — even on a locked screen. |
| [Cold boot attacks](06-cold-boot-attacks.md) | High | A cold boot attack recovers secrets, most importantly full-disk-encryption keys, from DRAM after the machine loses power, because memory contents persist for seconds to minutes (longer when chilled). |
| [System Management Mode (SMM) attacks](07-system-management-mode-smm-attacks.md) | Critical | System Management Mode is an x86 CPU mode more privileged than the kernel or hypervisor ("ring -2"), running firmware code from protected SMRAM that the OS cannot inspect. |
| [Power / EM side-channel analysis (SPA / DPA)](08-power-em-side-channel-analysis-spa-dpa.md) | High | Power and electromagnetic side-channel analysis recovers secret keys by measuring a chip's power draw or EM emissions while it performs cryptography, with no software bug required. |
| [Evil maid attack](09-evil-maid-attack.md) | High | An evil maid attack uses brief, unsupervised physical access to an unattended device — classically a laptop left in a hotel room — to tamper with its boot chain or hardware so the disk-encryption secret is captured the next time the owner unlocks it. |
| [BadUSB / malicious peripheral](10-badusb-malicious-peripheral.md) | High | BadUSB is a class of attacks in which a USB device's controller firmware makes it present itself as something the host trusts by default — most often a keyboard that types commands at machine speed, or a network adapter that reroutes traffic. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
