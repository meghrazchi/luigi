# Physical security

[← All categories](../README.md) · Part III — Specialized domains · 8 attacks

Physical security attacks bypass digital controls by going after the facility, the hardware and the people in it: cloning access credentials, defeating doors and locks, reading screens and paper, planting devices on the network, or simply walking away with a laptop. They matter because physical access often defeats logical controls outright. A device on an internal switch port sits inside the perimeter, an unlocked session already carries an authenticated user, and discarded paper is not covered by any DLP tool. The common root cause is treating the building and its endpoints as trusted by default, using legacy credential technology, unmonitored doors and ports, and unencrypted or unlocked devices, instead of applying defense in depth to the physical layer as well.

```mermaid
flowchart TD
    ROOT["Physical security"]
    ROOT --> ENTRY["Facility entry"]
    ROOT --> INFO["Information observation and disposal"]
    ROOT --> DEV["Devices and network ports"]
    ENTRY --> E1["Badge cloning"]
    ENTRY --> E2["Physical access control system compromise"]
    ENTRY --> E3["Lock and door bypass"]
    INFO --> I1["Dumpster diving"]
    INFO --> I2["Shoulder surfing"]
    DEV --> D1["Rogue network implants - drop boxes"]
    DEV --> D2["Lost or stolen devices"]
    DEV --> D3["Unattended unlocked workstations"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Badge cloning](01-badge-cloning.md) | High | Badge cloning is copying the credential data from an employee's access card onto another card or device so that the reader treats the copy as the original. |
| [Dumpster diving](02-dumpster-diving.md) | Medium | Dumpster diving is recovering useful information from an organization's discarded paper, media and equipment: printouts, sticky notes, org charts, invoices, old drives and phones. |
| [Shoulder surfing](03-shoulder-surfing.md) | Medium | Shoulder surfing is observing someone's screen, keyboard, phone or paperwork to capture passwords, PINs, one-time codes or sensitive data, either in person or through cameras and video calls. |
| [Rogue network implants (drop boxes)](04-rogue-network-implants-drop-boxes.md) | High | A drop box is a small covert device, such as a single-board computer, a disguised power adapter or an inline tap, that an intruder or insider connects to an internal network port or places between a device and its port, giving the attacker a persistent foothold from outside, often over a cellular modem or outbound tunnel. |
| [Lost or stolen devices](05-lost-or-stolen-devices.md) | High | Laptops, phones, tablets, USB drives and backup media are regularly lost in transit or stolen from cars, homes and offices. |
| [Physical access control system compromise](06-physical-access-control-system-compromise.md) | High | A physical access control system (PACS) is the chain of card readers, door controllers, management servers and databases that decides who may open which door. |
| [Lock and door bypass](07-lock-and-door-bypass.md) | High | Lock and door bypass covers getting through a door without a valid credential or key by defeating the lock, the latch, the door hardware or the exit mechanism rather than the access control logic. |
| [Unattended unlocked workstations](08-unattended-unlocked-workstations.md) | Medium | An unattended unlocked workstation is a computer left signed in and unlocked while its user is away, giving anyone nearby the user's full access: email, files, internal apps, saved browser sessions and any admin rights. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
