# OT, ICS & SCADA

[← All categories](../README.md) · Part III — Specialized domains · 9 attacks

Operational technology (OT), industrial control systems (ICS) and SCADA run physical processes — power grids, water treatment, pipelines, manufacturing lines and safety systems — so a compromise here can cause outages, equipment damage, environmental harm or loss of life, not just data loss. Most of these environments were designed for reliability on trusted, isolated networks: industrial protocols carry commands without authentication, controllers accept logic changes from anyone who can reach them, and assets stay in service for decades without patches. The common root cause is implicit trust combined with eroding isolation, as IT connectivity, remote vendor access and shared credentials bridge into networks that were never built to resist an adversary.

```mermaid
flowchart TB
    OT["OT, ICS and SCADA attacks"]
    OT --> ENTRY["Entry and pivot"]
    OT --> CTRL["Control layer manipulation"]
    OT --> IMPACT["Process and safety impact"]
    ENTRY --> E1["IT-to-OT lateral movement"]
    ENTRY --> E2["Third-party remote access abuse"]
    ENTRY --> E3["Historian and data diode bypass"]
    ENTRY --> E4["Engineering workstation compromise"]
    CTRL --> C1["Unauthenticated industrial protocol commands - Modbus, DNP3"]
    CTRL --> C2["PLC logic and firmware manipulation"]
    CTRL --> C3["HMI compromise"]
    IMPACT --> I1["Safety instrumented system attacks"]
    IMPACT --> I2["OT ransomware and wipers"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Unauthenticated industrial protocol commands (Modbus, DNP3)](01-unauthenticated-industrial-protocol-commands-modbus-dnp3.md) | Critical | Classic industrial protocols such as Modbus/TCP and DNP3 were designed for closed serial networks and have no built-in authentication: any host that can reach a controller on TCP 502 or 20000 can read values and, more importantly, write setpoints, force coils or issue operate and restart commands. |
| [PLC logic and firmware manipulation](02-plc-logic-and-firmware-manipulation.md) | Critical | Programmable logic controllers execute logic that directly drives pumps, valves, motors and breakers. |
| [HMI compromise](03-hmi-compromise.md) | High | The human-machine interface (HMI) is where operators see and command the process, so whoever controls it can issue legitimate-looking commands or hide what is really happening. |
| [IT-to-OT lateral movement](04-it-to-ot-lateral-movement.md) | Critical | Most OT intrusions start in the corporate IT network: phishing, a vulnerable VPN or a ransomware foothold, followed by a move across the IT/OT boundary through shared accounts, dual-homed hosts, file shares or loosely filtered firewall rules. |
| [Safety instrumented system attacks](05-safety-instrumented-system-attacks.md) | Critical | A safety instrumented system (SIS) is the independent layer that brings a process to a safe state when it goes out of bounds, preventing explosions, toxic releases and loss of life. |
| [Engineering workstation compromise](06-engineering-workstation-compromise.md) | Critical | An engineering workstation (EWS) is the Windows machine that holds the vendor programming software, PLC/SIS project files and the network reach needed to download logic to controllers. |
| [Third-party remote access abuse](07-third-party-remote-access-abuse.md) | Critical | OEMs, integrators and maintenance contractors routinely need remote access to industrial systems, and that access is often provided by always-on VPNs, shared accounts, cellular modems or desktop-sharing tools that bypass the site's security architecture. |
| [Historian and data diode bypass](08-historian-and-data-diode-bypass.md) | High | Process historians collect time-series data from controllers and HMIs and are the main reason OT networks talk to IT at all: business users, analytics and cloud platforms all want that data. |
| [OT ransomware and wipers](09-ot-ransomware-and-wipers.md) | Critical | Ransomware and wipers that reach OT encrypt or destroy the Windows systems that operators and engineers depend on — HMIs, SCADA servers, historians, engineering workstations — causing loss of view and loss of control even when the controllers themselves keep running. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
