# Physical access control system compromise

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Badge cloning](01-badge-cloning.md), [Lock and door bypass](07-lock-and-door-bypass.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Use of components with known vulnerabilities](../17-other/09-use-of-components-with-known-vulnerabilities.md), [Bus sniffing CAN/I2C/SPI](../07-embedded-iot-radio/04-bus-sniffing-can-i-c-spi.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md)
> **Standards:** CWE-1263 / CWE-1393 / NIST SP 800-53 PE-3, PE-6 / NIST SP 800-116 / ISO/IEC 27001:2022 A.7.2, A.7.4

## 1. Summary

A physical access control system (PACS) is the chain of card readers, door controllers, management servers and databases that decides who may open which door. Compromising it, by tapping the reader-to-controller wiring, abusing exposed controllers or management software, or tampering with its database, lets an attacker grant themselves access, open doors remotely, or erase the audit trail. The control that matters most is treating the PACS as a critical system: encrypted and authenticated reader links (OSDP Secure Channel instead of Wiegand), controllers and servers on an isolated, monitored network with no default credentials, and patched, access-controlled management software.

## 2. How the attack works

A typical PACS has readers at doors, wired to controllers (often in ceilings or closets), which talk over IP to a central server with a database of cardholders and permissions, and an operator workstation. Each link and component is a potential target.

Main weakness areas:
- **Reader-to-controller wiring.** Many installed readers use the Wiegand interface, a unidirectional, unencrypted protocol. Anyone who can reach the wiring behind the reader can observe credential data in transit or inject data, regardless of how secure the card itself is. Readers are mounted on the unsecured side of the door, so the wiring is often reachable.
- **Reader tampering.** Removing the reader may expose wiring or allow the door strike to be triggered if lock wiring is on the outside or tamper switches are not monitored.
- **Controllers on the network.** Door controllers are embedded devices, often with web interfaces, legacy protocols and default credentials, sometimes reachable from user networks or even the internet. Vulnerabilities in controller firmware have allowed unauthenticated door unlocking.
- **Management server and database.** The PACS application often runs on a Windows server with a SQL database. Compromise through normal IT attack paths lets an attacker add a cardholder, grant permissions or delete logs.
- **Integration and cloud.** Cloud-hosted PACS, mobile credential platforms and integrations with HR, visitor management and video systems add API keys and admin portals to protect.
- **Insecure OSDP deployments.** OSDP without Secure Channel, or using the well-known default install key permanently, provides little more protection than Wiegand.

Why it matters: PACS compromise defeats the entire physical layer at once and can hide itself by altering logs. These systems are often owned by facilities, installed by integrators, and fall outside IT patching and monitoring.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker targets PACS"] --> B["Reader wiring tapped or reader removed"]
    A --> C["Controller reached over network"]
    A --> D["PACS server or operator account compromised"]
    B --> E["Credentials captured or door triggered"]
    C --> E
    D --> F["Cardholders or permissions altered and logs erased"]
    E --> G["Unauthorized physical entry"]
    F --> G
    OSDP["OSDP Secure Channel with unique keys"] -.blocks.-> B
    TMP["Monitored tamper switches and secure-side door wiring"] -.blocks.-> B
    ISO["Isolated PACS network with allowlisted flows"] -.blocks.-> C
    HARD["No default creds and patched firmware"] -.blocks.-> C
    PAM["MFA and least privilege for PACS operators"] -.blocks.-> D
    LOG["Logs forwarded to SIEM off the PACS"] -.blocks.-> F
    B --> D1["Detect: reader tamper and offline alarms"]
    F --> D2["Detect: permission changes outside change window"]
```

## 4. Threat model

- **Preconditions:** readers use Wiegand or OSDP without Secure Channel; reader tamper is not monitored; controllers or servers are reachable from user or external networks; default or shared operator credentials; unpatched PACS software; logs stored only on the PACS.
- **Assets at risk / impact:** all doors under PACS control, cardholder personal data and photos, audit trails, integrated video and alarm systems; follow-on access to data centers and network rooms.
- **Affected environments:** on-premises PACS (server plus controllers), cloud-managed PACS, multi-tenant buildings, campuses, critical infrastructure sites.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Reader link | OSDP v2 with Secure Channel and unique keys; retire Wiegand | Prevent | P1 |
| Reader | Tamper switches monitored; door strike wiring and controllers on secure side | Prevent/Detect | P1 |
| Network | PACS on dedicated VLAN/segment with firewall allowlist | Prevent | P1 |
| Controllers | Change default credentials, disable unused services, patch firmware | Prevent | P1 |
| Server | Harden and patch OS, database and PACS software; EDR | Prevent | P1 |
| Identity | Named operator accounts, MFA, role-based permissions | Prevent | P1 |
| Change control | Dual approval for high-security permission grants | Prevent | P2 |
| Logging | Forward PACS events and admin audit to SIEM | Detect | P1 |
| Vendor | Integrator remote access via controlled, logged path | Prevent | P2 |
| Response | PACS compromise playbook including manual lockdown | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory readers, controllers, servers, operator workstations, firmware and software versions, and the reader interface in use (Wiegand, OSDP, OSDP Secure Channel).
- Map PACS network flows; scan (authorized) for controllers reachable from user VLANs or the internet.
- Review operator accounts: shared logins, default passwords, permission levels, MFA.
- Check whether reader tamper and controller enclosure tamper inputs are wired and alarmed.
- Review integrator remote access arrangements and vendor advisories for the installed products.

### Phase 2 — Implement

1. **Upgrade reader links to OSDP Secure Channel.** Replace or reconfigure readers and controllers to use OSDP v2 with Secure Channel enabled, and load unique Secure Channel Base Keys per installation. Do not leave readers in install mode with the default key after commissioning.
2. **Physical hardening at the door.** Ensure readers have tamper switches wired to monitored inputs; keep controllers and lock power on the secure side of the door; use conduit for exposed cabling.
3. **Isolate the PACS network.** Place controllers, servers and operator stations in a dedicated segment; allow only the required flows. Illustrative firewall intent:

```text
# PACS segment policy (illustrative, adapt to your firewall syntax)
allow  pacs-server      -> pacs-controllers   tcp vendor-ports     # management
allow  pacs-controllers -> pacs-server        tcp vendor-ports     # events
allow  pacs-operators   -> pacs-server        tcp 443              # client
allow  pacs-server      -> siem-collector     tcp 6514             # syslog over TLS
allow  pacs-server      -> hr-integration     tcp 443              # leaver feed
deny   any              -> pacs-controllers   any                  # everything else
deny   pacs-segment     -> internet           any
```

4. **Harden controllers.** Change default passwords, disable unused web, telnet and discovery services, enable encrypted controller-server communications where supported, and apply vendor firmware updates under change control.
5. **Harden the PACS server.** Treat it like a tier-1 server: supported OS, regular patching, EDR, database not exposed, backups protected, local admin restricted.
6. **Operator access.** Named accounts with MFA (or SSO with MFA), least-privilege roles separating day-to-day badge issuance from system configuration, and dual approval for adding access to critical areas.
7. **Logging.** Forward PACS events (access, door alarms, tamper, operator changes) to the SIEM so evidence survives a compromise of the PACS itself.
8. **Vendor access.** Replace always-on integrator remote access with on-demand, MFA-protected, recorded sessions.

### Phase 3 — Roll out

- **Pilot:** OSDP Secure Channel on a few high-value doors; segment one site's PACS.
- **Broad:** reader replacement prioritized by door criticality; segmentation and logging at all sites.
- **Enforce:** quarterly PACS configuration and account review; firmware patch cadence agreed with integrator.
- **Compatibility risks:** older controllers may not support OSDP Secure Channel; segmentation can break integrations with HR, video and elevator systems. **Rollback:** keep a commissioning plan per door to revert to the previous reader configuration; firewall changes staged with logging-only rules first.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| PACS inventory and risk assessment | Physical security / IT security | M |
| Reader and controller upgrades | Facilities / integrator | L |
| Network segmentation | Network engineering | M |
| Server hardening and patching | Infrastructure team | M |
| Operator identity and MFA | IAM team | S |
| SIEM integration and alerts | SOC | S |

## 7. Verification and testing

- **Configuration review:** controller and reader configuration reports show OSDP Secure Channel active with non-default keys on every reader.
- **Tamper test:** remove a test reader cover during an agreed test window and confirm a tamper alarm reaches the monitoring station and SIEM.
- **Network test:** an authorized scan from user VLANs confirms controllers and the PACS server are unreachable except via allowed flows.
- **Account review:** no shared or default accounts; all operators use MFA.
- **Log integrity:** confirm PACS operator changes appear in the SIEM within minutes.
- **Authorized assessment:** commission an in-scope assessment of the PACS by a qualified tester, coordinated with the integrator.

## 8. Detection and monitoring

**Log sources:** PACS event and audit logs, controller syslog, reader tamper and offline alarms, PACS server Windows and database logs, firewall logs for the PACS segment.

**Key signals:**
- Reader tamper or communication-loss events, especially outside working hours.
- Cardholder creation or permission changes outside change windows, by unusual operators, or granting access to critical areas.
- Door unlock commands issued from software rather than by a badge.
- Connections to controllers from any host other than the PACS server.

```spl
index=pacs sourcetype=pacs:audit (action="cardholder_create" OR action="access_level_change")
| eval hour=strftime(_time, "%H")
| where hour < 7 OR hour > 19 OR match(access_level, "(?i)datacenter|mdf|server")
| table _time operator action cardholder access_level workstation
```

The index, sourcetype and field names are placeholders.

**Expected false positives:** legitimate after-hours changes by security staff, bulk imports from HR, maintenance work causing reader offline events.

## 9. Incident response playbook

1. **Triage:** validate the alert with the monitoring station; review CCTV and the PACS audit trail; check SIEM copies of logs against the PACS for deletions.
2. **Contain:** disable suspicious cardholders and operator accounts; place affected doors in lockdown or guard them; isolate compromised controllers or servers from the network.
3. **Scope:** identify all permission changes and door events in the compromise window; check physical areas accessed for implants or theft.
4. **Eradicate:** reimage the PACS server if compromised, reflash controllers to known-good firmware, rotate operator credentials, integration keys and OSDP keys.
5. **Recover:** restore the cardholder database from a verified backup, reconcile permissions with HR and area owners, and return doors to normal operation.
6. **Lessons learned:** close the access path (wiring, network exposure, credential), and update segmentation and monitoring.

## 10. Implementation checklist

- [ ] PACS components, firmware and reader interfaces inventoried
- [ ] OSDP v2 Secure Channel with unique keys on all readers; Wiegand retired
- [ ] Reader and enclosure tamper inputs monitored
- [ ] Controllers and lock power on the secure side of doors
- [ ] PACS on an isolated segment with allowlisted flows
- [ ] Default credentials removed and firmware patched on controllers
- [ ] PACS server hardened, patched and covered by EDR
- [ ] Named operator accounts with MFA and role separation
- [ ] PACS events and admin audit forwarded to SIEM
- [ ] Integrator remote access on-demand and recorded
- [ ] PACS compromise playbook including manual lockdown

## 11. References

- NIST SP 800-116 Rev. 1 — Guidelines for the Use of PIV Credentials in Facility Access
- NIST SP 800-53 Rev. 5 — PE-3 Physical Access Control, PE-6 Monitoring Physical Access, SC-7 Boundary Protection
- Security Industry Association — Open Supervised Device Protocol (OSDP), IEC 60839-11-5
- IEC 60839-11-1 — Electronic access control systems: system and components requirements
- CISA guidance on securing physical access control and building systems
- ISO/IEC 27001:2022 Annex A 7.2 Physical entry, 7.4 Physical security monitoring
- MITRE CWE-1263 Improper Physical Access Control and CWE-1393 Use of Default Password
