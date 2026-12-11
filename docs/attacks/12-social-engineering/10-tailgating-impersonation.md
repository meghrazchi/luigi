# Tailgating / impersonation

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Pretexting](../12-social-engineering/06-pretexting.md), [Baiting (USB drop)](../12-social-engineering/07-baiting-usb-drop.md), [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md), [NFC / RFID relay](../07-embedded-iot-radio/08-nfc-rfid-relay.md), [Rogue access point](../13-wireless/06-rogue-access-point.md)
> **Standards:** MITRE ATT&CK T1200 (Hardware Additions) for post-entry device implants · NIST SP 800-53 PE-3 (Physical Access Control)

## 1. Summary
Tailgating is following staff through secure doors; impersonation is posing as a worker, courier, or contractor to gain physical access. Holding a box or wearing a vendor uniform exploits politeness and routine. The control that matters most is **access control that enforces one-person-per-badge at sensitive entrances (turnstiles/mantraps with anti-passback)**, backed by a visitor process and a culture that makes challenging unbadged people normal — and by limiting what an intruder can reach once inside.

## 2. How the attack works
An attacker follows staff through secure doors or poses as a worker to gain physical access.

Holding a box, carrying coffee, or wearing a vendor or delivery uniform exploits politeness and routine — people hold doors. Once inside, the attacker reaches unlocked workstations, live network ports, printers, or server rooms, and may plant devices (rogue access points, network implants, keyloggers) or steal equipment and documents.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Pose as courier, contractor, or employee"] --> A2["Follow badge holder through door"]
    A2 --> A3["Move freely inside"]
    A3 --> A4["Use unlocked workstation or network port"]
    A3 --> A5["Enter server room or plant device"]
    C1["Visitor pre-registration, ID check, escort"] -.blocks.-> A1
    C2["Turnstiles or mantraps with tailgate detection, anti-passback"] -.blocks.-> A2
    C3["Visible badges and challenge culture"] -.blocks.-> A3
    C4["Screen lock 900 s, 802.1X on wall ports"] -.blocks.-> A4
    C5["Locked closets and server rooms, separate access groups"] -.blocks.-> A5
    D1["Detect: door forced or held alarms, CCTV tailgate analytics"] -.detects.-> A2
    D2["Detect: logon in area user did not badge into"] -.detects.-> A4
```

## 4. Threat model
- **Preconditions:** single-door badge readers without anti-tailgating; weak visitor process; no badge-display norm; unlocked screens and live unauthenticated network ports.
- **Assets at risk / impact:** endpoints, network access, server/network rooms, documents, equipment; safety of staff.
- **Affected environments:** offices, data centres, branch sites, shared buildings with multiple tenants.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| PACS | Anti-passback, door-forced-open and door-held-open alarms | Prevent/Detect | P1 |
| Physical | Optical turnstiles or mantraps with tailgate detection at sensitive entrances | Prevent | P1 |
| Visitor mgmt | Pre-registration, ID check, distinct time-limited badges, escort, badge return | Prevent | P1 |
| People | Visible badges; challenge/escort script | Prevent | P2 |
| IT | Screen lock ≤ 900 s; 802.1X on wall ports | Prevent | P1 |
| Physical | Locked network closets/server rooms with separate access groups | Prevent | P1 |
| Monitoring | PACS alarms, CCTV analytics, badge/logon correlation | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Walk each site: which entrances are single doors, which have turnstiles, which doors are propped open routinely?
- Export PACS configuration: anti-passback enabled? held-open alarm thresholds? who is in server-room access groups?
- Check screen-lock GPO and which wall ports are live without 802.1X.

### Phase 2 — Implement
1. **PACS configuration:** anti-passback, door-forced-open and door-held-open alarms (e.g., 30-second held-open threshold on sensitive doors), and optical turnstiles or mantraps with tailgate detection at sensitive entrances.
2. **Visitor management:** pre-registration, ID check, visually distinct time-limited visitor badges, mandatory escorts, and badge return at exit.
3. **Badge culture:** require visible badges, and train and empower staff to challenge or escort unbadged people with a simple script ("Hi, can I help you find someone? I'll walk you to reception.").
4. **Limit reach — screen lock:** GPO "Interactive logon: Machine inactivity limit" = 900 seconds or less.
```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
  InactivityTimeoutSecs = 900 (DWORD)
```
5. **Limit reach — 802.1X on wall ports** and locked network closets and server rooms with separate access groups.
```text
! Cisco IOS access port with 802.1X and MAB fallback
interface GigabitEthernet1/0/10
 switchport mode access
 switchport access vlan 20
 authentication port-control auto
 authentication order dot1x mab
 dot1x pae authenticator
 mab
 spanning-tree portfast
```
   Shut down unused ports (`shutdown`) and place them in an unused VLAN.

### Phase 3 — Roll out
- **Pilot:** anti-passback and held-open alarms on one site; 802.1X in monitor mode (`authentication open`) to find unauthenticated devices.
- **Broad:** all sites; visitor system rollout; badge-display policy communicated.
- **Enforce:** 802.1X closed mode; turnstiles at sensitive entrances. Rollback: PACS rule changes are reversible in the controller; 802.1X back to monitor mode. Risks: fire-code requirements for egress, accessibility for turnstiles (provide accessible gates with tailgate sensors), printers/IoT without 802.1X supplicants (use MAB with profiling).

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| PACS anti-passback and alarms | Physical security / facilities | M |
| Turnstiles / mantraps | Facilities + physical security | L |
| Visitor management | Reception / facilities | M |
| Screen-lock GPO | Endpoint engineering | S |
| 802.1X on wall ports | Network engineering | L |
| Challenge-culture training | Security awareness | S |

## 7. Verification and testing
- Commission authorized physical penetration tests (signed authorization letter carried by testers, scope agreed with facilities and legal).
- Review PACS configuration for anti-passback and alarm settings and access-group membership each quarter.
- `gpresult /h` confirms `InactivityTimeoutSecs` ≤ 900.
- Plug a test laptop without credentials into a wall port: it must land in a quarantine/guest VLAN or get no access (`show authentication sessions`).

## 8. Detection and monitoring
**Log sources:** PACS event logs, CCTV analytics, Windows logon events, NAC/RADIUS logs.
```spl
index=pacs event_type="access_granted"
| stats latest(_time) AS badge_time latest(site) AS badge_site BY user
| join type=inner user [ search index=wineventlog EventCode=4624 Logon_Type=2
    | lookup workstation_site host OUTPUT site AS logon_site
    | stats latest(_time) AS logon_time latest(logon_site) AS logon_site BY user ]
| where logon_site!=badge_site AND logon_time > badge_time
```
**Key signals:** forced or held-open doors, anti-passback violations, the same badge used at distant readers (impossible travel), CCTV tailgate analytics, workstation logons in areas the user did not badge into, unknown devices on 802.1X/MAB.
**False positives:** emergency evacuations, deliveries with authorized door holds, staff who badge in with colleagues during PACS outages.

## 9. Incident response playbook
1. **Triage:** confirm the intrusion via CCTV and PACS; determine areas accessed and time inside.
2. **Contain:** locate and escort the person out (security staff, not employees, handle confrontation; involve police if needed); disable any cloned or misused badge.
3. **Eradicate:** sweep accessed areas for planted devices (network implants, rogue APs, keyloggers); check switch logs for new MACs in the window.
4. **Recover:** reimage any workstation used while unattended; rotate credentials if screens were unlocked.
5. **Lessons learned:** fix the entrance or process exploited; recognise staff who challenged; refresh training.

## 10. Implementation checklist
- [ ] Anti-passback enabled on PACS
- [ ] Door-forced-open and held-open alarms configured and monitored
- [ ] Turnstiles/mantraps with tailgate detection at sensitive entrances
- [ ] Visitor pre-registration, ID check, escort, badge return
- [ ] Visible-badge policy and challenge script issued
- [ ] Screen lock ≤ 900 s enforced
- [ ] 802.1X enforced on wall ports; unused ports shut down
- [ ] Network closets and server rooms in separate access groups
- [ ] Quarterly PACS access-group review
- [ ] Authorized physical penetration test scheduled

## 11. References
- NIST SP 800-53 Rev. 5: PE-2 (Physical Access Authorizations), PE-3 (Physical Access Control), PE-6 (Monitoring Physical Access), PE-8 (Visitor Access Records)
- NIST SP 800-116 Rev. 1, Guidelines for the Use of PIV Credentials in Facility Access
- CIS Microsoft Windows Benchmarks: Interactive logon: Machine inactivity limit
- IEEE 802.1X-2020, Port-Based Network Access Control
- ISO/IEC 27001:2022 Annex A 7 (Physical controls)
