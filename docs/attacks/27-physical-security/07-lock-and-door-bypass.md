# Lock and door bypass

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Tailgating and impersonation](../12-social-engineering/10-tailgating-impersonation.md), [Physical access control system compromise](06-physical-access-control-system-compromise.md), [Badge cloning](01-badge-cloning.md), [Rogue network implants (drop boxes)](04-rogue-network-implants-drop-boxes.md), [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md)
> **Standards:** CAPEC-390 Bypassing Physical Security / CAPEC-391 Bypassing Physical Locks / CWE-1263 / NIST SP 800-53 PE-3 / ISO/IEC 27001:2022 A.7.1, A.7.3

## 1. Summary

Lock and door bypass covers getting through a door without a valid credential or key by defeating the lock, the latch, the door hardware or the exit mechanism rather than the access control logic. Many doors that look secure fail on hardware details, such as an exposed latch, an exit sensor that can be triggered from outside, low-grade cylinders, or a door that is propped open. The control that matters most is a door hardware standard matched to the area's risk (protected latches, rated cylinders, correctly installed exit devices) backed by monitored door position switches that raise forced-open and held-open alarms someone actually responds to.

## 2. How the attack works

A door is only as strong as its weakest component: the frame, hinges, latch, strike, cylinder, exit hardware, and the sensors that report its state. Attackers look for the component that yields with the least effort and noise, and many bypass methods leave no trace and generate no alarm if the door is not monitored.

Categories of weakness (conceptual):
- **Latch and strike weaknesses.** Spring latches without deadlatch protection, gaps between door and frame, and missing latch guards let the latch be retracted from outside. Electric strikes and maglocks that fail open on power loss or have accessible wiring add risk.
- **Request-to-exit (REX) abuse.** Doors that unlock automatically when a motion sensor or exit bar detects someone on the inside can be triggered from outside through gaps, under the door or by influencing the sensor.
- **Exit hardware.** Panic bars and lever handles required for life safety can sometimes be operated from the outside through gaps if not shielded.
- **Low-security cylinders and padlocks.** Cylinders without resistance to picking, bumping or forced manipulation, and master-key systems with poor key control, including unrestricted keys that can be copied freely.
- **Hinges and frames.** Out-swinging doors with exposed, removable hinge pins; weak frames or glazing next to the lock.
- **Procedural bypass.** Doors propped open for deliveries or smoking breaks, fire exits used as shortcuts, and keys or codes shared widely.

Why it matters: a bypassed door gives undocumented access, leaving no badge event, often to back-of-house areas, network closets and server rooms where implants or theft follow. Life-safety codes require free egress, so physical security must be designed around these requirements, not against them.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker selects target door"] --> B["Weak hardware or procedure identified"]
    B --> C["Latch, REX, cylinder or propped door defeated"]
    C --> D["Door opens without valid credential"]
    D --> E["Access to restricted area"]
    E --> F["Theft, implant or data access"]
    STD["Door hardware standard by risk tier"] -.blocks.-> B
    LG["Latch guards and deadlatching"] -.blocks.-> C
    REX["REX sensors tuned and shielded"] -.blocks.-> C
    CYL["Rated high-security cylinders and key control"] -.blocks.-> C
    DPS["Door position switch with forced and held alarms"] -.blocks.-> E
    INNER["Inner layer: locked racks and cages"] -.blocks.-> F
    D --> D1["Detect: door forced-open alarm"]
    D --> D2["Detect: held-open alarm and CCTV"]
```

## 4. Threat model

- **Preconditions:** doors with unprotected latches, poorly configured REX, low-grade cylinders, exposed hinges or no door position monitoring; alarms not monitored or ignored; propped-door culture.
- **Assets at risk / impact:** data centers, network closets, labs, stock rooms, records storage, executive offices; follow-on theft, implants and tampering.
- **Affected environments:** office buildings, branch sites, shared buildings, warehouses, retail back-of-house, remote facilities and telecom cabinets.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Risk-tiered door hardware standard per area | Prevent | P1 |
| Latch | Deadlatching latches, latch guards, correct strike alignment | Prevent | P1 |
| Exit | REX sensors aimed and masked correctly; shielded exit hardware | Prevent | P1 |
| Cylinder | High-security cylinders (for example UL 437 or EN 1303 high grades) and restricted keyways | Prevent | P2 |
| Key control | Key register, restricted duplication, rekey on loss | Prevent | P2 |
| Hinges/frame | Security hinges or non-removable pins on out-swinging doors | Prevent | P2 |
| Monitoring | Door position switches with forced-open and held-open alarms | Detect | P1 |
| Monitoring | CCTV on critical doors; alarm response procedure | Detect/Respond | P1 |
| Layering | Inner controls: locked racks, cages, mantraps for data centers | Prevent | P2 |
| Process | Propped-door and fire-exit discipline; delivery procedures | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Survey every controlled door with a checklist: latch type and guard, strike, REX type and placement, exit hardware, cylinder grade, hinge exposure, door position switch, camera coverage.
- Pull PACS reports of door forced-open and held-open alarms for the last 90 days and identify chronic offenders.
- Review the key register: master keys issued, unreturned keys, whether keys are restricted from duplication.
- Assign each area a risk tier (public, general office, restricted, high-security) and note mismatches between tier and hardware.
- Involve the fire/life-safety authority early so changes preserve egress compliance.

### Phase 2 — Implement

1. **Write a door hardware standard** by tier. Example structure kept as a controlled document:

```yaml
door_standard:
  high_security:            # data center, MDF, labs
    latch: deadlatching, latch guard fitted
    cylinder: high-security rated, restricted keyway
    access: card plus PIN, anti-passback
    monitoring: door position switch, forced and held alarms, CCTV
    rex: sensor masked to inside approach only
    hinges: security pins if out-swinging
  restricted:
    latch: deadlatching, latch guard fitted
    access: card
    monitoring: door position switch, forced and held alarms
  general_office:
    latch: deadlatching
    monitoring: held-open alarm
```

2. **Fix latches.** Fit latch guards on out-swinging doors, ensure deadlatch plungers engage (correct strike gap), and replace non-deadlatching locksets on controlled doors.
3. **Tune REX.** Aim and mask motion sensors so they only detect people approaching from inside, add delayed egress where code permits, and prefer mechanical exit hardware with integrated switches; shield gaps under and around doors.
4. **Upgrade cylinders and key control.** Use rated high-security cylinders with restricted keyways on high-tier doors; maintain a key register; rekey when master keys are lost.
5. **Monitor every controlled door.** Install door position switches; configure forced-open alarms (opened without a valid grant or REX) and held-open alarms (open past a threshold, such as 30–60 seconds), routed to a staffed monitoring station with a response procedure.
6. **Add inner layers.** Locked racks and cages, mantraps or interlocks for data centers, and secured network cabinets, so one bypassed door is not enough.
7. **Procedures.** Delivery and contractor procedures that avoid propping doors, signage and audible local alarms on held-open fire exits, and regular reminders.

### Phase 3 — Roll out

- **Pilot:** high-security doors at one site; measure alarm volume and response times.
- **Broad:** remediate doors by tier across sites; fold the standard into new construction and fit-out specifications.
- **Enforce:** annual door survey; alarm KPIs reviewed monthly.
- **Compatibility risks:** life-safety egress requirements, accessibility requirements for automatic doors, and alarm fatigue from poorly tuned sensors. **Rollback:** alarm thresholds can be adjusted per door; never disable egress functions to improve security.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Door survey and risk tiering | Physical security | M |
| Hardware standard | Physical security / facilities | S |
| Hardware remediation | Facilities / locksmith / integrator | L |
| Alarm configuration and monitoring | Security operations center or guard force | M |
| Key control program | Facilities | S |
| Life-safety review | Facilities / fire safety officer | S |

## 7. Verification and testing

- **Door survey re-check:** each remediated door meets its tier checklist, signed off by physical security.
- **Alarm tests:** for each monitored door, open it without a valid grant during a scheduled test and confirm the forced-open alarm reaches the monitoring station; hold it open past the threshold and confirm the held-open alarm.
- **REX check:** verify detection pattern covers only the inside approach, using the manufacturer's walk test.
- **Key audit:** reconcile issued keys with the register annually.
- **Authorized assessment:** commission an authorized, in-scope physical penetration test of high-tier areas and track findings to closure.

## 8. Detection and monitoring

**Log sources:** PACS door events (forced open, held open, REX, door position), intrusion alarm panels, CCTV analytics, guard tour logs.

**Key signals:**
- Door forced-open events, particularly at high-tier doors or after hours.
- Door open events with no preceding valid grant or REX.
- Repeated held-open alarms at the same door (propping habit).
- Door opened shortly after a series of denied badge reads.

```sql
-- Placeholder table pacs_events. Doors opened with no grant or REX in prior 5 seconds.
SELECT d.door_name, d.event_time
FROM pacs_events d
WHERE d.event_type = 'DOOR_OPEN'
  AND NOT EXISTS (
    SELECT 1 FROM pacs_events g
    WHERE g.door_name = d.door_name
      AND g.event_type IN ('ACCESS_GRANTED', 'REX')
      AND g.event_time BETWEEN d.event_time - INTERVAL '5' SECOND AND d.event_time);
```

**Expected false positives:** mechanical key override by facilities staff, misaligned door position switches, wind or pressure moving doors, and emergency exits used in drills.

## 9. Incident response playbook

1. **Triage:** dispatch a guard or review live CCTV on alarm; determine whether a person entered and whether they are still on site.
2. **Contain:** secure the area, escort or detain per policy and law, and lock down adjacent doors if needed.
3. **Scope:** review CCTV and PACS events to establish entry path, duration and areas visited; inspect for implants, tampering and missing assets.
4. **Eradicate:** repair or upgrade the defeated hardware; rekey if keys were involved.
5. **Recover:** restore normal operation; sweep network ports and equipment in visited areas.
6. **Lessons learned:** update the hardware standard and alarm thresholds; brief staff on propping and tailgating if procedural.

## 10. Implementation checklist

- [ ] All controlled doors surveyed and assigned a risk tier
- [ ] Door hardware standard published and in fit-out specifications
- [ ] Deadlatching latches and latch guards on controlled doors
- [ ] REX sensors aimed, masked and walk-tested
- [ ] High-security cylinders and restricted keyways on high-tier doors
- [ ] Key register maintained and rekey-on-loss rule applied
- [ ] Security hinges on out-swinging controlled doors
- [ ] Door position switches with forced and held alarms on every controlled door
- [ ] Alarms routed to a staffed monitoring station with response procedure
- [ ] Inner layers (racks, cages, mantraps) for data centers
- [ ] Authorized physical penetration test and remediation tracking

## 11. References

- NIST SP 800-53 Rev. 5 — PE-3 Physical Access Control, PE-6 Monitoring Physical Access
- ISO/IEC 27001:2022 Annex A 7.1 Physical security perimeters, 7.3 Securing offices, rooms and facilities
- UL 437 Standard for Key Locks and EN 1303 Building hardware — cylinders for locks
- ANSI/BHMA A156 series — builders hardware standards
- NFPA 101 Life Safety Code (egress requirements) or local equivalent
- MITRE CAPEC-390 Bypassing Physical Security and CAPEC-391 Bypassing Physical Locks
