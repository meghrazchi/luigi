# Badge cloning

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Physical access control system compromise](06-physical-access-control-system-compromise.md), [Tailgating and impersonation](../12-social-engineering/10-tailgating-impersonation.md), [NFC/RFID relay](../07-embedded-iot-radio/08-nfc-rfid-relay.md), [Lock and door bypass](07-lock-and-door-bypass.md), [Weak cipher crypto](../15-cryptography-data/01-weak-cipher-crypto.md)
> **Standards:** CWE-1263 / CAPEC-399 Cloning RFID Cards or Chips / CAPEC-397 Cloning Magnetic Strip Cards / NIST SP 800-53 PE-3 / ISO/IEC 27001:2022 A.7.2

## 1. Summary

Badge cloning is copying the credential data from an employee's access card onto another card or device so that the reader treats the copy as the original. Legacy 125 kHz proximity cards and magnetic-stripe cards carry a static identifier with no cryptography, and some early 13.56 MHz smart cards use broken ciphers, so a brief, close-range read is enough to duplicate them. The control that matters most is migrating to mutually authenticated, cryptographically secured credentials (for example MIFARE DESFire EV2/EV3, HID Seos, or PIV) with diversified keys, and retiring legacy card formats from every reader.

## 2. How the attack works

Most access badges work by presenting an identifier to a reader, which forwards it to a controller that decides whether to unlock the door. If the card simply broadcasts a fixed number when energized, anyone who can energize and read it can store that number and replay it from a blank card or a handheld emulator. The reader cannot tell the difference because there is no secret involved.

Variants and why they work:
- **Low-frequency proximity cards (125 kHz).** Formats such as HID Prox, EM4100 and Indala transmit a static card number. Read range is short but long-range readers concealed in a bag can extend it, and blank writable cards are cheap. These cards have no meaningful protection against cloning.
- **Weak high-frequency smart cards (13.56 MHz).** MIFARE Classic uses the proprietary Crypto1 cipher, which was publicly broken in 2008; keys can be recovered and card contents duplicated. Some deployments of other smart cards only read the card's unique ID (UID/CSN) rather than authenticating secured data, which reduces a secure card to a static number.
- **Default or shared keys.** Even strong card technologies are cloneable if the site uses vendor default keys or the same non-diversified key across all cards, so one card compromise exposes all.
- **Magnetic-stripe badges.** Static data, trivially copied with commodity readers.
- **Mobile credentials done badly.** Phone-based badges that are not bound to the device's secure hardware can be exported or replayed.

Why it matters: a cloned badge produces a legitimate-looking "access granted" event in the access control log under a real employee's name, so it bypasses guards, defeats audit trails and is often undetected until correlated with other data. It is a common opening move in red-team and real intrusions because it leads directly to network ports, server rooms and unattended workstations. Closely related is the relay attack, where the card is not copied but its live response is forwarded to a distant reader.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gets close to a badge holder"] --> B["Badge read covertly"]
    B --> C["Credential data copied to blank card or emulator"]
    C --> D["Copy presented at reader"]
    D --> E["Controller grants access"]
    E --> F["Access to restricted areas and network"]
    SH["RF-shielding badge holders"] -.blocks.-> B
    CR["Secure credentials with mutual authentication"] -.blocks.-> C
    DK["Diversified keys and no UID-only reads"] -.blocks.-> C
    LR["Legacy formats disabled on readers"] -.blocks.-> D
    MF["Second factor PIN or biometric at sensitive doors"] -.blocks.-> E
    E --> D1["Detect: impossible travel between readers"]
    E --> D2["Detect: badge use while holder is remote or on leave"]
```

## 4. Threat model

- **Preconditions:** readers accept a credential format without cryptographic authentication (125 kHz prox, magstripe, MIFARE Classic, UID-only reads) or with default/shared keys; attacker can get within reading range of a badge or obtain a lost badge briefly; sensitive doors require only a single card factor.
- **Assets at risk / impact:** physical access to offices, data centers, network closets and labs; downstream logical compromise via network implants or unlocked endpoints; theft of equipment and paper records; audit trails that wrongly attribute entry to an innocent employee.
- **Affected environments:** corporate offices, data centers, hospitals, campuses, multi-tenant buildings with landlord-issued cards, parking and elevator systems that share the same badge.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Credential | Migrate to DESFire EV2/EV3, Seos, iCLASS SE secured data or PIV/PIV-I | Prevent | P1 |
| Credential | Site-unique, diversified keys; never vendor default keys | Prevent | P1 |
| Reader | Disable legacy and UID/CSN-only reading modes after migration | Prevent | P1 |
| Reader | Readers that support OSDP Secure Channel to the controller | Prevent | P2 |
| Door policy | Card plus PIN or biometric at high-security doors | Prevent | P1 |
| User | RF-shielding badge holders; do not display badges off site | Prevent | P3 |
| Lifecycle | Immediate deactivation of lost badges and leavers via HR feed | Prevent | P1 |
| Monitoring | Impossible travel, anti-passback and off-hours analytics | Detect | P2 |
| Monitoring | Correlate PACS events with HR leave and VPN/remote sign-ins | Detect | P2 |
| Response | Lost-badge and suspected-clone playbook with re-issue | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every reader model, firmware version and the card technologies each reader is configured to accept (many multi-technology readers accept 125 kHz prox by default even after a smart-card rollout).
- Inventory the card population by technology and format; identify how many cards are still prox, magstripe or MIFARE Classic.
- Determine whether readers authenticate secured card data or only read the UID/CSN, and whether keys are site-specific (ask the integrator for the key management records).
- Identify high-value doors (data center, network rooms, executive areas, labs) and their current factor requirements.
- Review badge lifecycle: time from HR termination or lost-badge report to deactivation.

### Phase 2 — Implement

1. **Choose a secure credential.** Standardize on a credential using AES-based mutual authentication with secured application data, such as MIFARE DESFire EV2/EV3, HID Seos, or for US federal environments PIV/PIV-I per NIST SP 800-116. Configure readers to authenticate the secured application, not the UID.
2. **Own the keys.** Use custom, site-specific keys (often called a custom or elite key program) with key diversification per card. Store master keys in the vendor's secure key-loading process or an HSM; document who can request card encoding.
3. **Plan a dual-technology transition.** Issue multi-technology cards so users can keep working during migration, but set a hard date after which readers are reconfigured to reject legacy formats.
4. **Disable legacy acceptance on readers.** Use the vendor configuration card or management tool to turn off 125 kHz and CSN-only modes. Track this as a configuration item per reader, for example in an asset register:

```yaml
# Example reader baseline record (fields illustrative)
reader_id: DC1-MDF-01
model: multi-class-reader
firmware: "approved-baseline"
accepted_credentials:
  - desfire_ev3_secured_app
legacy_125khz: disabled
csn_only_read: disabled
reader_to_controller: osdp_v2_secure_channel
second_factor: pin_required
```

5. **Add a second factor at sensitive doors.** Card plus PIN keypad or card plus biometric for data centers and network rooms; time-limited exceptions only.
6. **Automate deactivation.** Feed HR joiner/mover/leaver events into the PACS so badges are disabled on termination and on lost-badge reports within minutes, and expire temporary and visitor badges automatically.
7. **User controls.** Provide RF-shielding sleeves or holders, instruct staff not to wear badges in public (commuting, conferences, social media photos) and to report loss immediately.
8. **Mobile credentials.** If using phone badges, require credentials stored in the device secure element or keystore and bound to device unlock.

### Phase 3 — Roll out

- **Pilot:** one building or floor with the new credential and reader configuration; measure read failures and helpdesk calls.
- **Broad:** reissue cards by department; keep dual-technology acceptance only for the defined transition window.
- **Enforce:** disable legacy formats on all readers; audit reader configuration quarterly.
- **Compatibility risks:** elevators, car parks, printers (follow-me printing) and vending or cafeteria systems often read the legacy format; inventory them before disabling. **Rollback:** keep a reader configuration profile for the previous mode, applied per reader, rather than reverting site-wide.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Reader and card inventory | Physical security / facilities | M |
| Credential selection and key program | Security architecture with integrator | M |
| Card reissue and reader reconfiguration | Facilities / integrator | L |
| HR-to-PACS automation | IAM team / HRIS | M |
| Analytics and alerts | SOC / physical security operations | S |

## 7. Verification and testing

- **Reader configuration audit:** for each reader, confirm via the management tool that only the approved secured credential is accepted and legacy modes are disabled; reconcile against the baseline register.
- **Legacy card test:** present a known legacy test card (issued for this purpose) at each reader and confirm it is denied and logged.
- **Key ownership:** confirm with the integrator that keys are site-specific and diversified, and that default keys are not in use.
- **Lifecycle test:** deactivate a test badge in HR and time how long until the PACS rejects it.
- **Authorized assessment:** commission an authorized, in-scope physical penetration test that includes credential cloning attempts against the new configuration.

## 8. Detection and monitoring

**Log sources:** PACS event logs (access granted/denied, anti-passback violations, invalid format reads), HR system (leave, termination), VPN and identity provider sign-in logs, visitor management.

**Key signals:**
- The same badge used at two locations within an impossible travel time.
- Badge granted while the holder is on recorded leave, or while the holder is signed in remotely from another country.
- Repeated "invalid card format" or denied reads at a reader (legacy clone attempts after migration).
- Access by a badge outside its normal hours or to areas never previously used.

```sql
-- Placeholder tables: pacs_events, hr_absence. Flags badge use during recorded leave.
SELECT e.badge_id, e.person_id, e.reader_name, e.event_time
FROM pacs_events e
JOIN hr_absence a
  ON a.person_id = e.person_id
 AND e.event_time BETWEEN a.start_time AND a.end_time
WHERE e.result = 'GRANTED';
```

**Expected false positives:** HR records that are out of date, employees who return early from leave, shared reader names across sites, and clock skew between controllers.

## 9. Incident response playbook

1. **Triage:** confirm the anomalous events, pull CCTV for the door and time, and contact the badge holder to establish whether they were present and still hold their badge.
2. **Contain:** disable the affected badge immediately, issue a replacement, and raise guard presence at the affected entrances.
3. **Scope:** review all events for that badge since its last known-good use; check doors reached, especially network and server rooms; inspect those rooms for implants or tampering.
4. **Eradicate:** if the credential type is cloneable, accelerate migration for that population; rotate keys if a key compromise is suspected.
5. **Recover:** restore normal access, reissue cards to affected groups, and sweep accessed areas for rogue devices.
6. **Lessons learned:** record how the badge was read (commute, public area, lost), update user guidance, and add the scenario to detection analytics.

## 10. Implementation checklist

- [ ] Reader and card inventory complete, with technology per reader
- [ ] Secure credential standard chosen (DESFire EV2/EV3, Seos, PIV)
- [ ] Site-specific diversified keys in place; no default keys
- [ ] Readers authenticate secured data, not UID/CSN
- [ ] Legacy 125 kHz and magstripe acceptance disabled after transition date
- [ ] Card plus PIN or biometric at high-security doors
- [ ] HR leaver and lost-badge events deactivate badges automatically
- [ ] RF-shielding holders issued and badge-wearing guidance published
- [ ] Impossible-travel and leave-correlation alerts live
- [ ] Authorized physical penetration test completed after migration
- [ ] Lost-badge and suspected-clone playbook documented

## 11. References

- NIST SP 800-116 Rev. 1 — Guidelines for the Use of PIV Credentials in Facility Access
- NIST SP 800-53 Rev. 5 — PE-2 Physical Access Authorizations, PE-3 Physical Access Control, PE-6 Monitoring Physical Access
- ISO/IEC 27001:2022 Annex A 7.2 Physical entry
- MITRE CAPEC-399 Cloning RFID Cards or Chips and CAPEC-397 Cloning Magnetic Strip Cards
- MITRE CWE-1263 Improper Physical Access Control
- Security Industry Association — OSDP specification (IEC 60839-11-5)
- Card and reader vendor hardening guides for secured credential and key programs
