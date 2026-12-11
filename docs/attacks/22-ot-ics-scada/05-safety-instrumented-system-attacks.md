# Safety instrumented system attacks

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [PLC logic and firmware manipulation](../22-ot-ics-scada/02-plc-logic-and-firmware-manipulation.md), [Engineering workstation compromise](../22-ot-ics-scada/06-engineering-workstation-compromise.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [Unauthenticated industrial protocol commands (Modbus, DNP3)](../22-ot-ics-scada/01-unauthenticated-industrial-protocol-commands-modbus-dnp3.md), [Insider threat](../17-other/03-insider-threat.md)
> **Standards:** MITRE ATT&CK for ICS T0880 Loss of Safety / T0837 Loss of Protection / T0843 Program Download / T0858 Change Operating Mode / IEC 61511 / IEC 62443-3-2 / NIST SP 800-82 Rev. 3

## 1. Summary

A safety instrumented system (SIS) is the independent layer that brings a process to a safe state when it goes out of bounds, preventing explosions, toxic releases and loss of life. An attack on the SIS either disables that protection so that a separate process upset becomes a disaster, or triggers spurious trips that shut a plant down. The control that matters most is preserving the SIS's independence: physically separated or strictly isolated networks, a dedicated SIS engineering workstation, and controllers held in RUN by a physical key switch whose position is alarmed in the control room. Every SIS change must go through functional-safety management of change.

## 2. How the attack works

SIS controllers (for example Triconex, HIMA, Yokogawa ProSafe, Honeywell Safety Manager, Siemens safety PLCs) run safety logic certified to IEC 61508/61511. They are programmed from an engineering workstation over vendor protocols and often integrated with the distributed control system (DCS) for alarms and status.

- **Reaching the SIS.** Attackers first compromise IT, then the OT network, then the SIS engineering workstation, which often sits on a network shared with the DCS ("integrated control and safety system" designs).
- **Logic or firmware tampering.** With engineering access and the controller in a programmable mode, attackers can download altered safety logic, change trip setpoints, add bypasses or implant code in controller memory.
- **Disabling protection.** Forcing bypasses, inhibiting trips or changing voting logic removes the last automated layer of defence (loss of protection, loss of safety).
- **Spurious trips.** Errors in malicious changes, or deliberate trips, shut the process down; repeated nuisance trips also push operators to bypass the SIS.

Real-world context: the TRITON/TRISIS malware (discovered in 2017 at a petrochemical facility in Saudi Arabia) targeted Schneider Electric Triconex controllers through the SIS engineering workstation and attempted to implant code in controller memory. It was discovered because faulty code tripped the plant into a safe shutdown. The controllers' key switch had been left in PROGRAM mode, which allowed remote changes. TRITON showed that attackers are willing to target systems whose purpose is protecting human life.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker in IT or OT network"] --> B["Reaches SIS network"]
    B --> C["Compromises SIS engineering workstation"]
    C --> D["Connects to SIS controller"]
    D --> E["Downloads altered logic or bypasses trips"]
    E --> F["Loss of safety or spurious trip"]
    SEP["Physically separate or isolated SIS network"] -.blocks.-> B
    EWS["Dedicated SIS EWS, powered off when unused"] -.blocks.-> C
    FW["Safety network firewall allows only SIS EWS"] -.blocks.-> D
    KEY["Key switch in RUN, key removed"] -.blocks.-> E
    MOC["Functional safety MOC and proof testing"] -.blocks.-> F
    D --> D1["Alert on SIS protocol from any non-EWS host"]
    E --> D2["DCS alarm on key switch not in RUN"]
```

## 4. Threat model

- **Preconditions:** a network path into the SIS network (often via the DCS network or a shared engineering workstation); SIS controller in PROGRAM or REMOTE mode; engineering software and project files available; lack of monitoring of key switch position and SIS traffic.
- **Assets at risk / impact:** human life and health, the environment, equipment, regulatory licence to operate, and plant availability. Combined with a process attack, consequences can be catastrophic.
- **Affected environments:** process industries (oil and gas, petrochemical, chemical, power generation, pharma), burner management systems, emergency shutdown systems, fire and gas systems, high-integrity pressure protection systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | SIS on a physically separate network or a dedicated safety zone with strict conduit | Prevent | P1 |
| Device | Key switch in RUN, key removed and held under functional safety MOC | Prevent | P1 |
| Device | Key switch position and SIS diagnostic status alarmed in DCS | Detect | P1 |
| Host | Dedicated, hardened SIS engineering workstation; powered off or disconnected when unused | Prevent | P1 |
| Network | Safety conduit allows only read-only status to DCS and engineering from SIS EWS | Prevent | P1 |
| Process | IEC 61511 security risk assessment and management of change for every SIS modification | Prevent | P1 |
| Integrity | Logic and firmware compared against validated baseline after any access | Detect | P1 |
| Monitoring | Passive monitoring of SIS protocols, alerts on any non-EWS source | Detect | P1 |
| Process | Non-instrumented layers of protection (relief valves, mechanical trips) maintained | Prevent | P1 |
| Response | SIS-specific incident plan with process safety, vendor and operations | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Perform the security risk assessment required by IEC 61511-1 (clause 8.2.4 in the 2016 edition) for each SIS, using IEC 62443-3-2 methods.
- Document every network connection to SIS controllers, including DCS integration, OPC servers, Modbus status links and engineering workstations.
- Record current key switch positions for every SIS controller and whether position is alarmed.
- Identify which hosts hold SIS project files and engineering software, and whether they are shared with DCS engineering.
- Check controller firmware versions against vendor security notifications.

### Phase 2 — Implement

1. **Separate the SIS network.** Prefer a physically separate safety network. Where integrated designs are used, put SIS controllers in their own zone behind a safety-rated or OT firewall that allows only defined read-only status to the DCS and engineering traffic from the SIS EWS.
2. **Key switch discipline.** Keep every SIS controller in RUN with the key removed; issue keys only against an approved MOC work permit; log issue and return.
3. **Alarm the mode.** Map the controller's key switch and mode status into the DCS as a high-priority alarm, and forward it to the SIEM.
4. **Dedicated SIS EWS.** One hardened workstation per SIS, not used for DCS work, with application allowlisting, no internet or email, USB control, and kept powered off or network-disconnected when no approved work is in progress.
5. **Restrict SIS protocols.** Allow the vendor's SIS engineering protocol only between the SIS EWS and the SIS controllers. The rule below flags any other source; adjust ports and variables to your vendor.

```text
# Suricata: SIS engineering protocol from any host other than the SIS EWS
# TriStation uses UDP 1502 on Triconex. Confirm ports for your SIS vendor.
alert udp !$SIS_EWS any -> $SIS_CONTROLLERS 1502 (msg:"OT SIS engineering traffic from non-EWS host"; flow:to_server; threshold:type limit, track by_src, count 1, seconds 300; sid:9220501; rev:1;)
alert ip $SIS_CONTROLLERS any -> !$SIS_ALLOWED_PEERS any (msg:"OT SIS controller talking to unexpected peer"; threshold:type limit, track by_src, count 1, seconds 300; sid:9220502; rev:1;)
```

6. **Baseline and verify logic.** After every approved change, archive the validated program and firmware version with hashes; after any unplanned access, compare the running logic with the baseline using the vendor's compare tool.
7. **Functional safety MOC.** Require the safety engineer's approval, independent review, and a proof test or validation for every SIS logic change, bypass or setpoint change; track active bypasses with expiry.
8. **Maintain non-instrumented protection** (relief valves, rupture discs, mechanical overspeed trips) so a compromised SIS is not the only barrier.

### Phase 3 — Roll out

- **Pilot:** one SIS during a planned turnaround; validate that status integration to the DCS still works after conduit changes.
- **Broad:** apply to all SIS units according to risk ranking from the hazard and operability (HAZOP) and LOPA studies.
- **Enforce:** key switch audits each shift change, alerts on any SIS protocol outside approved work.
- **Compatibility risks:** losing SIS status in the DCS, sequence-of-events collection breaking, vendor remote support no longer possible. **Rollback:** any change to SIS networks is itself a safety MOC with a documented revert; never weaken SIS function to restore connectivity.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| IEC 61511 security risk assessment | Process safety engineer / OT security | M |
| Safety network separation | OT network team / SIS vendor | L |
| Key switch procedure and DCS alarm | Operations / control engineering | S |
| Dedicated SIS EWS hardening | OT systems administrator | M |
| Logic baseline and compare process | SIS engineer | S |
| SIS detections and incident plan | SOC / process safety / operations | M |

## 7. Verification and testing

- **Mode:** shift-change checklist and DCS display show every SIS controller in RUN; key log matches approved MOCs.
- **Alarm:** during a planned test, turning a key to PROGRAM raises the DCS alarm and the SIEM alert within the agreed time.
- **Network:** review conduit rules and passive flow data to confirm only the SIS EWS and approved status links talk to SIS controllers.
- **Detection:** replay a lab capture of SIS engineering traffic from a non-EWS address through the sensor and confirm the alert (lab only).
- **Logic:** compare running logic against the validated baseline after each turnaround; results recorded in the safety lifecycle documentation.
- **Proof testing:** scheduled proof tests confirm safety functions trip correctly.

## 8. Detection and monitoring

**Log sources:** DCS alarm and event journal (key switch, mode, diagnostic status, bypass status), SIS sequence-of-events records, SIS EWS Windows logs, passive NDR on the safety network, safety conduit firewall logs.

**Key signals:**
- Key switch moved out of RUN, or controller mode change, without an open MOC.
- Any SIS engineering protocol traffic from a host other than the SIS EWS, or SIS EWS powered on outside approved work.
- New bypasses, forced points or trip inhibits; unexplained spurious trips or diagnostic faults.

```kql
// Placeholder tables: DCS_Alarms_CL (alarm journal export) and MOC_Permits_CL (work permits)
DCS_Alarms_CL
| where TimeGenerated > ago(15m)
| where Tag_s endswith "_KEYSW" and Value_s != "RUN"
| join kind=leftouter (
    MOC_Permits_CL
    | where Status_s == "Open"
    | project Controller_s, PermitId_s
  ) on Controller_s
| where isempty(PermitId_s)
| project TimeGenerated, Controller_s, Tag_s, Value_s
```

**Expected false positives:** approved maintenance with permits entered late, proof testing activities, and status tag glitches during DCS upgrades.

## 9. Incident response playbook

1. **Triage:** treat any unexplained SIS access or mode change as a potential process safety event; inform the shift supervisor and process safety lead immediately.
2. **Contain:** return the key switch to RUN and remove the key; disconnect the SIS EWS and any unexpected hosts from the safety network; if SIS integrity is uncertain, operations decide whether to bring the unit to a safe state.
3. **Scope:** capture SIS diagnostic data and current logic for forensics with the SIS vendor; review DCS and EWS logs and NDR data for the access path.
4. **Eradicate:** rebuild the SIS EWS from known-good media, reload validated logic and vendor-verified firmware, rotate credentials.
5. **Recover:** perform validation and proof testing of affected safety functions before restart, signed off by the safety engineer.
6. **Lessons learned:** update the IEC 61511 security risk assessment, notify the vendor, sector ISAC and CISA, and meet regulatory reporting duties.

## 10. Implementation checklist

- [ ] IEC 61511 security risk assessment completed for every SIS
- [ ] SIS on a separate network or dedicated zone with strict conduit
- [ ] All SIS controllers in RUN with keys removed and logged
- [ ] Key switch and mode status alarmed in the DCS and forwarded to SIEM
- [ ] Dedicated, hardened SIS engineering workstation, off when unused
- [ ] SIS engineering protocol restricted to the SIS EWS
- [ ] Validated logic and firmware baselines with hashes archived
- [ ] Functional safety MOC covers logic changes, bypasses and setpoints
- [ ] Passive monitoring alerts on non-EWS SIS traffic
- [ ] Non-instrumented safeguards maintained and tested
- [ ] SIS incident plan exercised with process safety and the vendor

## 11. References

- IEC 61511 — Functional safety: Safety instrumented systems for the process industry sector
- IEC 61508 — Functional safety of electrical/electronic/programmable electronic safety-related systems
- ISA TR84.00.09 — Cybersecurity related to the functional safety lifecycle
- ISA/IEC 62443-3-2 — Security risk assessment for system design
- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- MITRE ATT&CK for ICS — T0880 Loss of Safety, T0837 Loss of Protection, T0843 Program Download, T0858 Change Operating Mode
- CISA analysis report on HatMan/TRITON safety controller malware
- Schneider Electric security notifications for Triconex controllers
