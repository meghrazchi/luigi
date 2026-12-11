# GPS spoofing

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** High · **Related:** [RF replay / jamming / signal injection](../07-embedded-iot-radio/03-rf-replay-jamming-signal-injection.md), [Replay attack](../15-cryptography-data/06-replay-attack.md), [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md)
> **Standards:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-346 / DHS Resilient PNT Conformance Framework

## 1. Summary

Civilian GPS signals are unauthenticated and extremely weak at the receiver, so a transmitter broadcasting counterfeit satellite signals slightly stronger than the real ones can make a receiver compute a false position or a false time. This has been demonstrated against drones and ships, and threatens systems that use GNSS as a time source (power grids, telecom, financial timestamping). The control that matters most is never trusting a single GNSS source: cross-check against independent position and time references and enable receiver authentication (Galileo OSNMA) and spoofing detection.

## 2. How the attack works

An attacker transmits counterfeit satellite signals slightly stronger than the genuine ones. By gradually offsetting the spoofed signal, the attacker can "walk" a receiver's reported location away from reality without triggering a sudden jump, or manipulate the precise time that GNSS provides to dependent systems. Because receivers assume the signal is authentic, they lock onto the stronger counterfeit. Jamming is the cruder denial-of-service cousin: it simply drowns the weak signal so the receiver loses its fix, and is often a precursor to spoofing.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker transmits jamming to break lock"] --> A2["Receiver loses genuine fix"]
    A3["Attacker transmits counterfeit GNSS signals"] --> A4["Receiver locks onto stronger fake"]
    A2 --> A4
    A4 --> A5["Position walked off gradually"]
    A4 --> A6["Time offset injected"]
    A5 --> A7["Navigation or geofence decisions wrong"]
    A6 --> A8["Grid, telecom or trading timestamps wrong"]
    C1["CRPA or null-steering antenna and careful siting"] -.blocks.-> A3
    C2["Multi-constellation, multi-frequency and OSNMA"] -.blocks.-> A4
    C3["INS and odometry fusion with consistency checks"] -.blocks.-> A5
    C4["Holdover oscillator, NTS sources, maxchange limits"] -.blocks.-> A6
    D1["Detect: receiver spoof and jam flags, C/N0 and AGC anomalies"] -.monitors.-> A4
    D2["Detect: chrony falseticker and large offset logs"] -.monitors.-> A6
```

## 4. Threat model

- **Preconditions:** attacker transmitter within line of sight of the antenna; receiver relies on a single unauthenticated constellation/frequency; no independent cross-check; timing systems that step the clock to whatever GNSS reports.
- **Assets at risk / impact:** navigation safety (drones, vessels, vehicles), geofence-based security, accuracy of time in power-grid synchrophasors, telecom networks, financial and logging timestamps, certificate validity checks.
- **Affected environments:** GNSS receivers in vehicles, UAVs, maritime systems, telecom and data-center PTP/NTP grandmasters, substations, IoT trackers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Receiver | Multi-constellation, multi-frequency (GPS L1/L5, Galileo E1/E5, BeiDou) | Prevent | P1 |
| Receiver | Galileo OSNMA navigation-message authentication where supported | Prevent | P1 |
| Receiver | Built-in spoofing/jamming detection enabled and reported | Detect | P1 |
| Antenna | Ground plane, elevated siting, CRPA/null-steering for high-value platforms | Prevent | P2 |
| Fusion | INS/odometry/network positioning cross-check, RAIM-style consistency | Detect/Prevent | P1 |
| Timing | Holdover oscillator (OCXO/rubidium), multiple sources incl. NTS, step limits | Prevent | P1 |
| Governance | DHS Resilient PNT Conformance Framework assessment | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory systems that consume GNSS position or time; classify by impact if GNSS is wrong or unavailable.
- Record receiver model, firmware, constellations/frequencies enabled, spoof/jam detection support, OSNMA support.
- For timing: map the chain from antenna to grandmaster to servers; identify whether any system steps time solely on GNSS.
- Survey antenna placement (horizon exposure, accessibility, cabling).

### Phase 2 — Implement

1. **Receivers.** Use multi-constellation, multi-frequency receivers and enable Galileo OSNMA where supported; enable built-in spoofing/jamming detection (for example u-blox UBX-SEC-SIG status) and forward the flags.
2. **Antenna siting.** Use a ground plane and elevated mounting to limit low-elevation exposure; use CRPA/null-steering antennas for high-value platforms.
3. **Sensor fusion.** Fuse GNSS with INS, wheel odometry or network positioning and reject fixes that disagree beyond a threshold; apply RAIM-style consistency checks.

```python
# Reject GNSS fixes inconsistent with dead reckoning (illustrative)
MAX_DIVERGENCE_M = 50.0
MAX_SPEED_MS = 60.0

def accept_fix(fix, predicted, last_fix, dt):
    if fix.spoof_flag or fix.jam_flag:
        return False
    if distance_m(fix.pos, predicted.pos) > MAX_DIVERGENCE_M:
        return False
    if distance_m(fix.pos, last_fix.pos) / dt > MAX_SPEED_MS:
        return False
    return True
```

4. **Timing.** Give PTP/NTP servers holdover (OCXO or rubidium), multiple independent references (GNSS plus NTS-authenticated network time, RFC 8915), and limits on how far the clock may step.

```text
# /etc/chrony.conf: never trust a single GNSS source
refclock PHC /dev/ptp0 refid GNSS poll 2
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
minsources 2
maxchange 1000 1 2
```

5. **Framework.** Assess critical-infrastructure timing against the DHS Resilient PNT Conformance Framework and document required resilience levels.

### Phase 3 — Roll out

- **Pilot:** one timing site and one vehicle/UAV type with fusion checks and receiver flags enabled; tune thresholds with real data.
- **Broad:** standardize receiver configuration and chrony/PTP templates across sites.
- **Enforce:** alerting and automatic holdover on spoof detection; procurement requires OSNMA/multi-frequency.
- **Compatibility risks:** overly tight thresholds cause false rejections in urban canyons; `maxchange` can cause chronyd to exit on legitimate large corrections after long outages. Rollback: relax thresholds per site, keep logging.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| GNSS dependency inventory | Systems architect | M |
| Receiver configuration and flags | Embedded / navigation engineer | S |
| Sensor fusion consistency checks | Navigation software engineer | L |
| Timing holdover and NTS sources | Infrastructure / timing engineer | M |
| Antenna siting review | Facilities / RF engineer | M |

## 7. Verification and testing

- `chronyc sources -v` shows several healthy sources including NTS (`chronyc authdata` confirms NTS keys); receiver configuration confirms OSNMA/spoof detection enabled.
- Holdover test: in a maintenance window, disconnect the antenna and confirm time error stays within specification for the required duration.
- Unit tests for the fusion acceptance logic with recorded traces containing step and drift anomalies.
- Authorized simulation only: test with a GNSS simulator connected by cable in a shielded lab (never radiate), confirming spoof flags and fusion rejection behave as designed.

```bash
# Health check for timing servers (run from monitoring)
chronyc -n sources | awk '/^\^/ {n++} END {exit (n<2)}' || echo "ALERT: fewer than 2 sources"
chronyc authdata | grep -q NTS || echo "ALERT: no NTS-authenticated source"
```

## 8. Detection and monitoring

- **Log sources:** receiver status messages (spoof/jam indicators, C/N0, AGC), navigation filter logs, chrony/ptp4l logs, grandmaster SNMP/telemetry.
- **Key signals:** receiver spoofing/jamming flags; abnormal C/N0 (uniformly high or step changes across all satellites); AGC drops; position/time jumps versus INS; chrony messages about large offsets or sources rejected as falsetickers.

```spl
index=timing (sourcetype=chrony OR sourcetype=gnss_receiver)
  ("falseticker" OR "System clock wrong" OR spoof_detected=1 OR jam_indicator>=threshold)
| stats count, values(host) as hosts by sourcetype
| where count > 0
```

- **Expected false positives:** antenna or cable faults, nearby legitimate interference, urban multipath, maintenance disconnections.

## 9. Incident response playbook

1. **Triage:** confirm whether multiple receivers in the area show the same anomaly (regional event) or one (local fault or targeted attack).
2. **Contain:** switch affected timing systems to holdover or network-only sources; switch navigation to dead reckoning or manual control; ground UAV operations if required.
3. **Eradicate:** locate the interference source with authorities (report to the national spectrum regulator); fix siting or antenna issues.
4. **Recover:** re-enable GNSS once indicators are normal and offsets converge; review timestamps recorded during the event.
5. **Lessons learned:** tune thresholds; add redundancy where holdover was insufficient.

## 10. Implementation checklist

- [ ] Inventory of GNSS position/time consumers with impact rating
- [ ] Multi-constellation, multi-frequency receivers deployed
- [ ] OSNMA enabled where receivers support it
- [ ] Receiver spoof/jam indicators enabled and forwarded
- [ ] Antennas sited with ground plane; CRPA for high-value platforms
- [ ] Fusion consistency checks reject divergent fixes
- [ ] Timing servers have holdover oscillators
- [ ] chrony/PTP uses at least two independent sources incl. NTS
- [ ] Clock step limits (`maxchange`) configured
- [ ] Holdover test performed and documented
- [ ] Alerts on spoof flags, C/N0/AGC anomalies and falsetickers
- [ ] Resilient PNT Conformance Framework assessment completed

## 11. References

- DHS Resilient Positioning, Navigation, and Timing (PNT) Conformance Framework
- Executive Order 13905 and NIST IR 8323, Foundational PNT Profile
- European GNSS Agency / EUSPA Galileo OSNMA documentation
- RFC 8915, Network Time Security for the Network Time Protocol
- chrony documentation (`chrony.conf`: `minsources`, `maxchange`, `nts`)
- u-blox receiver interface description (security/spoofing detection messages)
