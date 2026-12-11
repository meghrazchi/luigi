# Unauthenticated industrial protocol commands (Modbus, DNP3)

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [PLC logic and firmware manipulation](../22-ot-ics-scada/02-plc-logic-and-firmware-manipulation.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md), [Port scanning and recon](../10-network/06-port-scanning-recon.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** MITRE ATT&CK for ICS T0855 Unauthorized Command Message / T0836 Modify Parameter / T0883 Internet Accessible Device / IEC 62443-3-3 / NIST SP 800-82 Rev. 3

## 1. Summary

Classic industrial protocols such as Modbus/TCP and DNP3 were designed for closed serial networks and have no built-in authentication: any host that can reach a controller on TCP 502 or 20000 can read values and, more importantly, write setpoints, force coils or issue operate and restart commands. Because these commands act directly on physical equipment, a single unauthorized write can cause outages, equipment damage or unsafe conditions. The control that matters most is strict zone-and-conduit segmentation so that only named masters can reach field devices, enforced by an OT-aware firewall that allowlists source, destination and function code. Protocol authentication (DNP3 Secure Authentication, Modbus/TCP Security) and passive monitoring are the next layers.

## 2. How the attack works

Modbus and DNP3 treat any well-formed request as legitimate. The device trusts the network path, not the sender.

- **Modbus/TCP.** A request carries a unit ID and a function code. Read codes (1–4) return coils and registers; write codes (5 Write Single Coil, 6 Write Single Register, 15 Write Multiple Coils, 16 Write Multiple Registers, plus 22 and 23) change process state. Diagnostics (8) and device-identification requests (43/14) leak device details. There is no user, session or signature in the base protocol.
- **DNP3.** Common in electric and water utilities. Function codes such as SELECT/OPERATE (3/4), DIRECT_OPERATE (5), COLD_RESTART (13), WARM_RESTART (14) and STOP_APPL (18) act on outstations. Without Secure Authentication, an outstation cannot tell a real master from any other host that speaks the protocol.
- **Exposure paths.** Devices reachable from the internet (search engines index thousands of TCP 502 and 20000 endpoints), flat OT networks where any compromised Windows host can reach PLCs, misconfigured remote-access paths, and serial-to-IP gateways added for convenience.
- **Spoofing and replay.** On flat Layer 2 networks, an attacker who can intercept traffic can replay or alter master commands, and the HMI may show stale or false values.

Real-world context: the FrostyGoop malware (reported by Dragos in 2024) sent Modbus/TCP commands that disrupted heating for hundreds of buildings in Lviv, and the PIPEDREAM/INCONTROLLER toolkit (2022) included Modbus modules. CISA advisories regularly warn that internet-exposed controllers are being manipulated with ordinary protocol traffic, not exploits. That is the core problem: the "attack" is often valid protocol use from the wrong place.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains network path to OT"] --> B["Discovers Modbus or DNP3 devices"]
    B --> C["Sends write or operate command"]
    C --> D["Controller accepts unauthenticated request"]
    D --> E["Setpoint, coil or breaker state changed"]
    E --> F["Process upset, outage or damage"]
    Z["Zones and conduits, no internet exposure"] -.blocks.-> A
    P["Passive inventory, no active scanning"] -.blocks.-> B
    FW["OT firewall DPI allowlist by function code"] -.blocks.-> C
    SA["DNP3 SA or Modbus TCP Security"] -.blocks.-> D
    IL["Controller write protection and interlocks"] -.blocks.-> E
    C --> D1["Zeek or Suricata alert on write from unknown master"]
    D --> D2["Process historian deviation alert"]
```

## 4. Threat model

- **Preconditions:** the attacker has an IP path to the controller or gateway (internet exposure, flat network, compromised IT or vendor host); the device accepts commands from any source; no inline enforcement of function codes; no protocol authentication.
- **Assets at risk / impact:** process integrity (setpoints, valve and pump states, breaker positions), availability (restart and stop commands), equipment and environmental safety, regulatory compliance and the accuracy of operator views.
- **Affected environments:** PLCs, RTUs, IEDs, protocol gateways and drives in manufacturing, water and wastewater, electric transmission and distribution, oil and gas, building automation; any vendor that implements Modbus/TCP or DNP3 over IP.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | IEC 62443 zones and conduits, no direct internet exposure of field devices | Prevent | P1 |
| Network | OT-aware firewall allowlisting master IP to device IP and permitted function codes | Prevent | P1 |
| Network | Separate read-only conduits (historian, IT) from write-capable conduits (SCADA masters) | Prevent | P1 |
| Protocol | DNP3 Secure Authentication v5 (IEEE 1815-2012 / IEC 62351-5) on critical outstations | Prevent | P2 |
| Protocol | Modbus/TCP Security (TLS on TCP 802 with role-based certificates) where devices support it | Prevent | P2 |
| Device | Controller-side write restrictions: allowed master list, read-only register maps, key switch in RUN | Prevent | P2 |
| Process | Engineered interlocks and range limits in logic independent of network commands | Prevent | P1 |
| Monitoring | Passive network monitoring with Modbus/DNP3 parsers (Zeek, Suricata, commercial OT NDR) | Detect | P1 |
| Monitoring | Baseline of master-to-device-to-function-code pairs, alert on deviations | Detect | P1 |
| Response | OT incident playbook coordinated with operations and safety | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an asset and communication inventory **passively**: SPAN or TAP on OT switches, process the capture with Zeek or a commercial OT NDR. Do not run active scans against live controllers; many devices fault on unexpected traffic.
- Record every master-to-device pair, unit IDs and the function codes in use. Most sites find a few masters and a short list of codes.
- Check external exposure from the outside using your own internet-exposure monitoring service or ISP attack-surface report, and review firewall rules for any inbound rule to TCP 502, 802, 20000 or 19999.
- List devices that support DNP3 SA or Modbus/TCP Security, and firmware versions needed to enable them.
- Review whether controller logic enforces range limits and interlocks independent of the SCADA write path.

```bash
# Offline analysis of a passive capture (run on a monitoring host, not on the OT network)
zeek -C -r ot_span_capture.pcap
zeek-cut id.orig_h id.resp_h func < modbus.log | sort | uniq -c | sort -rn
zeek-cut id.orig_h id.resp_h fc_request < dnp3.log | sort | uniq -c | sort -rn
```

### Phase 2 — Implement

1. **Remove internet exposure.** No field device or protocol gateway should be reachable from the internet; remote access goes through a brokered, MFA-protected path (see [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md)).
2. **Define zones and conduits** per IEC 62443-3-2. Place controllers in a control zone, SCADA masters in a supervisory zone, and allow only the documented conduit between them.
3. **Enforce function-code allowlists** on an OT-aware firewall at the conduit. Express policy as master → device → permitted codes. The block below is vendor-neutral and illustrative; translate it into your firewall's Modbus/DNP3 DPI objects.

```yaml
# Illustrative conduit policy (vendor-neutral, translate to your OT firewall)
conduit: scada-to-line3-plcs
default_action: deny-and-log
rules:
  - src: 10.20.1.10          # primary SCADA master
    dst: 10.30.3.0/27        # line 3 PLCs
    protocol: modbus-tcp
    allow_function_codes: [1, 2, 3, 4, 6, 16]
    unit_ids: [1]
  - src: 10.20.1.40          # historian collector
    dst: 10.30.3.0/27
    protocol: modbus-tcp
    allow_function_codes: [3, 4]   # read-only
  - src: 10.20.1.10
    dst: 10.30.9.5           # substation RTU
    protocol: dnp3
    allow_function_codes: [1, 3, 4, 20, 21]  # no restart or stop
```

4. **Enable DNP3 Secure Authentication** on critical outstations and masters. Configure per-user update keys, require authentication of critical function codes (operate, direct operate, restarts, file transfer), and manage keys through the vendor's key management or IEC 62351-8 roles where supported.
5. **Adopt Modbus/TCP Security** (TLS 1.2+ mutual authentication on TCP 802, role carried in the X.509 certificate) on new deployments and when gateways support it; terminate legacy Modbus behind a secure gateway otherwise.
6. **Harden devices:** restrict accepted master IPs where the controller supports it, map write-capable registers to a narrow range, keep PLC key switches in RUN, and disable unused services.
7. **Enable protocol parsers** in passive sensors. Suricata ships Modbus and DNP3 parsers that must be enabled.

```yaml
# suricata.yaml excerpt
app-layer:
  protocols:
    modbus:
      enabled: yes
      detection-ports:
        dp: 502
    dnp3:
      enabled: yes
      detection-ports:
        dp: 20000
```

### Phase 3 — Roll out

- **Pilot:** one non-critical cell or a test bench. Put the OT firewall in monitor/learn mode for several weeks across normal operations, maintenance windows and month-end processes before enforcing.
- **Broad:** enforce per conduit during planned outages, with operations and the control engineer present. Enable DNP3 SA on one outstation pair first and watch for timeouts and key-change errors.
- **Enforce:** default-deny on every conduit, alerts on any write outside the baseline.
- **Compatibility risks:** missed engineering or diagnostic traffic, vendor tools that use unexpected function codes, latency or timeouts from inline DPI, firmware bugs in SA implementations. **Rollback:** keep a pre-approved bypass (fail-open rule or physical bypass) documented in the change record, and test it before enforcement. Safety and availability come first.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Passive inventory and communication baseline | OT security engineer | M |
| Zone and conduit design | OT architect / control engineering | M |
| OT firewall function-code policy | OT network team | M |
| DNP3 SA and Modbus/TCP Security enablement | Control systems engineer / vendor | L |
| Controller write restrictions and interlocks review | Control engineering / process safety | M |
| Detection rules and SOC runbook | SOC / detection engineering | S |

## 7. Verification and testing

- **Exposure:** your external attack-surface monitoring shows no OT protocol ports reachable; firewall exports show no inbound rule to TCP 502, 802 or 20000 from untrusted zones.
- **Policy enforcement:** in a lab or test bench (never on the live process), send a write function code from a non-authorized host and confirm the OT firewall drops and logs it, while the authorized master still works.
- **Detection:** replay a lab capture containing an out-of-baseline write through the sensor and confirm the alert fires.

```bash
# Lab only: replay a recorded test capture into an isolated sensor interface
tcpreplay --intf1=lab-sensor0 --mbps=10 lab_unauth_write.pcap
grep -c "Unauthorized_Modbus_Write" /opt/zeek/logs/current/notice.log
```

- **DNP3 SA:** confirm in the outstation diagnostics that critical function codes trigger a challenge and that requests without valid HMAC are rejected (lab test with the vendor's tool).
- **Change control:** compare the firewall rule set and baseline monthly against the approved conduit list.

## 8. Detection and monitoring

**Log sources:** passive sensor logs (Zeek `modbus.log`, `dnp3.log`, `notice.log`; Suricata EVE), OT firewall logs, SCADA event journals, historian values, controller diagnostic buffers.

**Key signals:**
- Write or operate function codes from any host outside the authorized master list.
- New master-device pairs, new unit IDs, or Modbus exception responses rising sharply (probing).
- DNP3 COLD_RESTART, WARM_RESTART, STOP_APPL or DISABLE_UNSOLICITED from unexpected sources.
- Process values changing with no matching operator action in the HMI journal.

```zeek
module OTWatch;
export {
    redef enum Notice::Type += { Unauthorized_Modbus_Write };
    const modbus_masters: set[addr] = { 10.20.1.10 } &redef;
    const write_codes: set[count] = { 5, 6, 15, 16, 22, 23 } &redef;
}

event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool)
    {
    if ( ! is_orig || headers$function_code !in write_codes )
        return;
    if ( c$id$orig_h in modbus_masters )
        return;
    NOTICE([$note=Unauthorized_Modbus_Write, $conn=c,
            $msg=fmt("Modbus FC %d from %s to %s", headers$function_code,
                     c$id$orig_h, c$id$resp_h),
            $identifier=cat(c$id$orig_h, c$id$resp_h)]);
    }
```

```text
alert dnp3 !$DNP3_MASTERS any -> $DNP3_OUTSTATIONS any (msg:"OT DNP3 restart from non-master"; dnp3_func:13; sid:9220101; rev:1;)
alert modbus !$MODBUS_MASTERS any -> $MODBUS_DEVICES 502 (msg:"OT Modbus write from non-master"; modbus: access write; sid:9220102; rev:1;)
```

**Expected false positives:** engineering laptops during approved maintenance, vendor commissioning tools, redundant or backup masters missing from the allowlist, and HMI failover events.

## 9. Incident response playbook

1. **Triage:** confirm with operations whether the command was intentional; correlate sensor alerts with HMI journals and historian trends. Treat unexplained writes as safety-relevant.
2. **Contain:** block the source at the conduit firewall; if needed, move affected equipment to local or manual control under operations' direction. Do not power-cycle controllers without engineering approval.
3. **Scope:** list every device the source touched and every function code sent; check other zones for the same source and for the path it used (VPN, IT host, vendor link).
4. **Eradicate:** remove the access path, rebuild the compromised host, rotate any remote-access credentials, close internet exposure.
5. **Recover:** verify setpoints and logic against known-good engineering baselines, restore values, and return to automatic control in steps with operations sign-off.
6. **Lessons learned:** tighten function-code allowlists, add the source pattern to detection, prioritise DNP3 SA or Modbus/TCP Security on the affected devices, and report to sector authorities or CISA as required.

## 10. Implementation checklist

- [ ] Passive asset and communication inventory completed (no active scanning of live controllers)
- [ ] No OT protocol port reachable from the internet
- [ ] Zones and conduits documented per IEC 62443-3-2
- [ ] OT firewall enforces master → device → function-code allowlists with default deny
- [ ] Read-only conduits for historian and IT consumers
- [ ] DNP3 Secure Authentication enabled on critical outstations
- [ ] Modbus/TCP Security or secure gateway on new and critical Modbus links
- [ ] Controller write ranges, master restrictions and key switch RUN mode verified
- [ ] Zeek/Suricata Modbus and DNP3 parsers enabled and alerting
- [ ] Rollback/bypass procedure tested before enforcement
- [ ] OT incident playbook agreed with operations and process safety

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-3-2 (security risk assessment, zones and conduits) and 62443-3-3 (system security requirements)
- IEEE 1815-2012 (DNP3) Secure Authentication and IEC 62351-5
- Modbus Organization — MODBUS/TCP Security Protocol Specification
- MITRE ATT&CK for ICS — T0855 Unauthorized Command Message, T0836 Modify Parameter, T0883 Internet Accessible Device
- CISA — Primary Mitigations to Reduce Cyber Threats to Operational Technology
- CISA ICS advisories and Cross-Sector Cybersecurity Performance Goals
- Zeek documentation — Modbus and DNP3 analyzers; Suricata documentation — Modbus and DNP3 keywords
