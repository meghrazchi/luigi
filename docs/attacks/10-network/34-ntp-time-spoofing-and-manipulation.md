# NTP time spoofing and manipulation

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [GPS spoofing](../07-embedded-iot-radio/07-gps-spoofing.md), [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md), [Replay attack](../15-cryptography-data/06-replay-attack.md), [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md), [DHCP spoofing](../10-network/05-dhcp-spoofing.md)
> **Standards:** RFC 5905 (NTPv4) / RFC 8915 (Network Time Security) / CIS Controls v8 8.4 / NIST SP 800-53 Rev. 5 AU-8, SC-45

## 1. Summary

Many security controls silently assume the clock is right: certificate and token expiry, Kerberos tickets, one-time passwords, log timelines, backup retention and scheduled jobs. Classic NTP is unauthenticated UDP, so an on-path attacker, a rogue time server handed out by DHCP, a compromised upstream source or a spoofed GPS receiver can shift clocks, and an attacker with local admin rights can simply change the time to confuse investigations. Abuse of NTP servers as DDoS reflectors is a separate problem covered in [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md). The control that matters most is an authenticated, multi-source time hierarchy: a few hardened internal time servers that use NTS or symmetric-key authentication and several independent upstream sources, with every other system syncing only to them and alerting on large offsets.

## 2. How the attack works

Time protocols choose and trust sources; whoever can feed a host convincing timestamps controls its clock.

In depth:
- **On-path spoofing.** NTPv4 in its common unauthenticated mode accepts any well-formed response that matches the request. An attacker positioned via ARP spoofing, a rogue access point or a compromised router can answer instead of, or faster than, the real server.
- **Rogue sources by configuration.** DHCP option 42 (NTP servers) or Windows domain hierarchy can point clients at an attacker-controlled server if DHCP is spoofed or a domain controller is compromised. Devices with a single hard-coded or pool server have no second opinion.
- **Off-path techniques.** Academic research (for example the 2015 Boston University study on attacking NTP) showed that an off-path attacker can sometimes manipulate clients via spoofed Kiss-o'-Death packets or IP fragmentation; implementations have since added mitigations, but older embedded clients remain exposed.
- **Upstream compromise.** Stratum-1 servers that discipline from GNSS can be pulled off by GPS spoofing; a compromised internal time server shifts every client at once.
- **Local manipulation.** An attacker with administrator rights can change system time to make malicious activity appear at a different time, to reuse expired material, or to break log correlation.

Why it matters:
- **Cryptographic validity windows.** Setting a clock back can make expired or revoked certificates appear valid and defeat time-based caches; setting it forward can expire legitimate certificates and tokens (denial of service).
- **Authentication.** Kerberos rejects tickets outside the allowed skew (five minutes by default in Active Directory), so time drift breaks logons; TOTP codes depend on synchronized clocks; replay protections often rely on timestamps.
- **Forensics and detection.** Correlation across systems fails when clocks disagree, and time-based detections and retention can be evaded.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains on-path position or rogue DHCP"] --> B["Supplies false time responses"]
    A2["Attacker spoofs GNSS or compromises time server"] --> B
    B --> C["Client clock stepped or slewed"]
    C --> D["Expired certs accepted, tokens replayed, Kerberos broken"]
    C --> E["Log timelines corrupted"]
    NTS["NTS or symmetric-key authenticated NTP"] -.blocks.-> B
    MULTI["Four or more diverse sources with falseticker rejection"] -.blocks.-> B
    PIN["Clients use only internal time servers, ignore DHCP option 42"] -.blocks.-> A
    STEP["Step limits: makestep and MaxPhaseCorrection"] -.blocks.-> C
    GNSS["GNSS anti-spoofing and holdover oscillator"] -.blocks.-> A2
    C --> DET["Detect: offset alerts and time-change events 4616"]
```

## 4. Threat model

- **Preconditions:** clients use unauthenticated NTP; few or single time sources; attacker can reach the path (local network, compromised router), influence DHCP, compromise a time server or spoof GNSS; or has local admin rights.
- **Assets at risk / impact:** integrity of authentication (Kerberos, TOTP, SAML/JWT validity), certificate validation, audit log integrity and forensic timelines, scheduled backups and retention, financial and trading timestamps, OT process control and telecom synchronization.
- **Affected environments:** Active Directory domains (w32time hierarchy), Linux fleets (chrony, ntpd, systemd-timesyncd), network devices, hypervisors and VMs, cloud instances, IoT and OT devices, GNSS-disciplined stratum-1 appliances.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Internal time tier: 2–4 hardened servers; all clients sync only to them | Prevent | P1 |
| Protocol | NTS (RFC 8915) to upstream sources where supported | Prevent | P1 |
| Protocol | Symmetric-key authentication between internal servers and network devices | Prevent | P2 |
| Sources | At least four independent upstreams so falsetickers are rejected | Prevent | P1 |
| Client | Limit large steps after boot; bounded phase correction on Windows | Prevent | P2 |
| Host | Restrict "Change the system time" right; ignore DHCP-supplied NTP | Prevent | P2 |
| GNSS | Anti-spoofing receivers, antenna placement, holdover oscillators | Prevent | P3 |
| Network | ACLs: only time servers may reach external UDP 123 | Prevent | P2 |
| Monitoring | Offset, stratum and source-change alerts; time-change event auditing | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory time sources per platform: `w32tm /query /source` and `/status` on Windows, `chronyc sources -v` or `ntpq -p` on Linux, `show ntp associations` on network devices.
- Identify hosts syncing directly to the internet, to a single source, or to DHCP-supplied servers.
- Check AD hierarchy: the PDC emulator of the forest root should be the only DC syncing externally.
- Measure current offsets fleet-wide via monitoring to find drift and misconfigured hosts.
- Review who holds `SeSystemtimePrivilege` and whether time-change events are audited.

### Phase 2 — Implement

1. **Internal time tier with NTS upstream (chrony).** Two to four internal servers use several NTS-capable public or national sources plus a local reference if available.

```text
# /etc/chrony.conf on internal time servers
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server gps-ref.internal iburst key 10
minsources 3
makestep 1.0 3
maxchange 1000 1 2
keyfile /etc/chrony.keys
ntsdumpdir /var/lib/chrony
allow 10.0.0.0/8
cmdallow 127.0.0.1
leapsectz right/UTC
```

2. **Clients sync only to internal servers** and ignore DHCP-provided servers (on NetworkManager/dhclient, remove the `ntp-servers` request; on systemd-networkd set `UseNTP=no`).

```text
# /etc/chrony.conf on clients
server time1.corp.example iburst key 20
server time2.corp.example iburst key 20
server time3.corp.example iburst key 20
minsources 2
makestep 1.0 3
port 0
```

3. **Active Directory.** Configure the forest-root PDC emulator to use the internal time tier; leave other DCs and members on domain hierarchy (`NT5DS`). Bound how far a member will correct in one jump.

```powershell
# On the forest-root PDC emulator
w32tm /config /manualpeerlist:"time1.corp.example,0x8 time2.corp.example,0x8 time3.corp.example,0x8" `
      /syncfromflags:manual /reliable:yes /update
Restart-Service w32time
# On all machines via GPO-delivered registry (seconds)
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Config'
Set-ItemProperty $k -Name MaxPosPhaseCorrection -Value 3600
Set-ItemProperty $k -Name MaxNegPhaseCorrection -Value 3600
```

4. **Network devices.** Use NTP authentication to the internal servers and ACLs so devices do not serve time to arbitrary hosts. Use the strongest key algorithm the platform supports.

```text
ntp authentication-key 20 md5 <REPLACE-WITH-VAULTED-KEY>
ntp authenticate
ntp trusted-key 20
ntp server 10.0.1.10 key 20
ntp server 10.0.1.11 key 20
ntp access-group peer NTP-SERVERS
ntp access-group serve-only DENY-ALL
```

5. **Restrict local time changes.** Limit the "Change the system time" user right to `Administrators` and `LOCAL SERVICE`; enable the Security State Change audit subcategory so event 4616 is generated. On Linux, audit time syscalls.

```text
# /etc/audit/rules.d/50-time-change.rules
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
```

6. **Egress.** Allow outbound UDP 123 (and TCP 4460 for NTS-KE) only from the internal time servers.
7. **GNSS references.** If you run GPS-disciplined clocks, use receivers with spoofing detection, mount antennas with limited sky view of ground-level transmitters, and rely on holdover oscillators plus network sources as cross-checks.
8. **Virtualization and cloud.** Use the provider's time service (for example Amazon Time Sync Service or the hypervisor's host time integration) consistently, and avoid both host-integration and NTP fighting over the clock.

### Phase 3 — Roll out

- **Pilot:** deploy the internal time tier and point a test OU and a Linux group at it; watch offsets and Kerberos errors for a week.
- **Broad:** push client configuration via GPO and configuration management; move network devices to authenticated NTP.
- **Enforce:** egress ACL for UDP 123; compliance checks flag hosts with external or single sources.
- **Compatibility risks:** hosts with large existing offsets that cannot correct within bounded limits (fix manually first), devices without NTS or authentication support, VMs with conflicting time sources. **Rollback:** revert client config to previous servers via configuration management; keep the old time servers running during transition.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Internal time tier with NTS upstream | Infrastructure / platform team | M |
| AD time hierarchy and GPO | Windows / identity team | S |
| Linux and network device configuration | Linux and network engineering | M |
| Egress ACLs for NTP | Network security | S |
| Time-change auditing and offset monitoring | SOC / observability team | S |

## 7. Verification and testing

- `chronyc -N authdata` shows NTS (`NTS`) or key authentication for each source on time servers; `chronyc sources -v` shows at least three reachable sources.
- `w32tm /query /source` on members returns a DC; on the PDC emulator returns the internal tier; `w32tm /monitor` shows offsets under the threshold.
- `show ntp associations detail` on devices shows authenticated, synchronized peers.
- Lab test (authorized): present one deliberately wrong source to a time server and confirm it is marked as a falseticker and not selected; attempt a large step on a client after boot and confirm `makestep` or phase-correction limits refuse it.
- Changing time on a test host generates event 4616 or an auditd `time-change` record in the SIEM.

## 8. Detection and monitoring

**Log sources:** Windows Security log (4616), System log from the Time-Service provider, chrony/ntpd logs and `chronyc tracking` metrics, network device syslog, auditd, monitoring system offset metrics.

**Key signals:**
- Clock offset above a threshold (for example 1 second on servers) or sudden steps; stratum changes; selected source changes on time servers.
- Event 4616 from non-system processes or outside maintenance; auditd `time-change` events.
- Bursts of Kerberos pre-authentication failures citing clock skew; certificate validation errors across many hosts at once.
- Unexpected UDP 123 traffic to external servers from non-time-server hosts.

```kql
SecurityEvent
| where EventID == 4616
| where SubjectUserSid !in ("S-1-5-19", "S-1-5-18")   // LOCAL SERVICE, SYSTEM
| project TimeGenerated, Computer, SubjectAccount, EventData   // EventData holds PreviousTime, NewTime, ProcessName
| order by TimeGenerated desc
```

**Expected false positives:** VM resume or migration, hardware clock correction at boot, DST/time zone changes (time zone changes are a different event), administrators fixing drift, leap-second handling.

## 9. Incident response playbook

1. **Triage:** confirm which hosts have wrong time, by how much and since when; identify the source they synchronized to.
2. **Contain:** remove or block the rogue source (ACL, DHCP fix, disable compromised time server); pin affected hosts to known-good internal servers.
3. **Eradicate:** rebuild or reconfigure the compromised time server or GNSS receiver; remove unauthorized time-change rights; investigate local manipulation as a sign of broader compromise.
4. **Recover:** correct clocks in a controlled way; reissue tokens or sessions issued during the skewed period; re-check certificate validation decisions and backups taken during the window; annotate log timelines with the offset.
5. **Lessons learned:** add sources or NTS where the hierarchy was weak; tighten step limits and offset alerts.

## 10. Implementation checklist

- [ ] Internal time tier of 2–4 servers deployed
- [ ] NTS used to upstream sources where supported; at least four independent upstreams
- [ ] All clients sync only to internal servers; DHCP-supplied NTP ignored
- [ ] AD forest-root PDC emulator sources from the internal tier
- [ ] Bounded `MaxPosPhaseCorrection`/`MaxNegPhaseCorrection` and chrony `makestep`
- [ ] Network devices use authenticated NTP with access groups
- [ ] Outbound UDP 123 allowed only from time servers
- [ ] "Change the system time" right restricted; event 4616 audited
- [ ] auditd `time-change` rules on Linux
- [ ] Offset, stratum and source-change alerts in monitoring
- [ ] GNSS references have spoofing detection and holdover

## 11. References

- RFC 5905 Network Time Protocol Version 4; RFC 8915 Network Time Security for NTP; RFC 8633 NTP Best Current Practices
- NIST SP 800-53 Rev. 5 — AU-8 Time Stamps, SC-45 System Time Synchronization
- CIS Controls v8 — Safeguard 8.4 Standardize Time Synchronization
- Microsoft Learn: Windows Time service tools and settings; Audit Security State Change
- chrony documentation (`chrony.conf`: nts, minsources, makestep, maxchange)
- CIS Benchmarks for Linux — time synchronization and auditd time-change rules
- US Department of Homeland Security / CISA guidance on resilient Positioning, Navigation and Timing (PNT)
