# Firewall rule drift and overly permissive network ACLs

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md), [Flat networks and segmentation bypass](../10-network/35-flat-networks-and-segmentation-bypass.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md), [Exposed RDP](../10-network/17-exposed-rdp.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** CWE-284 / MITRE ATT&CK T1190, T1133, T1562.004 / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

On-premises firewalls, router ACLs and Layer 3 switch filters accumulate rules for years: temporary exceptions that never expire, `any`-to-`any` rules added during outages, objects that still point at decommissioned servers, and rules shadowed by broader ones above them. The resulting rule base silently allows far more than the documented design, so segmentation that exists on paper does not exist on the wire. The control that matters most is managing the rule base as code with mandatory ownership, expiry and automated policy analysis (shadowing, overly broad and unused rules) gating every change, plus a recurring recertification that removes what no one claims.

## 2. How the attack works

This is not a single exploit but an exposure that attackers rely on during almost every intrusion. Cloud security groups are covered in [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md); this page focuses on enterprise perimeter, data-center and internal firewalls and on device ACLs.

How drift happens:
- **Emergency and troubleshooting rules.** An outage is fixed by opening `any` service between two zones; the ticket closes, the rule stays.
- **Rules without owners or expiry.** Project, vendor and migration rules outlive the project. Nobody can say whether they are needed, so nobody removes them.
- **Object rot.** Address objects keep IPs of retired servers; when the IP is reused by a new system, the old permission silently applies to it.
- **Overly broad definitions.** Large subnets (`/8`, `/16`), "any" ports, service groups that bundle management protocols with application ports, and `permit ip any any` lines on router ACLs.
- **Shadowing and ordering errors.** A broad allow placed above a specific deny makes the deny dead code; on routers, a missing final deny-and-log hides what is really passing.
- **Platform sprawl.** Perimeter NGFWs, internal firewalls, router ACLs, host firewalls and SD-WAN policies are managed by different teams with different tools, so no one sees the effective end-to-end policy.
- **Disabled host firewalls.** Windows Defender Firewall or Linux nftables turned off "temporarily" removes the last layer of filtering.

How attackers benefit: external reconnaissance finds services that were never meant to be internet-reachable (management GUIs, RDP, databases); after an initial foothold, permissive internal rules let the attacker move from user VLANs to servers, backups and management networks; and egress rules allowing any destination enable command-and-control and exfiltration. Attackers who gain device access may also add their own rules (ATT&CK T1562.004), which blend in with an already messy rule base. Breach reports regularly cite "a forgotten rule" as the path from the internet or a workstation to a critical system.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Temporary or broad rule added"] --> B["Rule never reviewed or expired"]
    B --> C["Attacker discovers reachable service"]
    C --> D["Initial access or lateral movement through permitted path"]
    D --> E["Reach to servers, backups or management zone"]
    E --> F["Data theft or ransomware"]
    P1["Rules as code with owner and expiry metadata"] -.blocks.-> A
    P2["Pre-change policy analysis for any and shadowed rules"] -.blocks.-> A
    P3["Hit-count based cleanup and recertification"] -.blocks.-> B
    P4["Zone-based default deny with explicit allows"] -.blocks.-> D
    P5["Host firewalls enforced by policy"] -.blocks.-> E
    D1["Detect: config change logs and unapproved rule diff"] -.detects.-> A
    D2["Detect: traffic hitting broad rules and deny-log anomalies"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** a rule base with no enforced ownership, review or expiry; changes made directly on devices instead of through a controlled pipeline; no continuous comparison of effective policy with intended segmentation.
- **Assets at risk / impact:** every system behind the permissive rule: management interfaces, domain controllers, databases, backup servers, OT gateways. Impact includes direct internet exposure, unconstrained lateral movement and uncontrolled egress for exfiltration.
- **Affected environments:** perimeter and internal NGFWs (Palo Alto Networks, Fortinet, Cisco ASA/FTD, Check Point, Juniper SRX), router and Layer 3 switch ACLs, data-center fabrics, Windows Defender Firewall and Linux nftables/iptables on servers, and SD-WAN or branch firewalls.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Every rule has owner, business justification, ticket and expiry date | Prevent | P1 |
| Change process | Rules managed as code in version control with peer review | Prevent | P1 |
| Change process | Automated policy analysis blocks `any`, shadowed and segmentation-violating rules | Prevent | P1 |
| Design | Zone-based default deny with a documented segmentation matrix | Prevent | P1 |
| Hygiene | Hit-count review and removal of unused rules and stale objects | Prevent | P1 |
| Management | Admin access to firewalls restricted to a management network with MFA | Prevent | P1 |
| Host | Host firewalls enforced by GPO / configuration management | Prevent | P2 |
| Egress | Outbound allowlisting for servers and sensitive zones | Prevent | P2 |
| Logging | Config change and deny/allow logs forwarded to SIEM | Detect | P1 |
| Drift | Scheduled diff of running config against the approved baseline | Detect | P1 |
| Response | Emergency rule rollback and rule-level containment runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export the full rule base and object database from every firewall, router and Layer 3 switch; include host-firewall state for servers.
- Use a firewall policy analysis tool (commercial analyzers or open-source Batfish) to list: rules with `any` source, destination or service; shadowed and redundant rules; rules with zero hits over 90+ days; objects that resolve to unassigned or reused IPs; rules with no comment or ticket.
- Compare effective reachability with the intended segmentation matrix (user to server, server to management, internet to DMZ only).
- From an authorized external scan, list internet-reachable services and match each one to the rule that allows it.
- Identify who can change each device, how (GUI, CLI, manager), and whether changes are logged off-box.

### Phase 2 — Implement

1. **Define the segmentation matrix.** Document zones (internet, DMZ, user, server, management, OT, backup) and the allowed flows between them; everything else is denied and logged.
2. **Mandatory rule metadata.** Require owner, ticket ID and expiry in the rule description or tags; reject changes without them. Example intent in a vendor-neutral form:

```yaml
# rules/dc-east/app-payments.yaml
- name: app-payments-to-db
  owner: payments-team
  ticket: CHG-20481
  expires: 2027-06-30
  from_zone: app
  to_zone: db
  source: [grp-payments-app]
  destination: [grp-payments-db]
  service: [tcp/5432]
  action: allow
  log: true
```

3. **Policy analysis gate in CI.** Load the candidate configs into Batfish and fail the pipeline on unreachable (shadowed) lines and on forbidden flows:

```python
from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints

bf = Session(host="batfish.internal")
bf.set_network("corp")
bf.init_snapshot("snapshots/candidate", name="candidate", overwrite=True)

shadowed = bf.q.filterLineReachability().answer().frame()
assert shadowed.empty, f"Shadowed ACL lines:\n{shadowed}"

# Users must never reach the management zone on SSH or HTTPS
hc = HeaderConstraints(srcIps="10.20.0.0/16", dstIps="10.99.0.0/24",
                       applications=["ssh", "https"])
hits = bf.q.searchFilters(headers=hc, action="permit").answer().frame()
assert hits.empty, f"Forbidden user-to-mgmt permits:\n{hits}"
```

4. **Remove `any` rules.** Replace `any`-service rules with the observed applications (use traffic logs or NGFW application identification to learn them), and replace large subnets with specific address groups.
5. **Hit-count cleanup.** Review rules with no hits for 90 days; disable first, then delete after a grace period. Do not reset hit counters without exporting them.
6. **Explicit deny and log at the end of every ACL** so blocked traffic is visible (Cisco IOS example):

```text
ip access-list extended USER-TO-SERVER
 remark CHG-20481 owner=payments-team expires=2027-06-30
 permit tcp 10.20.0.0 0.0.255.255 host 10.30.5.10 eq 443
 deny   ip any any log
```

7. **Enforce host firewalls.** Use GPO `Computer Configuration > Windows Settings > Security Settings > Windows Defender Firewall with Advanced Security` to keep all profiles on with inbound default block, and prevent local rule merging on servers:

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True `
  -DefaultInboundAction Block -DefaultOutboundAction Allow `
  -AllowLocalFirewallRules False -LogBlocked True
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, AllowLocalFirewallRules
```

8. **Restrict who can change rules.** Admin interfaces only on the management network, MFA through TACACS+/RADIUS, role-based access, and all changes via the firewall manager or pipeline.
9. **Off-box change logging and drift detection.** Forward config audit logs to the SIEM and run a nightly job comparing running configs with the approved version in Git.

### Phase 3 — Roll out

- **Pilot:** one firewall pair or one data-center zone; run the analysis gate in report-only mode and clean up the top 20 broadest rules with owners.
- **Broad:** extend rules-as-code and the CI gate to all firewalls; start quarterly recertification where owners must re-approve each rule or it is disabled.
- **Enforce:** block direct CLI/GUI changes except break-glass; expired rules auto-disabled; segmentation-violating rules require security architecture approval.
- **Compatibility risks:** removing "unused" rules breaks quarterly or annual jobs (year-end batch, DR tests); tightening `any` service breaks applications that use dynamic ports. **Rollback:** disable rather than delete for one full business cycle, keep the previous config version in Git for one-command restore, and use logging-only allow rules to learn traffic before tightening.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Segmentation matrix and zone design | Security architecture | M |
| Rules-as-code repository and CI gate | Network engineering / NetDevOps | L |
| Rule cleanup and `any` removal | Network security | L |
| Rule recertification process | Application owners / GRC | M |
| Host firewall GPO baseline | Windows / Linux platform teams | M |
| Change logging and drift detection | SOC / detection engineering | S |

## 7. Verification and testing

- **Static analysis:** the CI gate fails a test branch that adds a `permit ip any any` line or a rule allowing users to reach the management zone.
- **Reachability tests:** Batfish `searchFilters` / `reachability` questions confirm no path exists for each forbidden flow in the segmentation matrix.
- **Live validation:** from authorized test hosts in each zone, connection tests to sample ports in other zones match the matrix (expected blocks are blocked and logged).
- **External exposure:** an authorized external scan returns only the services listed in the published-services inventory.
- **Host firewall:** `Get-NetFirewallProfile` on a sample of servers shows all profiles enabled with inbound block; on Linux, `nft list ruleset` shows a default drop policy on the input chain.
- **Metadata compliance:** a report shows 100% of rules with owner, ticket and expiry; zero rules past expiry still enabled.

## 8. Detection and monitoring

**Log sources:** firewall configuration/audit logs (Palo Alto config log, FortiGate event log, Cisco ASA syslog 111008/111010, Check Point audit log), firewall traffic logs, Windows Security events 4946/4947/4948/4950 (firewall rule added, modified, deleted, setting changed), configuration-management drift reports.

**Key signals:**
- A rule created or modified outside an approved change window or by an account not in the network-admin group.
- New rules with `any` source, destination or service, or rules that open management ports from user or internet zones.
- Running config differs from the approved Git version.
- Sudden traffic on rules that had zero hits, especially from internet or user zones to servers.
- Host firewall disabled or default inbound action changed on servers.

```spl
index=network sourcetype=cisco:asa message_id IN (111008, 111010)
| rex field=_raw "executed (the command )?'?(?<cmd>[^']+)"
| where match(cmd, "(?i)(access-list .* permit (ip|tcp|udp) any|no access-list|access-group)")
| lookup approved_change_windows host OUTPUT window_open
| where isnull(window_open) OR window_open="false"
| table _time host user cmd
```

**Expected false positives:** emergency changes made under an incident ticket, automation accounts pushing approved changes, and vendor maintenance. Tie alerts to the change system so approved changes are auto-suppressed.

## 9. Incident response playbook

1. **Triage:** identify the rule, who created it, when, and through which interface; confirm whether it matches an approved change.
2. **Contain:** disable the rule (do not delete, to preserve evidence) and block any active sessions it permitted; if the firewall admin account is suspected compromised, lock it and rotate credentials.
3. **Scope:** query traffic logs for all sessions that matched the rule since creation; identify destination hosts reached and data volumes.
4. **Eradicate:** remove unauthorized rules and objects; compare the full config with the last known-good version for other changes; investigate reached hosts for compromise.
5. **Recover:** restore the approved configuration from version control and re-enable only verified business flows.
6. **Lessons learned:** add the pattern to the CI policy gate, tighten admin access to firewalls, and shorten the recertification interval for the affected zone.

## 10. Implementation checklist

- [ ] Segmentation matrix documented and approved
- [ ] Every rule carries owner, ticket and expiry metadata
- [ ] Rule bases stored as code with peer-reviewed changes
- [ ] CI policy gate blocks `any` rules, shadowed lines and forbidden flows
- [ ] Rules with zero hits for 90 days disabled, then removed
- [ ] Explicit deny-and-log at the end of every ACL and zone pair
- [ ] Host firewalls enforced on servers with local rule merging disabled
- [ ] Firewall admin access limited to management network with MFA
- [ ] Config change logs forwarded off-box and alerted outside change windows
- [ ] Nightly drift check against the approved configuration
- [ ] Quarterly rule recertification with auto-disable of unclaimed rules
- [ ] Authorized external scan matches the published-services inventory

## 11. References

- NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy
- NIST SP 800-53 Rev. 5 — SC-7 Boundary Protection; CM-3 Configuration Change Control; CM-6 Configuration Settings
- CIS Critical Security Controls v8 — Control 4 (Secure Configuration), Control 12 (Network Infrastructure Management), Control 13 (Network Monitoring and Defense)
- PCI DSS v4.0 — Requirement 1 (Install and Maintain Network Security Controls), including periodic rule-set review
- Batfish documentation (filterLineReachability, searchFilters, reachability questions)
- CIS Benchmarks for Cisco IOS, Cisco ASA, Palo Alto Networks PAN-OS, Fortinet FortiGate and Check Point
- Microsoft documentation: Windows Defender Firewall with Advanced Security deployment guide; audit events 4946–4950
- MITRE ATT&CK T1562.004 Impair Defenses: Disable or Modify System Firewall
