# IT-to-OT lateral movement

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md), [Historian and data diode bypass](../22-ot-ics-scada/08-historian-and-data-diode-bypass.md), [OT ransomware and wipers](../22-ot-ics-scada/09-ot-ransomware-and-wipers.md), [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Pass-the-ticket](../18-active-directory-identity/06-pass-the-ticket.md)
> **Standards:** MITRE ATT&CK for ICS T0886 Remote Services / T0866 Exploitation of Remote Services / T0859 Valid Accounts / MITRE ATT&CK T1021 / IEC 62443-3-2 / NIST SP 800-82 Rev. 3

## 1. Summary

Most OT intrusions start in the corporate IT network: phishing, a vulnerable VPN or a ransomware foothold, followed by a move across the IT/OT boundary through shared accounts, dual-homed hosts, file shares or loosely filtered firewall rules. Once across, the attacker reaches HMIs, engineering workstations and controllers that were never designed to face a hostile network. The control that matters most is an enforced IT/OT demilitarised zone (Purdue level 3.5) with no direct traffic between IT and the control network, combined with a separate OT identity domain so IT credentials are worthless on the OT side. Monitoring the conduit for anything outside the brokered services catches the rest.

## 2. How the attack works

IT and OT networks are connected for business reasons: production data to ERP, historian replication, remote support, patch delivery, file transfers. Each connection is a potential path.

- **Shared identity.** OT hosts joined to the corporate Active Directory let an attacker who has stolen IT credentials or Kerberos tickets log in to HMIs and engineering stations directly. Trusts from IT forests into OT domains have the same effect.
- **Dual-homed hosts.** Historians, engineering laptops or "temporary" servers with one NIC on each network bypass the firewall entirely.
- **Permissive conduit rules.** Broad "any IT subnet to OT subnet on RDP/SMB" rules, or firewall exceptions added for a vendor project and never removed.
- **Shared services.** File shares, patch servers, AV consoles and backup systems that span both networks can be used to push tools or malware.
- **Remote access.** A compromised IT VPN that terminates inside the OT network, or remote desktop chains from IT jump hosts.

Real-world context: in the 2015 Ukrainian grid attack, attackers phished IT staff, harvested credentials and used the VPN into the control network. In 2021 Colonial Pipeline shut down pipeline operations as a precaution after ransomware hit IT systems, showing that weak IT/OT separation forces operational shutdown even when OT is not directly hit. Ransomware groups routinely spread into plant networks through shared AD and SMB.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Initial access in IT network"] --> B["Credential theft and IT recon"]
    B --> C["Finds path to OT: shared AD, dual-homed host, open rule"]
    C --> D["Moves into OT via RDP, SMB or VPN"]
    D --> E["Reaches HMI, EWS or controllers"]
    E --> F["Process disruption or OT ransomware"]
    ID["Separate OT AD forest, no trust"] -.blocks.-> B
    DMZ["IT/OT DMZ with brokered services only"] -.blocks.-> C
    NDH["No dual-homed hosts"] -.blocks.-> C
    JH["MFA jump host with session recording"] -.blocks.-> D
    ZC["Internal OT zones and conduits"] -.blocks.-> E
    D --> D1["Conduit firewall deny alerts"]
    D --> D2["OT logon from IT address alert"]
```

## 4. Threat model

- **Preconditions:** a foothold in IT; at least one path across the boundary (shared accounts, domain trust, dual-homed host, broad firewall rule, VPN into OT, shared management system); limited monitoring at the boundary.
- **Assets at risk / impact:** HMIs, engineering workstations, historians, SCADA servers and controllers; process availability and safety; precautionary shutdowns triggered by loss of confidence in OT integrity.
- **Affected environments:** any organisation with connected IT and OT — manufacturing, utilities, oil and gas, pharma, transport, building automation.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | IT/OT DMZ (Purdue 3.5); no protocol passes straight from IT to OT | Prevent | P1 |
| Network | Default-deny conduit firewalls, rules owned and reviewed by OT | Prevent | P1 |
| Network | No dual-homed hosts; verify via inventory | Prevent | P1 |
| Identity | Separate OT AD forest or standalone OT accounts, no trust from IT | Prevent | P1 |
| Access | Remote access to OT only via DMZ jump host with MFA and session recording | Prevent | P1 |
| Services | Brokered patch, AV and file transfer through DMZ, with scanning | Prevent | P2 |
| Data flow | Historian replication outbound to DMZ, unidirectional gateway for highest-criticality sites | Prevent | P2 |
| Network | OT egress to internet blocked | Prevent | P1 |
| Monitoring | Conduit flow monitoring and alerts on IT sources inside OT | Detect | P1 |
| Response | Pre-agreed IT/OT separation procedure ("isolate OT" playbook) | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every IT/OT connection: firewall rule exports, routing tables, VPN termination points, remote-access tools and shared services. Validate with passive flow data at the boundary.
- Identify OT hosts joined to the corporate domain and any trusts between IT and OT forests.
- Find dual-homed hosts from asset inventory and host configuration data (agent or local query on OT Windows hosts during maintenance), not by scanning the control network.
- List data flows that must cross the boundary and who owns each.

```powershell
# Run in the OT domain: list trusts (expect none to the IT forest)
Get-ADTrust -Filter * | Select-Object Name, Direction, TrustType, ForestTransitive
# On an OT Windows host (via inventory tooling): flag more than one active IPv4 interface
Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -ne '127.0.0.1' } |
    Select-Object InterfaceAlias, IPAddress
```

### Phase 2 — Implement

1. **Build the DMZ.** Place historian mirrors, patch/WSUS and AV update servers, file-transfer hosts and jump hosts in a DMZ between IT and OT firewalls. IT talks only to the DMZ; OT talks only to the DMZ.
2. **Default-deny conduit rules.** Explicit allows per service, source and destination, with an owner and expiry for every rule. The block below is an illustrative policy.

```yaml
# Illustrative IT/OT boundary policy (vendor-neutral)
it_to_dmz:
  - {src: it-users, dst: dmz-jumphost, port: 443, note: "web gateway to jump host, MFA"}
  - {src: it-erp, dst: dmz-historian-mirror, port: 443, note: "read-only API"}
dmz_to_ot:
  - {src: dmz-jumphost, dst: ot-ews, port: 3389, note: "recorded sessions only"}
  - {src: dmz-wsus, dst: ot-windows, port: 8530, note: "approved patches"}
ot_to_dmz:
  - {src: ot-historian, dst: dmz-historian-mirror, port: 5450, note: "replication, placeholder port"}
it_to_ot: []      # nothing direct
ot_to_internet: []
default: deny-and-log
```

3. **Separate identity.** Move OT hosts to a dedicated OT forest or standalone accounts, with no trust from the IT forest; use distinct admin accounts and passwords; enable MFA on the jump host.
4. **Remove dual-homed hosts** and any VPN that terminates directly in OT.
5. **Broker file transfers** through a DMZ host that scans files with multiple engines before they enter OT; ban direct SMB shares spanning zones.
6. **Historian data out, not in.** Replicate historian data from OT to a DMZ mirror; use a unidirectional gateway for the highest-criticality sites (see [Historian and data diode bypass](../22-ot-ics-scada/08-historian-and-data-diode-bypass.md)).
7. **Prepare isolation.** Document and test a procedure to cut the IT/OT link quickly while operations continue.

### Phase 3 — Roll out

- **Pilot:** one site; run new conduit rules in log-only for several weeks and review denies with operations and data owners.
- **Broad:** migrate site by site; domain migration needs coordination with SCADA vendors for service accounts.
- **Enforce:** default deny, quarterly rule recertification, rule expiry enforced.
- **Compatibility risks:** undocumented data flows (licensing servers, MES, reporting), SCADA products that depend on domain membership, vendor support processes. **Rollback:** keep the previous rule set ready to reapply for a specific flow; never fall back to "any-any".

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Connection mapping and flow ownership | OT security architect | M |
| DMZ build and conduit firewalls | OT network team | L |
| OT identity separation | OT systems administrator / IAM | L |
| Jump host with MFA and recording | OT security / IAM | M |
| Isolation procedure and exercise | OT security / operations / IT IR | S |
| Boundary detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Rules:** automated review of firewall exports confirms no rule from IT subnets to OT subnets and no rule from OT to the internet.
- **Identity:** `Get-ADTrust` in the OT domain returns no IT trust; IT credentials fail on a test OT host.
- **Dual-homing:** inventory query shows no OT host with interfaces in both networks.
- **Path testing:** from an IT test host, an authorized, in-scope connectivity test to a list of OT addresses shows every attempt denied and logged at the boundary (test against the firewall, not against controllers).
- **Isolation exercise:** cut the IT/OT link in a tabletop and a planned live drill; confirm operations continue.

## 8. Detection and monitoring

**Log sources:** IT/OT and DMZ firewall logs, jump host session and authentication logs, OT domain controller logs (4624, 4625, 4768, 4769), passive NDR at the boundary and inside OT.

**Key signals:**
- Any accepted connection from an IT subnet directly to an OT subnet.
- Logons on OT hosts from IT addresses or with IT-domain accounts.
- New protocols on the conduit (SMB, WinRM, PsExec-style service creation) or traffic volumes outside baseline.
- OT hosts attempting internet connections.

```kql
// Placeholder table/field names: replace OT_Firewall_CL and the subnets with your own
let it_ranges = dynamic(["10.0.0.0/12"]);
let ot_ranges = dynamic(["10.20.0.0/16", "10.30.0.0/16"]);
OT_Firewall_CL
| where TimeGenerated > ago(1h) and Action_s == "allow"
| where ipv4_is_in_any_range(SrcIP_s, it_ranges)
| where ipv4_is_in_any_range(DstIP_s, ot_ranges)
| summarize Conns = count(), Ports = make_set(DstPort_d) by SrcIP_s, DstIP_s, RuleName_s
| order by Conns desc
```

**Expected false positives:** legacy rules pending removal, misassigned subnets, and approved emergency changes not yet documented.

## 9. Incident response playbook

1. **Triage:** when IT is compromised, assess immediately whether OT is reachable from the affected hosts and accounts; check boundary logs for crossings.
2. **Contain:** execute the IT/OT isolation procedure if there is any doubt, keeping operations running; disable affected accounts in both domains; block the jump host if it is implicated.
3. **Scope:** review OT logons, NDR alerts and controller changes since the earliest IT indicator; check DMZ hosts for staging.
4. **Eradicate:** rebuild compromised DMZ and OT hosts, rotate OT credentials, remove the path used.
5. **Recover:** reconnect services one at a time with monitoring; verify OT integrity (logic compare, HMI images) before declaring normal.
6. **Lessons learned:** close the crossing path permanently, update the rule review process, and report as required.

## 10. Implementation checklist

- [ ] All IT/OT connections mapped with an owner per flow
- [ ] IT/OT DMZ in place, no direct IT-to-OT traffic
- [ ] Default-deny conduits with rule owners and expiry dates
- [ ] OT hosts in a separate identity domain with no IT trust
- [ ] No dual-homed hosts, no VPN terminating in OT
- [ ] Jump host with MFA and session recording for all remote access
- [ ] File transfer and patching brokered via DMZ with scanning
- [ ] OT egress to internet blocked
- [ ] Alerts on IT sources and IT accounts inside OT
- [ ] IT/OT isolation procedure tested in a drill
- [ ] Quarterly conduit rule recertification

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-3-2 (zones and conduits) and 62443-3-3 (system security requirements)
- MITRE ATT&CK for ICS — T0886 Remote Services, T0866 Exploitation of Remote Services, T0859 Valid Accounts
- CISA — Primary Mitigations to Reduce Cyber Threats to Operational Technology
- CISA Cross-Sector Cybersecurity Performance Goals
- NERC CIP-005 Electronic Security Perimeter(s) (electric sector)
- SANS — The Five ICS Cybersecurity Critical Controls
