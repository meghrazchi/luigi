# Third-party remote access abuse

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Engineering workstation compromise](../22-ot-ics-scada/06-engineering-workstation-compromise.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [HMI compromise](../22-ot-ics-scada/03-hmi-compromise.md), [Managed service provider (MSP) compromise](../23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md), [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [Exposed RDP](../10-network/17-exposed-rdp.md)
> **Standards:** MITRE ATT&CK for ICS T0822 External Remote Services / T0859 Valid Accounts / T0886 Remote Services / MITRE ATT&CK T1133 External Remote Services / T1199 Trusted Relationship / IEC 62443-2-4 / NIST SP 800-82 Rev. 3

## 1. Summary

OEMs, integrators and maintenance contractors routinely need remote access to industrial systems, and that access is often provided by always-on VPNs, shared accounts, cellular modems or desktop-sharing tools that bypass the site's security architecture. Attackers abuse these paths with stolen vendor credentials, compromised vendor environments or exposed remote-access software to reach HMIs and engineering workstations directly. The control that matters most is brokering every third-party session through an IDMZ secure remote access gateway with per-user MFA, time-bound approval, least-privilege target scoping and session recording — with no direct paths left around it.

## 2. How the attack works

Third-party access is a trusted relationship that crosses the IT/OT boundary by design. Over time sites accumulate many such paths: a vendor VPN profile per OEM, a remote-desktop tool installed on an HMI "for support", a cellular router inside a panel, a shared "vendor" account whose password has never changed.

In depth:
- **Credential abuse.** Shared or generic vendor accounts without MFA are reused across customers; one leaked or phished password opens many sites. The Colonial Pipeline intrusion (2021) began through a legacy VPN account without MFA — the resulting IT ransomware led to a precautionary OT shutdown.
- **Compromised vendor.** An attacker inside a vendor or MSP environment inherits its standing access to every customer, the same pattern seen in broader MSP supply-chain incidents.
- **Unmanaged remote-access tools.** Desktop-sharing software installed directly on HMIs or EWS creates internet-reachable control paths; the widely reported 2021 Oldsmar water treatment event involved such a tool on an operator workstation.
- **Shadow connectivity.** Cellular modems, wireless bridges and dial-up links installed by vendors for convenience bypass firewalls entirely and often are not on any inventory.
- **Over-broad reach.** A VPN that lands the vendor on a flat OT network lets them (or an attacker using their account) reach every controller, not just the machine under warranty.

Why it matters: activity arrives with valid credentials over an approved channel, so perimeter controls let it through. Root causes are convenience-driven provisioning, missing contracts and offboarding, and no single broker for remote sessions.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Stolen vendor credential or compromised vendor network"] --> B["Connects over vendor VPN, remote tool or modem"]
    B --> C["Lands in OT network with broad reach"]
    C --> D["Interactive session on HMI or EWS"]
    D --> E["Setpoint change, logic download or ransomware staging"]
    M["Per-user accounts with phishing-resistant MFA"] -.blocks.-> A
    G["IDMZ secure remote access gateway only path"] -.blocks.-> B
    T["Time-bound approval by site operations"] -.blocks.-> B
    S["Target scoping per session to named assets"] -.blocks.-> C
    R["Session recording and live supervision"] -.blocks.-> E
    B --> D1["Alert on access outside approved window"]
    C --> D2["NSM alert on remote tool or new external flow"]
```

## 4. Threat model

- **Preconditions:** at least one remote path into OT exists that is not brokered, lacks MFA, uses shared credentials, or is always on; the vendor's own environment or credential is compromised; access is not scoped to specific assets.
- **Assets at risk / impact:** HMIs, EWS, controllers and SIS reachable by the vendor; process availability and safety; regulated operations (water, power, pipelines) with reporting obligations.
- **Affected environments:** sites with OEM-maintained skids and packaged units, integrator-supported DCS/SCADA, remote unmanned facilities (pump stations, substations, wells), and building automation with outsourced support.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Single brokered path: secure remote access gateway or jump host in the IDMZ | Prevent | P1 |
| Identity | Named per-user vendor accounts, phishing-resistant MFA, no shared accounts | Prevent | P1 |
| Process | Time-bound, ticket-linked access approved by site operations | Prevent | P1 |
| Authorization | Per-session target allowlist and protocol restrictions | Prevent | P1 |
| Monitoring | Session recording, live shadowing for high-risk work, kill switch | Detect/Respond | P1 |
| Network | Remove or disable unmanaged modems and remote-desktop tools | Prevent | P1 |
| Network | Block outbound remote-access SaaS domains and ports from OT | Prevent | P2 |
| Contract | IEC 62443-2-4 requirements, breach notification and offboarding in vendor contracts | Prevent | P2 |
| Detection | Alerts on sessions outside windows and on unknown external flows | Detect | P2 |
| Response | Per-vendor disable procedure and credential rotation | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Interview operations and maintenance to list every vendor that connects remotely and how; cross-check with firewall rules, VPN profiles and purchase orders for remote support.
- Use passive OT NSM to find flows from OT to the internet and to known remote-access SaaS services; walk down panels and remote sites for cellular routers and modems.
- List accounts used by third parties in OT and IT directories, VPN concentrators and on individual HMIs; flag shared, never-expiring or MFA-less accounts.
- For each path, record what the vendor can reach once connected versus what they actually need.

### Phase 2 — Implement

1. **Stand up one broker.** Deploy a secure remote access gateway or hardened jump host in the IDMZ. Vendors authenticate to it from outside; the broker alone opens connections inward to named targets.
2. **Per-user identity with MFA.** Issue named accounts to each vendor technician, federated or local, with phishing-resistant MFA (FIDO2 or certificate-based) where supported and an expiry date tied to the contract.
3. **Time-bound approvals.** Accounts are disabled by default; a request linked to a work order is approved by site operations, enabling access for a fixed window.

```yaml
# Example access policy (illustrative schema for a remote access broker)
vendor: acme-oem
users: [j.doe@acme.example, a.lee@acme.example]
mfa: required_fido2
default_state: disabled
approval:
  approver_group: site-ops-shift-lead
  requires_ticket: true
  max_duration_hours: 4
targets:
  - host: hmi-line3.ot.local      # placeholder
    protocols: [rdp]
  - host: ews-packaging.ot.local  # placeholder
    protocols: [rdp]
recording: true
file_transfer: scan_then_allow
live_supervision: required_for_write_operations
```

4. **Scope network reach.** IDMZ-to-OT firewall rules allow only the broker's addresses to the approved targets on the approved ports; no vendor VPN terminates directly into Level 2 or below.
5. **Record and supervise.** Record every session; require an operator to shadow sessions that will change logic or setpoints, with a documented kill switch.
6. **Remove side doors.** Uninstall remote-desktop tools from HMIs/EWS, decommission or physically disconnect modems (keep them under change control if contractually required, powered only during approved windows), and block outbound remote-access services at the OT boundary.

```text
# Zone firewall intent (express in your firewall's syntax)
permit  IDMZ-SRA-broker  -> OT-L2-targets  tcp/3389   log
deny    any-external     -> OT-any         any        log
deny    OT-any           -> internet       any        log   # incl. remote-access SaaS
```

7. **Contracts and offboarding.** Add IEC 62443-2-4 style requirements to vendor contracts: named users, MFA, prompt notification of compromise, prompt removal of leavers, and evidence of their own security controls.
8. **Vendor file transfer.** Route files (patches, logic) through the broker's scanning and approval workflow, never through direct shares.

### Phase 3 — Roll out

- **Pilot:** onboard one cooperative OEM and one site; keep the old path available but disabled, enabled only as a documented fallback.
- **Broad:** migrate vendors by criticality; publish a cutover date after which unbrokered paths are removed.
- **Enforce:** remove legacy VPN profiles and remote tools; quarterly access recertification per vendor.
- **Compatibility risks:** emergency breakdowns at night need fast access — define an on-call approver and an emergency approval path rather than leaving accounts always on. Some OEM tools need specific ports or licensing callbacks; test them in the pilot. **Rollback:** a pre-approved, time-limited emergency path that is logged and reviewed after use.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Remote path discovery and site walk-downs | OT security / site engineering | M |
| Secure remote access broker deployment | OT network / OT security | L |
| Vendor identity, MFA and approval workflow | IAM team with site operations | M |
| Removing modems and remote tools | Site engineering with vendors | M |
| Contract clauses and offboarding | Procurement / legal / OT security | M |
| Session monitoring and alerting | SOC / OT security | S |

## 7. Verification and testing

- **Single path:** passive NSM shows no OT flows to external addresses except the broker conduit; a quarterly walk-down finds no unmanaged modems.
- **Default disabled:** attempt a vendor login without an approved window (authorized test account); it is denied and logged.
- **Scoping:** during an approved session, attempts to reach a non-approved target from the broker are blocked at the IDMZ firewall.
- **MFA:** confirm every vendor account in the broker has MFA enrolled and no shared accounts remain.
- **Recording:** sample sessions monthly and confirm recordings exist and are retrievable for the retention period.
- **Tool removal:** software inventory on HMIs/EWS contains no remote-desktop tools outside the approved list.

## 8. Detection and monitoring

**Log sources:** broker/jump host authentication and session logs, VPN logs, IDMZ firewall logs, OT NSM (Zeek conn logs or commercial OT NSM), Windows logon events on HMIs/EWS (4624 logon type 10), change and work-order system.

**Key signals:**
- Vendor login outside the approved window, from a new country or ASN, or without a matching ticket.
- RDP or remote-tool sessions to OT hosts whose source is not the broker.
- New outbound connections from OT to remote-access SaaS or unknown internet hosts.

```spl
index=ot_broker sourcetype=sra:session action=login
| lookup vendor_windows user OUTPUT window_start window_end ticket
| where isnull(ticket) OR _time < window_start OR _time > window_end
| stats count values(target) AS targets values(src_ip) AS src BY user vendor
```

```spl
index=ot_fw dest_port=3389 dest_zone="OT-*" NOT src_ip IN ("10.10.50.10")
| stats count BY src_ip dest_ip
```

Index, sourcetype, lookup (`vendor_windows`, built from approved work orders), zone names and the broker IP above are placeholders.

**Expected false positives:** emergency callouts approved by phone but recorded late, broker address changes during maintenance, and vendor technicians travelling.

## 9. Incident response playbook

1. **Triage:** identify the vendor account, session recording and targets touched; check with the vendor whether the session was theirs. Involve operations immediately if any write activity occurred.
2. **Contain:** terminate the session with the broker kill switch, disable all accounts for that vendor, and block any unbrokered path found (modem, remote tool).
3. **Scope:** review recordings and OT NSM for program downloads, setpoint changes and file transfers; check whether the vendor reports a compromise affecting other customers.
4. **Eradicate:** rotate credentials on every target the vendor reached; remove any persistence or tools left on HMIs/EWS; reimage if integrity is uncertain.
5. **Recover:** verify controller logic against golden copies; restore vendor access only after the vendor demonstrates remediation, with new credentials and tighter scoping.
6. **Lessons learned:** update contracts, shrink standing access, and share indicators with the sector ISAC and CISA as appropriate.

## 10. Implementation checklist

- [ ] Inventory of every third-party remote path, including modems and remote tools
- [ ] Secure remote access broker or jump host deployed in the IDMZ
- [ ] All vendor accounts named, MFA-enrolled and expiring
- [ ] Accounts disabled by default and enabled per ticketed, time-bound approval
- [ ] Per-session target allowlist enforced at the IDMZ firewall
- [ ] Sessions recorded and high-risk sessions supervised live
- [ ] Remote-desktop tools removed from HMIs and EWS
- [ ] Cellular modems removed or under change control and powered only when approved
- [ ] Outbound remote-access SaaS blocked from OT
- [ ] Vendor contracts include IEC 62443-2-4 requirements and breach notification
- [ ] Alerts for out-of-window logins and unbrokered RDP
- [ ] Per-vendor emergency disable procedure tested

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-2-4 — Security program requirements for IACS service providers
- ISA/IEC 62443-3-2 — Security risk assessment, zones and conduits
- CISA guidance on securing remote access software and the joint Guide to Securing Remote Access Software
- MITRE ATT&CK for ICS — T0822 External Remote Services, T0859 Valid Accounts
- MITRE ATT&CK — T1133 External Remote Services, T1199 Trusted Relationship
- NERC CIP-005 — Electronic Security Perimeters, Interactive Remote Access (for bulk electric system entities)
