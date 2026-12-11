# SD-WAN and SASE misconfiguration

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md), [VPN split tunneling and remote access risks](../10-network/40-vpn-split-tunneling-and-remote-access-risks.md), [IPsec and IKE misconfiguration](../10-network/41-ipsec-and-ike-misconfiguration.md), [Firewall rule drift and overly permissive network ACLs](../10-network/36-firewall-rule-drift-and-overly-permissive-network-acls.md), [Default credentials](../09-authentication-session/12-default-credentials.md)
> **Standards:** CWE-284, CWE-1188 / MITRE ATT&CK T1190, T1133, T1599 / NIST SP 800-207, NIST SP 800-215

## 1. Summary

SD-WAN and SASE (Secure Access Service Edge: SD-WAN plus cloud-delivered security such as secure web gateway, CASB, FWaaS and ZTNA) move routing and security policy out of individual boxes and into a central orchestrator and cloud tenant. That centralization is the risk: one exposed or weakly protected orchestrator, one over-broad bypass list, or one segment that leaks into another changes the security posture of every branch at once. The control that matters most is treating the SD-WAN/SASE management plane as a tier-0 system — reachable only from a privileged admin network with phishing-resistant MFA — and managing policy as reviewed, version-controlled code with fail-closed defaults.

## 2. How the attack works

Unlike a single misconfigured firewall, SD-WAN/SASE problems are usually systemic: the same template is pushed to hundreds of sites, so a single mistake is replicated everywhere and a single compromise controls everything.

In depth:
- **Exposed management plane.** Orchestrators, controllers and analytics portals (vendor-hosted or self-hosted) are often reachable from the internet for convenience. Several SD-WAN vendors have published advisories for authentication-bypass and command-injection flaws in manager components, and these have been exploited in the wild. A compromised orchestrator can push routes, disable inspection or add tunnels to every edge.
- **Weak administrative identity.** Local admin accounts that bypass SSO, shared vendor or MSP logins, API tokens without expiry, and RBAC where every operator is a full tenant administrator.
- **Edge onboarding and trust.** Zero-touch provisioning that accepts any device presenting a serial number, stale edge certificates that are never revoked after an RMA, or controllers that do not validate the edge allowlist let an unauthorized device join the overlay.
- **Segmentation leaks.** Overlay segments (VRFs/VPNs) for corporate, guest, PCI and OT traffic are joined by route leaking or service chaining that is broader than intended, recreating a flat network across all branches.
- **Inspection bypass.** Direct internet access (local breakout) rules that send traffic straight to the internet without passing the SSE stack; large "trusted application" bypass lists; TLS inspection exclusions by broad category; SASE agents configured to fail open when the cloud PoP is unreachable; unmanaged devices or specific user groups exempted from policy.
- **ZTNA scope creep.** Private-access application definitions published as whole subnets or wildcard ports, turning ZTNA into a full-tunnel VPN without the review that would have required.
- **Policy drift.** Emergency changes made directly in the console, never reconciled with the intended configuration, and nobody notices because there is no diff.

Why it matters: the attacker who controls or abuses SD-WAN/SASE policy gains reach to every site, can redirect traffic through infrastructure they control, and can blind the security stack that the organization believes is inspecting everything.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Find exposed orchestrator or weak admin login"] --> B["Gain management plane access"]
    B --> C["Push malicious or permissive policy"]
    C --> D["Traffic bypasses inspection or segments merge"]
    D --> E["Reach internal resources across all sites"]
    A2["Unauthorized edge device presents serial"] --> D
    M1["Management plane on admin network only"] -.blocks.-> A
    M2["SSO with phishing-resistant MFA, no shared logins"] -.blocks.-> B
    M3["Policy as code with peer review and signed changes"] -.blocks.-> C
    M4["Fail-closed agents and minimal bypass lists"] -.blocks.-> D
    M5["Edge allowlist, certificate revocation on RMA"] -.blocks.-> A2
    M6["Segment isolation tests per release"] -.blocks.-> E
    B --> D1["Detect: admin login from new IP or country"]
    C --> D2["Detect: policy change outside change window"]
```

## 4. Threat model

- **Preconditions:** the management plane is reachable from untrusted networks or protected only by passwords; policy is edited by hand without review; bypass, breakout or route-leak rules are broader than needed; agents fail open.
- **Assets at risk / impact:** routing and security policy for every site and remote user; confidentiality of traffic that is assumed to be inspected; segmentation of regulated environments (PCI, OT); availability of the whole WAN.
- **Affected environments:** SD-WAN fabrics (self-hosted or vendor-hosted controllers and edges), SSE/SASE tenants (SWG, CASB, FWaaS, ZTNA), MSP-managed WAN services, hybrid deployments mixing legacy MPLS with SD-WAN.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Management | Orchestrator and controller UI/API reachable only from privileged admin network or via ZTNA | Prevent | P1 |
| Identity | SSO with phishing-resistant MFA, break-glass accounts vaulted, no shared vendor logins | Prevent | P1 |
| Identity | Least-privilege RBAC: read-only, site operator, policy author, tenant admin | Prevent | P1 |
| Patch | Vendor advisories for manager and edge software tracked to critical SLA | Prevent | P1 |
| Control plane | Edge allowlist, certificate revocation on RMA or decommission | Prevent | P2 |
| Policy | Policy exported and stored as code, peer-reviewed, diffed nightly against live | Prevent/Detect | P1 |
| Data plane | Segment isolation with explicit, documented route leaks only | Prevent | P1 |
| Data plane | Local breakout only through SSE inspection, minimal bypass lists | Prevent | P2 |
| Agent | SASE client fail-closed for managed devices, tamper protection on | Prevent | P2 |
| Monitoring | Admin audit logs and policy-change events to SIEM | Detect | P1 |
| Response | Playbook for rolling back policy and rotating tenant credentials | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every orchestrator, controller, analytics node and SASE tenant, including MSP-operated ones; record where each admin UI and API is reachable from.
- Export all admin accounts and API tokens: which bypass SSO, which are shared, which have no expiry, which belong to departed staff or former vendors.
- Export the current policy set (segments, route leaks, breakout rules, bypass lists, TLS inspection exclusions, ZTNA app definitions, agent failure mode).
- Look for: management UI on the internet, `any` destinations in ZTNA apps, bypass entries by broad category, fail-open agents, guest segments that can route to corporate.

```bash
# Authorized check from an external vantage point: management UI must NOT answer
for host in sdwan-mgr.example.com sdwan-mgr2.example.com; do
  if curl -s -o /dev/null -m 5 -w '%{http_code}' "https://$host/" | grep -qv '^000$'; then
    echo "EXPOSED: $host answers from the internet"
  else
    echo "ok: $host not reachable"
  fi
done
```

### Phase 2 — Implement

1. **Lock down the management plane.** Bind controller and orchestrator interfaces to a dedicated management VRF or subnet; permit access only from privileged access workstations or a ZTNA app restricted to the network-admin group. For vendor-hosted tenants, enable the tenant's IP allowlist for admin login if offered.
2. **Fix admin identity.** Federate admin login to the corporate IdP with phishing-resistant MFA; disable or vault local accounts (one break-glass account, monitored); replace shared MSP logins with named accounts; give API tokens owners, scopes and expiry.
3. **Least-privilege RBAC.** Separate roles for monitoring, site operations, policy authoring and tenant administration; require a second approver for policy publication where the platform supports it.
4. **Edge trust.** Enforce the controller's device allowlist; revoke or invalidate certificates for returned, replaced and decommissioned edges; require manual approval of new edges outside a planned rollout.
5. **Segmentation.** Document each segment's purpose and permitted route leaks; remove unused leaks; ensure guest and IoT segments break out locally to the internet only, never to corporate segments.
6. **Inspection coverage.** Send local breakout through the SSE stack; reduce bypass lists to named destinations with an owner and expiry; keep TLS inspection exclusions specific (for example pinned or regulated destinations) rather than whole categories.
7. **Fail closed.** For managed devices, configure the SASE agent to block or restrict traffic when it cannot reach the service, with a documented exception for captive portals; enable agent tamper protection.
8. **Policy as code.** Export policy through the vendor API on a schedule, commit it to Git, and evaluate it in CI. Example policy check against an exported, vendor-neutral JSON representation (field names are placeholders to map to your export):

```rego
package sase.policy

deny[msg] {
  app := input.ztna_apps[_]
  app.destination == "0.0.0.0/0"
  msg := sprintf("ZTNA app %s publishes the whole internet", [app.name])
}

deny[msg] {
  b := input.bypass_rules[_]
  not b.expires
  msg := sprintf("Bypass rule %s has no expiry", [b.name])
}

deny[msg] {
  input.agent.failure_mode == "open"
  msg := "SASE agent is configured to fail open"
}
```

9. **Drift detection.** Nightly job compares the live export with the Git version and opens a ticket on any difference.

```python
import json, sys

live = json.load(open("export/live_policy.json"))      # produced by vendor API export job
approved = json.load(open("repo/approved_policy.json"))  # from the main branch

def flatten(d, prefix=""):
    out = {}
    for k, v in (d.items() if isinstance(d, dict) else enumerate(d)):
        key = f"{prefix}/{k}"
        out.update(flatten(v, key) if isinstance(v, (dict, list)) else {key: v})
    return out

a, b = flatten(approved), flatten(live)
diff = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
if diff:
    print("Policy drift detected:", *diff[:50], sep="\n  ")
    sys.exit(1)
```

### Phase 3 — Roll out

- **Pilot:** apply management-plane restrictions and SSO first (low user impact); trial fail-closed agents and reduced bypass lists with IT staff and one branch.
- **Broad:** roll segmentation clean-up and breakout changes region by region during maintenance windows; publish the exception process for bypass requests.
- **Enforce:** CI gate rejects non-compliant policy; console changes outside the pipeline trigger alerts; quarterly access review of admin accounts and tokens.
- **Compatibility risks:** applications broken by TLS inspection or removed bypasses; fail-closed agents blocking users behind captive portals; route-leak removal breaking undocumented dependencies. **Rollback:** keep the previous approved policy version in Git and re-publish it; never roll back management-plane exposure.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Management plane isolation and SSO/MFA | Network engineering / identity team | M |
| RBAC and token clean-up | Network engineering | S |
| Segmentation and breakout review | Network architecture | L |
| Bypass list and TLS exclusion reduction | Security engineering | M |
| Policy-as-code pipeline and drift job | Network automation / DevOps | M |
| Admin audit detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Exposure:** the external check in Phase 1 reports every management host as not reachable; an authorized attack-surface scan finds no SD-WAN manager login pages on public ranges.
- **Identity:** a login attempt with a local account (other than break-glass) fails; an SSO login without MFA is refused; the admin and token export shows owners and expiry for every entry.
- **Segmentation:** from a test device on the guest segment, connection attempts to corporate subnets fail; repeat for each segment pair after every policy release (automate as a synthetic test).
- **Inspection:** a test client using local breakout appears in the SSE logs; the vendor's test page for TLS inspection shows the inspection certificate.
- **Fail-closed:** with the SASE service blocked in a lab, a managed test laptop cannot reach the internet directly.
- **CI:** the Rego tests run on every policy pull request and fail on a seeded bad rule.

## 8. Detection and monitoring

**Log sources:** orchestrator and controller admin audit logs, SASE tenant admin audit logs, IdP sign-in logs for admin apps, edge event logs (new device, certificate events, tunnel changes), SSE traffic logs, policy drift job output.

**Key signals:**
- Admin login from a new IP, country or user agent, or a local-account login.
- Policy publication outside a change window or by an account that does not normally publish.
- New edge registered, edge certificate change, or new tunnel to an unknown peer.
- Large additions to bypass lists or TLS exclusions; agent failure mode changed.

```kql
// Placeholder table: SdwanAdminAudit_CL ingested from orchestrator/SASE audit logs
SdwanAdminAudit_CL
| where Action_s in ("policy_publish", "bypass_add", "admin_create", "token_create", "edge_approve")
| extend Hour = datetime_part("hour", TimeGenerated)
| join kind=leftanti (
    SdwanAdminAudit_CL
    | where TimeGenerated between (ago(60d) .. ago(1d))
    | distinct User_s, SourceIp_s
  ) on User_s, SourceIp_s
| project TimeGenerated, User_s, SourceIp_s, Action_s, Object_s, Hour
```

**Expected false positives:** administrators working from new locations, planned rollouts registering many edges, vendor support sessions during escalations.

## 9. Incident response playbook

1. **Triage:** identify the account, source and every change made in the management plane; compare live policy with the last approved version.
2. **Contain:** restrict management access to the admin network immediately; disable the compromised account and revoke all API tokens and sessions for it; block unknown edges.
3. **Scope:** review tunnels, routes and bypass changes for traffic redirection; check SSE logs for gaps where inspection was bypassed; hunt for activity from affected segments.
4. **Eradicate:** re-publish the approved policy from Git; patch manager and edge software if a vulnerability was used; rotate tenant credentials, certificates and pre-shared keys that may have been exposed.
5. **Recover:** confirm segmentation and inspection tests pass across all sites; restore normal admin access only through SSO with MFA.
6. **Lessons learned:** document why the change was possible (exposure, missing review, shared account) and add a CI or access control to prevent recurrence.

## 10. Implementation checklist

- [ ] Management UI and API not reachable from the internet
- [ ] Admin access via SSO with phishing-resistant MFA, one vaulted break-glass account
- [ ] RBAC roles separated, publication requires approval
- [ ] API tokens have owners, scopes and expiry
- [ ] Manager and edge software patched within critical SLA
- [ ] Edge allowlist enforced, certificates revoked on RMA
- [ ] Segments documented, route leaks minimal and justified
- [ ] Local breakout passes through SSE inspection
- [ ] Bypass lists and TLS exclusions have owners and expiry
- [ ] SASE agent fail-closed with tamper protection
- [ ] Policy stored in Git with CI policy checks
- [ ] Nightly drift detection with ticketing
- [ ] Admin audit logs in SIEM with alerting

## 11. References

- NIST SP 800-207 — Zero Trust Architecture
- NIST SP 800-215 — Guide to a Secure Enterprise Network Landscape
- MEF 70 series — SD-WAN Service Attributes and Service Framework
- CISA guidance on securing network infrastructure devices and management interfaces
- CIS Controls v8 — Control 12 Network Infrastructure Management
- MITRE ATT&CK T1190 Exploit Public-Facing Application, T1133 External Remote Services, T1599 Network Boundary Bridging
- Vendor SD-WAN and SSE hardening guides and security advisories for the deployed platform
