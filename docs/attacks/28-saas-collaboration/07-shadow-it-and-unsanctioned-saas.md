# Shadow IT and unsanctioned SaaS

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md), [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Insider threat](../17-other/03-insider-threat.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md)
> **Standards:** MITRE ATT&CK T1567 Exfiltration Over Web Service, T1567.002 Exfiltration to Cloud Storage

## 1. Summary

Shadow IT is the use of SaaS applications that the organization has not reviewed, approved or connected to its identity, logging and data-protection controls: a team signs up for a project tool with a credit card, an engineer pastes code into an unvetted AI assistant, or a user syncs work files to a personal storage account. These apps hold real company data but sit outside single sign-on, offboarding, audit logs and contracts, so breaches and departures go unnoticed. The control that matters most is continuous discovery of SaaS use (network, endpoint, OAuth and expense data) feeding a fast, friendly sanctioning process, with technical blocking reserved for high-risk and duplicate apps.

## 2. How the attack works

Shadow IT is usually not an attack in itself; it is an exposure that attackers and careless or malicious insiders exploit. Users adopt SaaS because it is quick and solves a real problem. Each unsanctioned app becomes an unmanaged copy of company data with its own credentials, sharing settings and vendor security posture.

In depth:
- **Unmanaged identities.** Accounts are created with corporate email and a local password, often reused, with no MFA and no SSO. When the employee leaves, the account and data remain accessible to them, and to anyone who later compromises those credentials.
- **Data leakage.** Files, customer lists, source code and prompts flow into tools with unknown retention, training-data and sharing policies. Generative AI assistants are the fastest-growing category ("shadow AI").
- **Vendor risk.** A breach at a small SaaS vendor exposes your data without any contractual notification, and you may not even know you were a customer.
- **OAuth sprawl.** "Sign in with Microsoft or Google" and connected-app grants give unvetted apps API access to mail, calendars and drives — the bridge between shadow IT and integration abuse.
- **Personal accounts.** Corporate data copied to personal cloud storage or webmail is a common insider exfiltration route and is hard to distinguish from convenience use.
- **Blind spots for response.** Incident responders cannot revoke sessions, pull logs or enforce MFA in systems they do not know exist.

Why it matters: most organizations discover far more SaaS apps than IT believes are in use. Each one is outside the controls in the rest of this category, and several large breaches have started from forgotten or unmanaged SaaS accounts.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User signs up for unvetted SaaS"] --> B["Local password or OAuth grant, no SSO"]
    B --> C["Company data uploaded or synced"]
    C --> D1["Vendor breach exposes data"]
    C --> D2["Leaver retains access"]
    C --> D3["Credential reuse leads to account takeover"]
    C --> D4["Insider moves data to personal account"]
    P1["Cloud Discovery from proxy, firewall and endpoint"] -.blocks.-> A
    P2["Sanctioning workflow and approved catalog"] -.blocks.-> A
    P3["User consent restricted, admin consent workflow"] -.blocks.-> B
    P4["SSO and SCIM required for sanctioned apps"] -.blocks.-> D2
    P5["Block unsanctioned and personal storage apps"] -.blocks.-> D4
    P6["DLP on web uploads and AI prompts"] -.blocks.-> C
    C --> M1["Alert on large upload to unsanctioned app"]
    B --> M2["Alert on new OAuth app with broad scopes"]
```

## 4. Threat model

- **Preconditions:** users can reach arbitrary SaaS from managed and unmanaged devices; user consent to third-party apps is open; procurement does not catch card-based purchases; there is no discovery feed or the sanctioning process is slow enough that users route around it.
- **Assets at risk / impact:** confidential documents, customer and employee personal data, source code and secrets, regulated data (residency and retention obligations), and the organization's ability to respond to incidents and legal holds.
- **Affected environments:** any organization using SaaS; especially remote and hybrid workforces, engineering teams, marketing and sales tools, file sharing, note-taking, and generative AI services.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Discovery | Cloud Discovery from proxy/firewall logs and endpoint integration | Detect | P1 |
| Discovery | OAuth app and "sign in with" inventory from IdP | Detect | P1 |
| Discovery | Expense and card-spend review for SaaS vendors | Detect | P2 |
| Governance | Published sanctioned-app catalog and fast request process | Prevent | P1 |
| Governance | Vendor security review tiered by data sensitivity | Prevent | P2 |
| Identity | SSO and SCIM provisioning required for sanctioned apps | Prevent | P1 |
| Identity | User consent restricted to verified publishers and low-risk scopes | Prevent | P1 |
| Network/Endpoint | Block unsanctioned apps via CASB, SWG or endpoint network protection | Prevent | P2 |
| Data | DLP for uploads to web apps and generative AI prompts | Prevent/Detect | P2 |
| Monitoring | Alerts on new high-risk apps and large uploads | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Turn on Cloud Discovery: in Microsoft Defender for Cloud Apps, enable the Microsoft Defender for Endpoint integration and/or upload firewall and proxy logs (snapshot reports, then continuous log collector). Netskope, Zscaler and other CASB or SWG tools provide equivalent discovery.
- Review discovered apps by risk score, number of users, traffic volume and category (cloud storage, generative AI, file sharing, collaboration).
- Export OAuth and enterprise app grants: Entra enterprise applications with user consent, Google Workspace "App access control" accessed apps, Slack installed apps.
- Pull 12 months of expense and corporate card data for SaaS vendors; compare against the sanctioned list.
- Interview business units to understand why each popular unsanctioned tool is used.

### Phase 2 — Implement

1. **Define a sanctioning policy** with three states (Sanctioned, Monitored, Unsanctioned) and a tiered review: low-sensitivity tools get a lightweight check, tools handling confidential or regulated data need vendor security review, SSO, SCIM and a contract.
2. **Tag apps in the CASB.** In Defender for Cloud Apps, mark apps Sanctioned or Unsanctioned in the Cloud app catalog. With the Defender for Endpoint integration and "Enforce app access" enabled, unsanctioned apps are pushed as network indicators and blocked on onboarded devices (network protection must be in block mode).
3. **Create discovery policies** that alert when a new app in a risky category (cloud storage, generative AI, file sharing) passes a user or traffic threshold, or when an app's risk score is below your minimum.
4. **Restrict user consent** in Entra ("Allow user consent for apps from verified publishers, for selected permissions") and enable the admin consent workflow; in Google Workspace, set unconfigured third-party apps to limited or blocked and trust only reviewed apps.
5. **Require SSO and SCIM** for every sanctioned app that supports it; disable local passwords in the app where possible; claim and verify company domains in SaaS vendors that support domain capture so new sign-ups with corporate email join the managed tenant.
6. **Data protection for shadow AI and personal storage.** Apply endpoint and browser DLP rules that block or warn on uploading labeled or sensitive content to unsanctioned domains; provide a sanctioned AI assistant so users have an approved alternative.
7. **Track the sanctioned list as code** so reviews, owners and expiry dates are auditable.

```yaml
# saas-catalog/apps/project-tracker.yaml (example schema, adapt to your tooling)
app: project-tracker.example
status: sanctioned            # sanctioned | monitored | unsanctioned
business_owner: pmo-lead@corp.example
data_classification: confidential
sso: saml                     # saml | oidc | none
scim: true
vendor_review:
  completed: 2026-09-15
  next_review: 2027-09-15
  soc2_type2: true
dpa_signed: true
alternatives_blocked:
  - other-tracker.example
```

8. **Procurement and finance hooks.** Flag SaaS vendors on expense reports and corporate cards for review; route new SaaS purchases through the sanctioning workflow.

### Phase 3 — Roll out

- **Pilot:** monitor-only for 30 days, then block a small set of clearly high-risk apps (for example anonymous file-sharing sites) with a user notification page that links to the request process.
- **Broad:** migrate popular unsanctioned tools either into sanctioned status (with SSO, SCIM and contract) or to an approved alternative, with data-migration help for users.
- **Enforce:** block remaining unsanctioned apps in high-risk categories; keep "Monitored" status for low-risk tools.
- **Compatibility risks:** blocking breaks real workflows and drives users to personal devices; misclassified domains (CDNs shared by several apps) can break sanctioned apps. **Rollback:** move the app back to Monitored in the catalog, which removes the indicator; always pair a block with an approved alternative.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Cloud Discovery setup and log feeds | Security engineering | M |
| Sanctioning policy and catalog | IT governance / CISO office | M |
| Vendor security reviews | Third-party risk management | L |
| Consent restrictions and SSO/SCIM onboarding | Identity team | M |
| Blocking via CASB/SWG/endpoint | Security engineering / endpoint team | S |
| DLP rules for web upload and AI | Data protection team | M |
| Expense and procurement integration | Finance / procurement | S |

## 7. Verification and testing

- **Discovery health:** Cloud Discovery dashboards show data from all expected sources (endpoint integration and log collectors) with no gaps in the last 7 days.
- **Block enforcement:** from an onboarded pilot device, browse to an app tagged Unsanctioned and confirm the block or warn page; confirm the matching indicator exists in Defender for Endpoint.
- **Consent policy:** with a test user, attempt to consent to an unverified multi-tenant app requesting broad scopes and confirm the admin consent request is raised instead.
- **SSO enforcement:** for each sanctioned app, confirm local password login is disabled or restricted to break-glass accounts.
- **DLP:** upload a labeled test document to an unsanctioned domain from a pilot device and confirm it is blocked or audited.
- **Catalog CI:** a CI job validates every catalog file has an owner, classification and future review date.

## 8. Detection and monitoring

**Log sources:** Defender for Cloud Apps or CASB discovery data and alerts, endpoint network telemetry (DeviceNetworkEvents), SWG/proxy logs, Entra AuditLogs (consent to application), Google Workspace token audit log, DLP alerts.

**Key signals:**
- A newly discovered app in a risky category with growing users or upload volume.
- Large uploads from one user to cloud storage or AI domains not on the sanctioned list.
- New OAuth consents to unverified publishers or with mail and file scopes.
- Uploads to personal storage in the weeks before an employee's departure.

```kql
// Upload-heavy traffic to domains not in the sanctioned SaaS watchlist
// "SanctionedSaaS" is a placeholder Sentinel watchlist with a "Domain" column
let sanctioned = _GetWatchlist("SanctionedSaaS") | project Domain = tolower(tostring(Domain));
DeviceNetworkEvents
| where Timestamp > ago(7d) and isnotempty(RemoteUrl)
| extend Host = tolower(tostring(parse_url(strcat("https://", RemoteUrl)).Host))
| extend Domain = strcat(split(Host, ".")[-2], ".", split(Host, ".")[-1])
| where Domain !in (sanctioned)
| summarize Devices = dcount(DeviceId), Users = dcount(InitiatingProcessAccountName),
            Connections = count() by Domain
| where Users >= 5
| order by Users desc
```

Note: DeviceNetworkEvents does not carry byte counts; use CASB or proxy logs for upload volume. The two-label domain extraction is simplified and will mis-group some country-code domains.

**Expected false positives:** CDNs and telemetry domains, personal browsing on corporate devices, sanctioned apps that use multiple domains, and newly approved apps not yet added to the watchlist.

## 9. Incident response playbook

1. **Triage:** identify the app, the users, the data classification involved and whether the vendor has had a known breach; check whether data was uploaded or only browsed.
2. **Contain:** tag the app Unsanctioned and block it, revoke OAuth grants to the app, and ask users to stop use pending review.
3. **Scope:** use CASB and DLP logs to estimate what data went to the app; request export or deletion from the vendor if there is a relationship.
4. **Eradicate:** have users delete company data from the app (with confirmation), close accounts tied to corporate email, and move needed data to a sanctioned alternative.
5. **Recover:** offer an approved alternative, onboard it with SSO and SCIM, and restore any data needed for business continuity.
6. **Lessons learned:** shorten the sanctioning SLA for the category that drove adoption, add the app to discovery alerting, and assess notification duties if regulated data was exposed.

## 10. Implementation checklist

- [ ] Cloud Discovery enabled with endpoint integration and proxy/firewall log feeds
- [ ] OAuth and "sign in with" app inventory exported from each IdP
- [ ] Sanctioning policy with Sanctioned, Monitored and Unsanctioned states published
- [ ] Sanctioned-app catalog with owners and review dates maintained as code
- [ ] User consent restricted, admin consent workflow enabled
- [ ] SSO and SCIM required for sanctioned apps, local passwords disabled
- [ ] Corporate domains claimed in major SaaS vendors that support it
- [ ] Unsanctioned high-risk apps blocked via CASB, SWG or endpoint network protection
- [ ] DLP rules cover uploads to unsanctioned web apps and generative AI
- [ ] Discovery policies alert on new risky-category apps
- [ ] Expense and procurement data reviewed for SaaS vendors
- [ ] Offboarding checklist covers sanctioned SaaS accounts

## 11. References

- Microsoft Learn: Discover and manage shadow IT with Microsoft Defender for Cloud Apps
- Microsoft Learn: Govern discovered apps using Microsoft Defender for Endpoint (Defender for Cloud Apps)
- Microsoft Learn: Configure how users consent to applications (Microsoft Entra ID)
- Google Workspace Admin Help: Control which third-party and internal apps access Google Workspace data
- NIST SP 800-53 Rev. 5 — CM-8 System Component Inventory, SA-9 External System Services
- NIST SP 800-161 Rev. 1 — Cybersecurity Supply Chain Risk Management Practices
- CIS Critical Security Controls v8 — Control 2 Inventory and Control of Software Assets
- MITRE ATT&CK T1567, T1567.002
