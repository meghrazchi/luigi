# Third-party SaaS integration abuse

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md), [Unsafe consumption of third-party APIs](../19-api-security/08-unsafe-consumption-of-third-party-apis.md), [API key and token abuse](../17-other/04-api-key-token-abuse.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Managed service provider (MSP) compromise](../23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md)
> **Standards:** MITRE ATT&CK T1199 Trusted Relationship, T1528 Steal Application Access Token, T1550.001 Application Access Token

## 1. Summary

SaaS platforms are wired together with OAuth grants, API keys and service accounts: a chatbot connected to the CRM, a CI service connected to source control, a marketing tool connected to the mail tenant. When one of those vendors is breached, its stored tokens give the attacker the integration's access to every customer that connected it, without touching the customers' own identity controls. The control that matters most is treating every integration as a privileged identity: inventoried, least-scoped, network-restricted, and with tokens you can revoke and rotate quickly.

## 2. How the attack works

Integrations authenticate to your tenant with credentials that the third party stores: OAuth refresh tokens, API keys, personal access tokens or service-account keys. Those credentials are rarely bound to a device, often carry broad scopes, and are invisible to users.

In depth:
- **Vendor compromise.** Attackers breach the integration vendor (its infrastructure, source repositories or its own cloud tenant) and harvest the stored customer tokens. Public incidents include stolen OAuth tokens from a CI/CD provider and, in 2025, tokens from a sales-chat integration used to query many organizations' CRM instances.
- **Over-scoped grants.** Integrations commonly request full API or "refresh token, offline access" scopes when they only need a few objects, so a compromise exposes the entire tenant dataset.
- **Long-lived, unrotated tokens.** Refresh tokens and API keys may live for years; nobody notices when the integration is abandoned but the grant remains.
- **Bulk export via normal APIs.** Abuse looks like the integration's usual traffic: API queries, report exports, file listings, so it bypasses MFA and sign-in risk checks.
- **Chaining.** Data pulled from one system (support cases, CRM notes) often contains further secrets such as cloud keys or passwords pasted by users, enabling the next compromise.

It matters because the blast radius of one vendor breach is shared by all its customers, and most organizations cannot quickly answer "which integrations can read our CRM?".

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker breaches integration vendor"] --> B["Stored customer OAuth tokens and API keys stolen"]
    B --> C["Tokens used against customer SaaS APIs"]
    C --> D["Bulk queries and data export"]
    D --> E["Secrets in exported data reused for further access"]
    I["Integration inventory and owner attestation"] -.blocks.-> B
    S["Least-privilege scopes and integration users"] -.blocks.-> D
    N["IP allowlists for connected apps"] -.blocks.-> C
    RT["Short token lifetime and rotation"] -.blocks.-> C
    SC["Secret scanning in SaaS records"] -.blocks.-> E
    C --> D1["API calls from new IPs or user agents"]
    D --> D2["Unusual export volume by integration identity"]
```

## 4. Threat model

- **Preconditions:** an integration holds valid credentials to your tenant; the vendor or the credential storage is compromised; the credential is not restricted by IP, device or scope.
- **Assets at risk / impact:** CRM records, support tickets, source code, documents and mail reachable by the integration; secrets stored inside those records; downstream cloud accounts.
- **Affected environments:** Salesforce connected apps, Microsoft 365 and Google Workspace OAuth apps, GitHub and GitLab apps and tokens, Slack apps, Atlassian marketplace apps, Zendesk and HubSpot integrations, iPaaS tools.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Inventory of all integrations with owner, scopes, data, last use | Detect | P1 |
| Identity | Dedicated integration users with least-privilege profiles | Prevent | P1 |
| Identity | Minimal OAuth scopes and admin pre-approval of connected apps | Prevent | P1 |
| Network | IP restrictions on integration users and connected apps | Prevent | P1 |
| Credentials | Token rotation schedule and short refresh-token lifetimes | Prevent | P2 |
| Vendor | Security review and breach-notification clause for integrators | Prevent | P2 |
| Data | Secret scanning and no credentials stored in tickets or CRM notes | Prevent | P2 |
| Monitoring | Event monitoring for API volume and source anomalies | Detect | P1 |
| Response | One-click revocation runbook per platform | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build the integration inventory from each platform: Salesforce Connected Apps OAuth Usage, Entra enterprise applications, Google Workspace API controls app list, GitHub organization installed apps and authorized OAuth apps, Slack app management. An SSPM tool can aggregate this.
- For each integration record owner, vendor, scopes, data reached, credential type, last-used date and whether IP restriction exists.
- Flag integrations unused for 90 days, those with full or admin scopes, and those authenticated as a human admin account.

### Phase 2 — Implement

1. **Remove what is unused.** Revoke grants with no activity in 90 days after owner confirmation.
2. **Integration users.** Run each integration as a dedicated, non-human user with a permission set limited to required objects and fields; never as a system administrator.
3. **Admin-approved connected apps (Salesforce).** Set Permitted Users to "Admin approved users are pre-authorized", assign via permission set, and enforce IP restrictions; enable API Access Control so only allowlisted connected apps can use the API.
4. **Restrict network origin.** Ask the vendor for egress IPs and apply them on the integration user profile or connected app; for GitHub, use the organization IP allow list where supported.
5. **Prefer scoped, short-lived credentials.** GitHub fine-grained tokens or GitHub Apps over classic PATs; refresh token expiry policies for connected apps; rotate API keys on a schedule.

```yaml
# Integration register entry (example schema kept in Git)
integration: crm-chat-assistant
vendor: ExampleVendor Inc
platform: salesforce
credential: oauth_refresh_token
run_as: int_chat@contoso.example        # dedicated integration user
scopes: [api, refresh_token]
objects: [Lead:read, Contact:read]
ip_restriction: vendor_egress_ranges
token_rotation_days: 90
owner: sales-ops@contoso.example
last_review: 2026-11-01
```

6. **Clean secrets from records.** Run secret scanning over support tickets, CRM notes and wiki exports; move credentials to a vault and add a policy forbidding secrets in tickets.
7. **Vendor due diligence.** Require SOC 2 Type II or ISO/IEC 27001 evidence, token encryption at rest, customer breach notification within a defined window, and the ability to revoke all tokens on demand.
8. **Monitoring.** Ingest platform event logs (Salesforce Event Monitoring, Microsoft 365 audit, GitHub audit log streaming) and alert per section 8.

### Phase 3 — Roll out

- **Pilot:** apply integration users and IP restrictions to the three integrations with the broadest data access.
- **Broad:** require all new integrations to go through an intake review and register entry; migrate existing ones in risk order.
- **Enforce:** API access allowlisting so unregistered connected apps fail; quarterly owner attestation.
- **Compatibility risks:** vendors without fixed egress IPs, integrations that break when field-level permissions are tightened. **Rollback:** relax a single integration's profile or IP policy temporarily and record the exception with an expiry date.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Integration inventory and register | SaaS platform owners / IAM | M |
| Integration users and least privilege | Platform admins | M |
| IP restrictions and API allowlisting | Platform admins | M |
| Vendor security review process | Third-party risk management | M |
| Secret scanning of SaaS records | AppSec | M |
| Event monitoring and detections | SOC / detection engineering | M |

## 7. Verification and testing

- Confirm each registered integration runs as its dedicated user and that the user's profile lacks "Modify All Data", "View All Data" or admin roles.
- From an address outside the vendor's ranges, use a test token for a test integration user and confirm the API rejects the request.
- Confirm an unregistered test connected app is refused when API access control is on.
- Revoke a test integration's token and confirm the integration fails immediately; time the full runbook.
- Reconcile the register against the platform's live list monthly; any unregistered app is a finding.

## 8. Detection and monitoring

**Log sources:** Salesforce Event Monitoring (API and report export events, login history), Microsoft 365 and Entra service principal sign-in logs, Google Workspace OAuth token audit, GitHub audit log, Slack audit logs, CASB/SSPM alerts.

**Key signals:**
- Integration identity calling the API from an IP or ASN not in the vendor's ranges, or with a new user agent.
- Query or export volume far above the integration's baseline; queries against objects it never touched before.
- Access to objects or fields containing credentials (cases, notes) by an integration with a different purpose.
- Many customers reporting the same vendor issue (threat intelligence).

```spl
index=saas_api sourcetype=placeholder:salesforce:api user_type=integration
| bin _time span=1h
| stats sum(rows_processed) AS rows dc(src_ip) AS ips values(src_ip) AS src BY user, _time
| eventstats avg(rows) AS avg_rows stdev(rows) AS sd_rows BY user
| where rows > avg_rows + 4*sd_rows OR ips > 3
```

**Expected false positives:** scheduled full syncs, vendor infrastructure migrations to new IPs, data backfills after an outage.

## 9. Incident response playbook

1. **Triage:** on vendor breach notice or anomaly, identify every integration from that vendor, its scopes and the data it can reach.
2. **Contain:** revoke OAuth tokens and API keys for the integration, deactivate the integration user, and block the connected app; notify the business owner of the outage.
3. **Scope:** pull API and export logs for the integration identity for the exposure window; list objects queried and row counts.
4. **Eradicate:** rotate any secrets found in exposed records (cloud keys, passwords, tokens), remove persistence created through the integration.
5. **Recover:** reconnect the integration only after the vendor confirms remediation, with new credentials, tighter scopes and IP restrictions; perform breach-notification assessment.
6. **Lessons learned:** update the register, tighten intake review, and add vendor-specific detections.

## 10. Implementation checklist

- [ ] Integration register with owner, scopes, data, credential and last use
- [ ] Unused integrations revoked
- [ ] Each integration runs as a dedicated least-privilege user
- [ ] Connected apps admin-approved; API access allowlisting enabled where available
- [ ] Vendor egress IP restrictions applied
- [ ] Fine-grained, short-lived tokens preferred; rotation schedule set
- [ ] Secrets removed from tickets and CRM records; scanning in place
- [ ] Vendor security review and breach-notification terms
- [ ] Event monitoring ingested with volume and source anomaly alerts
- [ ] Revocation runbook tested per platform
- [ ] Quarterly owner attestation

## 11. References

- Salesforce Help — Manage access to connected apps and API Access Control
- Salesforce Help — Event Monitoring
- GitHub Docs — Managing OAuth app access restrictions and fine-grained personal access tokens
- Microsoft Learn — Manage enterprise applications and app governance
- OWASP Top 10 for Non-Human Identities
- NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management Practices
- MITRE ATT&CK T1199 Trusted Relationship
