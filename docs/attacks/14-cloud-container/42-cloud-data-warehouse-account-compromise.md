# Cloud data warehouse account compromise

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Infostealer](../11-malware-endpoint/13-infostealer.md), [SaaS tenant misconfiguration](../28-saas-collaboration/08-saas-tenant-misconfiguration.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Long-lived access key compromise](../14-cloud-container/19-long-lived-access-key-compromise.md), [Publicly accessible managed databases](../14-cloud-container/24-publicly-accessible-managed-databases.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-308 / MITRE ATT&CK T1078.004 (Valid Accounts: Cloud Accounts), T1213 (Data from Information Repositories), T1567 (Exfiltration Over Web Service)

## 1. Summary

Cloud data warehouses and analytics platforms (Snowflake, Google BigQuery, Amazon Redshift, Azure Synapse, Databricks) concentrate an organization's most valuable data behind an internet-reachable login. When user and service accounts authenticate with passwords alone, have no network restrictions and keep credentials for years, a password harvested by infostealer malware is enough to export entire datasets. The 2024 wave of Snowflake customer breaches followed exactly this pattern, without any vulnerability in the platform itself. The control that matters most is enforcing phishing-resistant MFA or SSO for humans and key-pair or workload identity for services, combined with network policies that limit where logins can come from.

## 2. How the attack works

The warehouse is a SaaS endpoint, so stolen credentials work from anywhere unless the customer configures restrictions. Attackers do not need to touch the victim's network.

In depth:
- **Credential source.** Infostealer logs from contractor or employee devices contain saved passwords and session cookies for warehouse consoles and tools; credentials also leak through code repositories, notebooks, BI tool configurations and ETL connection strings.
- **Missing MFA and SSO.** Local users with password authentication, created before SSO rollout or for "temporary" access, bypass the identity provider's controls.
- **No network policy.** Without allowlists or private connectivity, logins from anonymizing VPS providers succeed.
- **Over-privileged roles.** Users and service accounts hold broad roles (account administrator, roles granting read on all databases), so one login reaches everything.
- **Quiet bulk export.** Attackers enumerate databases, run large `SELECT` statements, stage results into temporary stages or external storage, and download them. Activity looks like ordinary analytics unless volume and origin are monitored.
- **Extortion.** In the 2024 campaign attributed by Mandiant to UNC5537, data from many organizations was stolen and offered for sale or ransom.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Infostealer or leak exposes warehouse credentials"] --> B["Attacker logs in from external infrastructure"]
    B --> C["Enumerates databases with broad role"]
    C --> D["Stages and exports bulk data"]
    D --> E["Extortion or sale of data"]
    P1["SSO with phishing-resistant MFA, no local passwords"] -.blocks.-> B
    P2["Network policies and private connectivity"] -.blocks.-> B
    P3["Key-pair or workload identity for service users"] -.blocks.-> A
    P4["Least-privilege roles and restricted external stages"] -.blocks.-> D
    D1["Login and query history alerts on new origins and volume"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** a user or service account authenticates with a reusable secret; no MFA or SSO enforcement; logins accepted from any network; the account's roles reach sensitive data; export to external locations is allowed.
- **Assets at risk / impact:** customer PII, financial and health records, analytics and model training data; regulatory notification duties; extortion.
- **Affected environments:** Snowflake, BigQuery, Redshift, Synapse, Databricks SQL, and BI or ETL tools holding warehouse credentials (dbt, Airflow, Tableau, Power BI, Looker).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | SSO through the corporate IdP with phishing-resistant MFA for all humans | Prevent | P1 |
| Identity | Disable password login for local users; enforce MFA where local users remain | Prevent | P1 |
| Service accounts | Key-pair, OAuth client credentials or workload identity federation, no passwords | Prevent | P1 |
| Network | Network policies or rules restricting logins to corporate egress and private links | Prevent | P1 |
| Authorization | Least-privilege roles; separate admin roles; no default broad role | Prevent | P2 |
| Data movement | Restrict external stages and export to approved storage integrations | Prevent | P2 |
| Monitoring | Alert on logins from new IPs or client apps and on unusual query or export volume | Detect | P1 |
| Response | Runbook to disable users, rotate keys and review query history | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all users and their authentication methods; flag password-only humans and service accounts.
- Review account-level network policies or rules, and which users are exempt.
- Map role grants to sensitive databases; find users with administrative roles.
- Search repositories, notebooks and BI or ETL configs for embedded warehouse credentials.
- Check whether login history and query history are retained and exported to the SIEM.

### Phase 2 — Implement

1. **Network policy and authentication policy** (Snowflake example; other platforms have equivalents such as VPC Service Controls for BigQuery or private endpoints for Synapse):

```sql
CREATE NETWORK RULE corp_egress MODE = INGRESS TYPE = IPV4
  VALUE_LIST = ('198.51.100.0/24');           -- placeholder corporate egress
CREATE NETWORK POLICY corp_only ALLOWED_NETWORK_RULE_LIST = ('corp_egress');
ALTER ACCOUNT SET NETWORK_POLICY = corp_only;

CREATE AUTHENTICATION POLICY require_mfa
  MFA_ENROLLMENT = REQUIRED
  CLIENT_TYPES = ('SNOWFLAKE_UI', 'SNOWSQL', 'DRIVERS');
ALTER ACCOUNT SET AUTHENTICATION POLICY require_mfa;
```

2. **SSO first.** Configure SAML or OIDC SSO, provision users via SCIM, and remove local passwords for SSO users so the IdP's MFA and conditional access apply.
3. **Service users.** Convert service accounts to key-pair authentication or OAuth, store private keys in a secret manager, rotate them on a schedule, and scope each to a dedicated role and network rule.
4. **Least privilege.** Grant access through functional roles per dataset; remove broad administrative roles from day-to-day users.
5. **Control export.** Restrict creating external stages to approved storage integrations, and enable the platform setting that prevents unloading to inline URLs.
6. **Log export.** Ship login history, query history and access history to the SIEM with at least one year of retention.

### Phase 3 — Roll out

- **Pilot:** apply network policy and MFA to administrators first, then to one business unit.
- **Broad:** move all humans to SSO; convert service accounts in priority order.
- **Enforce:** set account-level policies; remove remaining password users.
- **Compatibility risks:** BI tools and partners connecting from unknown IPs, drivers that do not support key-pair or OAuth. **Rollback:** user-level network policy exceptions with an expiry date instead of disabling the account policy.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| User and authentication inventory | Data platform team | S |
| SSO, MFA and authentication policies | Identity engineering | M |
| Service account conversion | Data engineering | M |
| Network policies and private connectivity | Cloud network team | M |
| Monitoring and runbook | SOC / detection engineering | M |

## 7. Verification and testing

- **Config checks:** query user metadata to confirm no human user has a password without SSO, and every service user has key-pair or OAuth only.
- **Network test:** attempt a test-user login from an address outside the allowlist and confirm it is rejected and logged.
- **MFA test:** confirm a test human user cannot log in with password alone.
- **Export test:** attempt to create an external stage to a non-approved location with a non-admin role; expect denial.
- **Scheduled audit:** a weekly job reports users without MFA, users exempt from network policy and credentials older than the rotation period.

## 8. Detection and monitoring

**Log sources:** platform login history, query and access history, cloud provider audit logs (BigQuery Data Access logs, Redshift connection logs), IdP sign-in logs, infostealer intelligence feeds.

**Key signals:** successful logins from new IPs, ASNs or client applications; logins by users who normally use SSO authenticating with password; `SHOW` and enumeration bursts; large result sets, `COPY INTO` to stages or `GET` downloads; new stages or storage integrations.

```sql
-- Snowflake: successful logins from IPs not seen for the user in the previous 30 days
SELECT l.user_name, l.client_ip, l.reported_client_type, l.first_authentication_factor, l.event_timestamp
FROM snowflake.account_usage.login_history l
WHERE l.is_success = 'YES'
  AND l.event_timestamp > DATEADD(day, -1, CURRENT_TIMESTAMP())
  AND NOT EXISTS (
    SELECT 1 FROM snowflake.account_usage.login_history p
    WHERE p.user_name = l.user_name AND p.client_ip = l.client_ip AND p.is_success = 'YES'
      AND p.event_timestamp BETWEEN DATEADD(day, -31, CURRENT_TIMESTAMP()) AND DATEADD(day, -1, CURRENT_TIMESTAMP()));
```

**Expected false positives:** employees travelling, new VPN egress addresses, new BI tool deployments.

## 9. Incident response playbook

1. **Triage:** identify suspicious logins, the users and roles involved, and the queries and exports they ran from query and access history.
2. **Contain:** disable affected users, revoke sessions, rotate passwords and keys, and apply the network policy account-wide.
3. **Eradicate:** remove attacker-created stages, integrations, users or roles; investigate the device that leaked the credentials for infostealer infection.
4. **Recover:** determine exactly which tables and rows were exported; meet legal notification duties; rotate any secrets stored in exported data.
5. **Lessons learned:** close remaining password and network exceptions; add infostealer log monitoring for corporate domains.

## 10. Implementation checklist

- [ ] All users inventoried with authentication method
- [ ] Humans use SSO with phishing-resistant MFA
- [ ] Password login disabled or MFA-enforced for local users
- [ ] Service accounts use key-pair, OAuth or workload identity
- [ ] Account-level network policy or private connectivity enforced
- [ ] Least-privilege functional roles; admin roles separated
- [ ] External stages and export restricted to approved integrations
- [ ] Login, query and access history exported to the SIEM
- [ ] Alerts for new login origins and bulk export

## 11. References

- Snowflake documentation — Network policies and network rules, authentication policies, key-pair authentication, Account Usage views
- Mandiant / Google Cloud — UNC5537 targets Snowflake customer instances for data theft and extortion (2024)
- CISA alert on Snowflake customer account compromises (2024)
- Google Cloud documentation — VPC Service Controls for BigQuery
- MITRE ATT&CK T1078.004 Valid Accounts: Cloud Accounts; T1213 Data from Information Repositories
- MITRE CWE-308: Use of Single-factor Authentication
