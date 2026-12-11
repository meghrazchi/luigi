# Cloud application and service principal credential abuse

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Long-lived access key compromise](../14-cloud-container/19-long-lived-access-key-compromise.md), [Cloud identity federation trust abuse](../14-cloud-container/21-cloud-identity-federation-trust-abuse.md), [Managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [Cloud persistence mechanisms](../14-cloud-container/23-cloud-persistence-mechanisms.md)
> **Standards:** CWE-522 / MITRE ATT&CK T1098.001 / MITRE ATT&CK T1550.001 / MITRE ATT&CK T1528 / MITRE ATT&CK T1136.003

## 1. Summary

Cloud applications and service principals — Microsoft Entra ID app registrations and enterprise applications, Google Cloud service accounts, and the non-human identities behind OAuth integrations — authenticate with client secrets, certificates or keys rather than with a user password and MFA. When an attacker adds a new secret or certificate to an existing high-privilege application (ATT&CK T1098.001), steals an application's credential, or consents a malicious OAuth app into the tenant, they gain durable, MFA-exempt access that blends in with legitimate automation. The control that matters most is eliminating long-lived application secrets in favour of federated/workload identity and short-lived certificates, combined with tight control over who may add credentials to or grant consent for an application.

## 2. How the attack works

Applications need to prove identity without a human present, so platforms let you attach one or more client secrets or certificates to an application object. That same mechanism lets an attacker who reaches directory-write or application-owner rights attach their own credential to a powerful existing app, giving them the app's permissions indefinitely — a quiet, common persistence technique.

In depth:
- **Adding credentials to an existing app (T1098.001).** Adding a new client secret or certificate (`addKey`/`addPassword` on an Entra application or service principal) to an application that already holds broad Microsoft Graph or Azure roles, so the attacker authenticates as that app.
- **Stealing application credentials (T1528/T1552).** Harvesting client secrets or service-account keys from code, CI variables, config files, key vaults with weak access, or developer machines, then using them from anywhere.
- **Illicit consent / malicious OAuth app (T1528).** Tricking a user — or an over-permissive admin-consent flow — into granting a rogue multi-tenant application delegated or application permissions (mail, files, directory), giving long-term API access without any password.
- **Creating new principals (T1136.003).** Registering a fresh application or service account with high privileges as a backdoor identity.
- **Over-privileged app roles.** Apps granted tenant-wide Graph application permissions (for example `Directory.ReadWrite.All`, `Mail.Read`) or project/organization-level IAM roles far beyond their function.

Why it matters: application credentials are usually exempt from interactive MFA and conditional access built for users, are long-lived by default, and are under-monitored, making them a favourite path for persistence and lateral movement. Root causes are long-lived secrets, broad application permissions, weak restrictions on who can add credentials or grant consent, and no inventory of non-human identities.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches app-owner or steals app secret"] --> B["Adds new secret or certificate to app"]
    B --> C["Authenticates as the application"]
    C --> D["Uses broad app permissions across tenant"]
    D --> E["Reads mail and data or persists as the app"]
    F["Federated workload identity, no long-lived secrets"] -.blocks.-> B
    G["Restrict who can add app credentials and owners"] -.blocks.-> B
    H["Least-privilege app permissions and admin-consent policy"] -.blocks.-> D
    I["Conditional access and token binding for workload identities"] -.blocks.-> C
    B --> D1["Alert on Add service principal credentials"]
    D --> D2["Alert on new high-privilege consent grant"]
```

## 4. Threat model

- **Preconditions:** attacker holds an identity that can own or write to application objects (Application Administrator, Cloud Application Administrator, directory-write roles, or GCP service-account admin), or possesses a stolen application credential, or can induce consent; applications hold broad permissions and long-lived secrets.
- **Assets at risk / impact:** tenant-wide data reachable by the application (mail, files, directory, subscriptions, projects), long-term stealthy persistence, and lateral movement into connected services.
- **Affected environments:** Microsoft Entra ID app registrations, enterprise applications and service principals; Google Cloud service accounts and their keys; OAuth integrations into Microsoft 365, Google Workspace and SaaS; AWS IAM roles assumed by applications (where long-lived keys are involved, see [long-lived access key compromise](../14-cloud-container/19-long-lived-access-key-compromise.md)).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Federated / workload identity instead of long-lived app secrets | Prevent | P1 |
| Identity | Certificate credentials over client secrets, short lifetimes | Prevent | P2 |
| Authorization | Least-privilege application permissions; no tenant-wide write | Prevent | P1 |
| Governance | Restrict who can register apps, own apps and add credentials | Prevent | P1 |
| Consent | Disable user consent; admin-consent workflow with review | Prevent | P1 |
| Access | Conditional access / IP conditions for workload identities | Prevent | P2 |
| Secrets | Store any unavoidable secret in a vault with tight access and rotation | Prevent | P2 |
| Monitoring | Alert on credential-add, consent and new-app events | Detect | P1 |
| Lifecycle | Inventory and expire unused apps, secrets and service accounts | Prevent | P2 |
| Response | Revoke credentials, consent and tokens runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Entra ID: inventory app registrations and service principals, their credentials (secrets/certificates) and expiry, their Graph application permissions, and their owners (Microsoft Graph `/applications`, `/servicePrincipals`, `appRoleAssignedTo`).
- Identify applications holding high-risk permissions (`Directory.ReadWrite.All`, `Application.ReadWrite.All`, `Mail.ReadWrite`, `RoleManagement.ReadWrite.Directory`).
- Review consent settings: whether users can consent to apps, and the admin-consent request workflow.
- Google Cloud: list service accounts and user-managed keys (`gcloud iam service-accounts keys list`) and the IAM roles bound to each.
- Find application secrets in code, CI variables and config with secret scanning; map which non-human identities have no owner or last authenticated long ago.

### Phase 2 — Implement

1. **Remove long-lived secrets.** Replace client secrets with workload identity federation (Entra federated credentials, GCP Workload Identity Federation) so CI and workloads get short-lived tokens with no stored secret; where a credential is unavoidable, use a certificate with a short lifetime.

```bash
# Entra: add a federated identity credential to an app (no stored secret)
az ad app federated-credential create --id <appId> --parameters '{
  "name": "github-main",
  "issuer": "https://token.actions.githubusercontent.com",
  "subject": "repo:org/repo:ref:refs/heads/main",
  "audiences": ["api://AzureADTokenExchange"]
}'
```

2. **Least-privilege application permissions.** Grant only the specific Graph/application permissions needed; never tenant-wide write where read of a scope suffices; prefer resource-scoped permissions (for example `Mail.Read` limited by application access policy).
3. **Restrict registration, ownership and consent.** In Entra, disable "Users can register applications," restrict who can own apps, and turn off user consent, routing all consent through an admin-consent request workflow.

```powershell
# Entra: disable user consent to apps (require admin consent)
Update-MgPolicyAuthorizationPolicy -DefaultUserRolePermissions @{
  AllowedToCreateApps = $false }
# Set consent policy so users cannot grant permissions to apps (portal/Graph)
```

4. **Disable user-managed service-account keys (GCP).** Enforce the organization policy that blocks creation of long-lived service-account keys and use short-lived credentials or workload identity federation instead.

```bash
gcloud resource-manager org-policies enable-enforce \
  iam.disableServiceAccountKeyCreation --organization=123456789012
```

5. **Conditional access for workload identities.** Apply conditional access policies that restrict service-principal sign-ins to known IP ranges and block risky sign-ins.
6. **Vault any unavoidable secret.** Store remaining secrets in Azure Key Vault / Google Secret Manager / AWS Secrets Manager with least-privilege access and automatic rotation; never in code or pipeline variables in plaintext.
7. **Lifecycle governance.** Expire unused applications and service accounts, set maximum secret/certificate lifetimes, and require a named owner for every non-human identity.

### Phase 3 — Roll out

- **Pilot:** migrate one CI pipeline and one workload to federated identity; tighten consent in a test tenant/OU.
- **Broad:** migrate remaining apps off stored secrets; apply least-privilege permission reviews; enable the key-creation org policy in non-production first.
- **Enforce:** block app registration and user consent tenant-wide; org policy denies new service-account keys; posture tooling flags any new long-lived credential.
- **Compatibility risks:** disabling user consent can increase help-desk requests; blocking service-account keys breaks legacy integrations. **Rollback:** maintain a documented, time-boxed exception process and an approved list of legacy integrations rather than globally re-enabling.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Migrate to federated / workload identity | Platform / DevOps | L |
| Least-privilege permission review | IAM / security | M |
| Consent and registration policy | Identity team | S |
| Disable service-account keys (org policy) | Cloud security | S |
| Secret vaulting and rotation | Platform team | M |
| Detection rules for credential and consent events | Detection engineering | S |

## 7. Verification and testing

- **No stored secrets:** enumerate app credentials and confirm federated credentials are used; remaining secrets have short expiry and live only in a vault.
- **Consent:** confirm user consent is disabled and that a test user cannot grant a new OAuth app directory permissions.
- **Permissions:** review that no application holds tenant-wide write permissions it does not need.
- **GCP keys:** confirm `iam.disableServiceAccountKeyCreation` is enforced and that creating a user-managed key fails.
- **Negative test:** in a test tenant, attempt to add a client secret to an app from a non-owner, non-admin principal and confirm it is denied.
- **Detection:** add a test credential to a test app and confirm the alert fires.

## 8. Detection and monitoring

**Log sources:** Entra ID audit logs and sign-in logs (including service-principal sign-ins), Microsoft Graph activity logs, Google Cloud Admin Activity audit logs, SaaS OAuth app logs.

**Key signals:**
- Entra "Add service principal credentials" / "Update application – Certificates and secrets management" / "Add owner to application."
- "Consent to application" granting high-privilege scopes, especially for a newly created or multi-tenant app.
- New app registration followed quickly by a credential add and a privileged Graph call.
- Service-principal sign-ins from new IPs or countries; GCP `CreateServiceAccountKey` or new high-privilege role bindings on a service account.

```kql
AuditLogs
| where OperationName in ("Add service principal credentials",
    "Update application – Certificates and secrets management",
    "Add owner to application")
| extend app = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, InitiatedBy, app, Result
```

**Expected false positives:** scheduled secret/certificate rotation by platform automation, legitimate new integrations with change tickets, and admin onboarding of approved apps.

## 9. Incident response playbook

1. **Triage:** identify the app/service principal, who added the credential or granted consent, and what permissions it holds.
2. **Contain:** remove the attacker-added secret/certificate, revoke the consent grant, and revoke the application's refresh/access tokens; disable the app if compromise is confirmed.
3. **Scope:** review sign-in and Graph activity for the app during the exposure window to determine what data was accessed; check for other apps with attacker-added credentials or ownership.
4. **Eradicate:** remove attacker-created apps and service accounts, rotate remaining legitimate secrets, and tighten owners.
5. **Recover:** migrate the affected integration to federated identity; restore least-privilege permissions; notify data owners if mail or files were read.
6. **Lessons learned:** add the credential-add and consent alerts if missing, tighten consent policy, and add the leak source to secret scanning.

## 10. Implementation checklist

- [ ] CI and workloads use federated / workload identity, not stored app secrets
- [ ] Remaining credentials are certificates with short lifetimes, stored in a vault
- [ ] No application holds tenant-wide write permissions it does not need
- [ ] User app registration disabled; app ownership restricted
- [ ] User consent disabled; admin-consent workflow with review enabled
- [ ] GCP org policy blocks user-managed service-account key creation
- [ ] Conditional access restricts workload-identity sign-ins
- [ ] Inventory of non-human identities with named owners and expiry
- [ ] Alerts on credential-add, consent and new-app events
- [ ] Service-principal sign-ins from new IPs or countries alerted
- [ ] IR playbook revokes credentials, consent and tokens

## 11. References

- Microsoft Learn — Securing service principals and application credentials in Microsoft Entra ID
- Microsoft Learn — Configure how users consent to applications; admin consent workflow
- Microsoft Entra — Workload identity federation
- Google Cloud — Best practices for managing service account keys; `iam.disableServiceAccountKeyCreation`
- Google Cloud — Workload Identity Federation
- MITRE ATT&CK T1098.001 Account Manipulation: Additional Cloud Credentials and T1528 Steal Application Access Token
- CIS Microsoft 365 and CIS Google Cloud Platform Foundations Benchmarks
- NIST SP 800-53 Rev. 5 — IA-5 Authenticator Management
