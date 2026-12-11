# Cloud identity federation trust abuse

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Golden SAML](../18-active-directory-identity/12-golden-saml.md), [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md), [Single sign-on misconfiguration](../09-authentication-session/20-single-sign-on-misconfiguration.md), [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md), [Root and console account takeover](../14-cloud-container/20-root-and-console-account-takeover.md), [SAML signature wrapping](../09-authentication-session/14-saml-signature-wrapping.md)
> **Standards:** CWE-287 / CWE-346 / MITRE ATT&CK T1484.002 (Domain or Tenant Policy Modification: Trust Modification), T1606.002 (Forge Web Credentials: SAML Tokens), T1556.007 (Modify Authentication Process: Hybrid Identity) / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Cloud platforms delegate authentication to external identity providers: a corporate IdP signs SAML assertions that AWS accepts, Entra ID trusts a federated domain's token service, GCP Workforce and Workload Identity Federation accept tokens from Okta, AWS or Azure, and AWS IAM Roles Anywhere trusts a certificate authority. Whoever controls or can add an identity provider, or can shape the claims it issues, controls who the cloud believes is signing in. This plan covers human and cross-cloud federation; CI pipeline tokens are covered in [CI/CD OIDC trust misconfiguration](13-ci-cd-oidc-trust-misconfiguration.md) and forging tokens with a stolen AD FS signing key in [Golden SAML](../18-active-directory-identity/12-golden-saml.md). The control that matters most is treating every identity provider and every federation configuration object as tier-0: tightly restricted, change-alerted, and scoped by strict claim conditions on the cloud side.

## 2. How the attack works

Federation replaces "who knows the password" with "whose signature do we trust". The cloud side stores a trust object (an IAM SAML provider, an Entra federated domain or external IdP, a GCP pool provider, a Roles Anywhere trust anchor) plus rules that map incoming claims to roles. Attacks target the IdP, the trust object, or the mapping rules.

In depth:
- **Compromise of the identity provider.** An attacker with admin rights in Okta, Entra ID, Ping or AD FS can assign themselves to the cloud application, create a user that maps to an admin role, or change attribute mappings. Help-desk social engineering of IdP admins has been a common entry point in recent intrusions.
- **Adding a rogue trust.** With sufficient cloud permissions, an attacker registers a new IdP they control: `iam:CreateSAMLProvider` or `iam:CreateOpenIDConnectProvider` in AWS, a new Roles Anywhere trust anchor with their own CA, converting an Entra domain to federated or changing its token-signing certificate, adding a B2B direct federation IdP, or a new workload identity pool provider in GCP. A related variant targets the IdP itself by adding a second inbound IdP that can sign in as any user.
- **Over-permissive claim mapping.** AWS SAML roles chosen from an attribute the user can influence; GCP providers with no `attribute-condition`, so any identity from a multi-tenant issuer is accepted; trusting an unverified `email` claim; Roles Anywhere profiles without certificate subject conditions.
- **Trusting MFA claims from the IdP.** Entra federated domains can be configured to accept the IdP's claim that MFA was performed; a compromised IdP then also satisfies MFA requirements.
- **Stale trusts.** Federation to decommissioned IdPs, test tenants or acquired companies that nobody monitors.

It matters because federated sign-ins look legitimate to the cloud: they carry valid signatures and pass MFA policies. Investigations of major nation-state intrusions documented attackers modifying domain federation settings in Entra ID to mint tokens for any user, and identity-provider compromise has been the pivot in several large cloud breaches.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains IdP admin or cloud IAM-admin"] --> A2["Adds rogue IdP, trust anchor or federated domain"]
    A1 --> A3["Changes claim mapping or assigns self to cloud app"]
    A2 --> A4["Signed assertion accepted by cloud"]
    A3 --> A4
    A4 --> A5["Signs in as privileged role or any user"]
    C1["IdP admins on phishing-resistant MFA and PIM"] -.blocks.-> A1
    C2["Org deny on creating or editing federation objects"] -.blocks.-> A2
    C3["Strict audience, issuer and attribute conditions"] -.blocks.-> A3
    C4["Cloud-side MFA, not trusting IdP MFA claim"] -.blocks.-> A5
    D1["Alert on federation config change"] -.detects.-> A2
    D2["Alert on IdP app assignment and mapping change"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** the attacker controls an IdP admin account, the IdP's signing key, or a cloud identity allowed to create or modify federation objects; or the cloud's claim mapping accepts identities broader than intended.
- **Assets at risk / impact:** every role or user reachable through the federation, often including administrator roles across all accounts and subscriptions; persistence that survives password resets of individual users.
- **Affected environments:** AWS IAM SAML and OIDC providers, IAM Identity Center external IdP, IAM Roles Anywhere; Entra ID federated domains (AD FS, third-party), B2B direct federation and cross-tenant sync; GCP Workforce Identity Federation, Workload Identity Federation from AWS, Azure and OIDC issuers; Okta, Ping and other IdPs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| IdP | IdP admin roles on phishing-resistant MFA, JIT, minimal count; IdP treated as tier-0 | Prevent | P1 |
| Organization | SCP / deny policy on creating or updating SAML, OIDC providers and trust anchors | Prevent | P1 |
| GCP | Org constraints `iam.workloadIdentityPoolProviders` and `iam.workloadIdentityPoolAwsAccounts` | Prevent | P1 |
| Claim mapping | Exact `SAML:aud`, issuer, and attribute conditions; no user-editable role attributes | Prevent | P1 |
| Entra ID | Prefer cloud authentication over federated domains; `federatedIdpMfaBehavior` set to enforce MFA in Entra | Prevent | P2 |
| Roles Anywhere | Trust anchors on private CA; profile and role conditions on certificate subject | Prevent | P2 |
| Monitoring | Alerts on every federation object change and IdP app assignment | Detect | P1 |
| Response | Runbook to sever a federation and fall back to break-glass | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: `aws iam list-saml-providers`, `aws iam list-open-id-connect-providers`, `aws rolesanywhere list-trust-anchors` in every account; IAM Identity Center identity source; list roles trusting each provider and their conditions.
- Entra ID: list domains and their authentication type (`Get-MgDomain`, then `Get-MgDomainFederationConfiguration` for federated ones), B2B direct federation IdPs, cross-tenant sync configurations.
- GCP: list workforce pools at the organization and workload identity pools per project with providers, issuers and attribute conditions.
- IdP side: list admins, apps mapped to cloud roles, attribute mappings, and inbound IdP routing rules.
- Flag stale providers, providers without conditions, and any role trusting a provider from outside its tier.

```bash
aws rolesanywhere list-trust-anchors \
  --query 'trustAnchors[].[name,source.sourceType,enabled]' --output table
aws iam list-saml-providers --query 'SAMLProviderList[].[Arn,ValidUntil]' --output table
gcloud iam workload-identity-pools list --location=global --project=prod-proj
```

### Phase 2 — Implement

1. **Lock federation objects behind an organization deny.** Only the identity platform role may create or modify providers and trust anchors.

```json
{
  "Sid": "DenyFederationChanges",
  "Effect": "Deny",
  "Action": [
    "iam:CreateSAMLProvider", "iam:UpdateSAMLProvider", "iam:DeleteSAMLProvider",
    "iam:CreateOpenIDConnectProvider", "iam:UpdateOpenIDConnectProviderThumbprint",
    "iam:AddClientIDToOpenIDConnectProvider",
    "rolesanywhere:CreateTrustAnchor", "rolesanywhere:UpdateTrustAnchor",
    "rolesanywhere:CreateProfile", "rolesanywhere:UpdateProfile"
  ],
  "Resource": "*",
  "Condition": { "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/identity-platform-admin" } }
}
```

2. **Strict SAML role trust.** Require the AWS sign-in audience and, where your IdP passes session tags, a restricted department or group tag; never let users edit the attribute that selects the role.

```json
{
  "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::111122223333:saml-provider/CorpIdP" },
  "Action": ["sts:AssumeRoleWithSAML", "sts:TagSession"],
  "Condition": {
    "StringEquals": {
      "SAML:aud": "https://signin.aws.amazon.com/saml",
      "aws:RequestTag/Department": "platform"
    }
  }
}
```

3. **GCP: restrict which issuers and AWS accounts may federate**, and always set an attribute condition on providers.

```bash
gcloud resource-manager org-policies allow iam.workloadIdentityPoolProviders \
  "https://login.example-idp.com" --organization=123456789012
gcloud resource-manager org-policies allow iam.workloadIdentityPoolAwsAccounts \
  "111122223333" --organization=123456789012
gcloud iam workload-identity-pools providers update-oidc corp-idp \
  --location=global --workload-identity-pool=corp-pool --project=prod-proj \
  --attribute-condition="'gcp-prod-deployers' in assertion.groups"
```

4. **Entra ID: reduce federated-domain risk.** Migrate federated domains to cloud authentication (password hash sync or pass-through) where possible. For domains that must stay federated, set `federatedIdpMfaBehavior` to `rejectMfaByFederatedIdp` so Entra performs MFA itself, restrict who holds Hybrid Identity Administrator and Domain Name Administrator, and protect AD FS servers as tier-0.
5. **IdP hardening.** Phishing-resistant MFA and JIT for IdP super admins; require approval for adding inbound IdPs, changing routing rules or editing cloud app attribute mappings; restrict API tokens with admin scope.
6. **Roles Anywhere.** Use AWS Private CA or a dedicated internal CA as the trust anchor; add conditions on certificate subject fields (`aws:PrincipalTag/x509Subject/CN`) in the role trust; set short session durations.
7. **Remove stale trusts** and document an owner for every remaining provider.

### Phase 3 — Roll out

- **Pilot:** apply the SCP and GCP constraints to a non-production OU and folder; confirm the identity platform pipeline still manages providers.
- **Broad:** tighten claim conditions role by role; migrate Entra federated domains in stages using staged rollout.
- **Enforce:** blocking policy-as-code for provider and trust changes; quarterly federation inventory review.
- **Compatibility risks:** IdP certificate rotation needing provider updates (plan this into the admin pipeline), legacy apps relying on AD FS, partners using federation. **Rollback:** revert trust policies from IaC; keep break-glass cloud-native admin accounts that do not depend on the IdP.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Federation inventory across clouds and IdPs | Identity architect | M |
| SCP and GCP org constraints | Cloud platform team | S |
| Claim-condition tightening per role | Cloud IAM engineer | M |
| Entra federated-domain migration | Identity team | L |
| IdP admin hardening | Identity team | M |
| Federation change detections | Detection engineering | S |

## 7. Verification and testing

- Inventory shows every provider, federated domain and trust anchor has an owner and is in use; none is stale.
- Authorized test: from a non-identity-platform role, attempt `iam:CreateSAMLProvider` in a sandbox account and confirm `AccessDenied`; attempt to create a GCP pool provider for an unlisted issuer and confirm an org-policy violation.
- Test identity without the required group signs in through the IdP and is denied the federated role.
- `Get-MgDomainFederationConfiguration` shows `federatedIdpMfaBehavior` set to `rejectMfaByFederatedIdp` for remaining federated domains.
- Break-glass access works with the IdP federation disabled in a tabletop or test tenant.

## 8. Detection and monitoring

- **Log sources:** CloudTrail (provider and trust anchor APIs, `AssumeRoleWithSAML`), IAM Identity Center logs; Entra `AuditLogs`; GCP Admin Activity logs for `iam.googleapis.com` pool changes; IdP system logs.
- **Signals:** creation or update of any federation object; Entra domain authentication changes or new federation settings; new inbound IdP or routing rule in the IdP; cloud app assignment of a user to an admin role; first-time federated sign-in into an admin role; SAML sign-ins with unusual attribute values.

```kql
// Sentinel: Entra domain federation changes
AuditLogs
| where OperationName in ("Set domain authentication", "Set federation settings on domain",
                          "Verify domain", "Add unverified domain")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName),
         Domain = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, Domain, Result
```

An equivalent CloudTrail rule alerts on `CreateSAMLProvider`, `UpdateSAMLProvider`, `CreateOpenIDConnectProvider` and `CreateTrustAnchor` events.

- **Expected false positives:** scheduled IdP certificate rotations and planned migrations; tie these to change tickets.

## 9. Incident response playbook

1. **Triage:** identify the federation object changed or abused, who changed it, and every session issued through it since.
2. **Contain:** disable or delete rogue providers, trust anchors and inbound IdPs; convert a compromised Entra federated domain to managed authentication; revoke sessions of affected users and roles; switch admins to break-glass accounts if the IdP itself is compromised.
3. **Eradicate:** rotate IdP signing certificates; remove attacker-created IdP users, app assignments and mapping changes; audit all roles reachable through the federation for further persistence.
4. **Recover:** restore federation from known-good configuration in IaC, with tightened claim conditions; re-establish IdP admin accounts with new phishing-resistant credentials.
5. **Lessons learned:** add the abused change type to the deny policy and alerting; review IdP admin count and help-desk procedures.

## 10. Implementation checklist

- [ ] Inventory of every SAML/OIDC provider, federated domain, pool provider and trust anchor with owner
- [ ] SCP denies federation object changes outside the identity platform role
- [ ] GCP issuer and AWS account allowlist constraints enforced
- [ ] Every GCP provider has an attribute condition
- [ ] SAML role trusts require `SAML:aud` and restricted attributes
- [ ] Federated Entra domains migrated or set to `rejectMfaByFederatedIdp`
- [ ] IdP admins on phishing-resistant MFA and JIT
- [ ] IdP inbound-IdP and mapping changes require approval
- [ ] Roles Anywhere anchors on private CA with subject conditions
- [ ] Alerts on federation changes in all clouds and the IdP
- [ ] Break-glass access independent of the IdP tested

## 11. References

- AWS IAM User Guide — Creating a role for SAML 2.0 federation; Available keys for SAML-based federation
- AWS IAM Roles Anywhere User Guide — Trust model and security best practices
- Microsoft Learn — Migrate from federation to cloud authentication; internalDomainFederation `federatedIdpMfaBehavior`
- Microsoft Learn — Protecting Microsoft 365 from on-premises attacks
- Google Cloud — Workforce Identity Federation; Workload Identity Federation best practices; Organization policy constraints for Workload Identity Federation
- CISA — guidance on detecting post-compromise threat activity in Microsoft cloud environments
- MITRE ATT&CK T1484.002, T1606.002, T1556.007
