# Unauthenticated identity pools and client credential vending

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [API key leakage in clients](../19-api-security/10-api-key-leakage-in-clients.md), [Unauthenticated API gateways and function URLs](../14-cloud-container/28-unauthenticated-api-gateways-and-function-urls.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Cloud identity federation trust abuse](../14-cloud-container/21-cloud-identity-federation-trust-abuse.md), [Shadow resources and predictable bucket name squatting](../14-cloud-container/39-shadow-resources-and-predictable-bucket-name-squatting.md)
> **Standards:** CWE-284 / CWE-306 / MITRE ATT&CK T1078.004 (Valid Accounts: Cloud Accounts) / OWASP Mobile Top 10 2024 M3 Insecure Authentication/Authorization

## 1. Summary

Mobile and web applications often obtain cloud credentials directly from a credential-vending service: Amazon Cognito identity pools, Firebase Authentication with Firestore, Realtime Database and Storage rules, or similar token brokers. The identifiers these clients need (an identity pool ID, a Firebase project config) are public by design, so the only protection is the permission attached to guest or newly self-registered identities. When the unauthenticated role or default rules are over-privileged, anyone can obtain real cloud credentials and read or write databases, buckets and queues directly, bypassing the application's API. The control that matters most is least-privilege guest roles (or disabling guest access) and data-access rules that check the caller's identity per record.

## 2. How the attack works

Credential vending exchanges an identity, or no identity at all, for short-lived cloud credentials. The pool ID or project configuration ships inside every app bundle, so the client side is fully known to an attacker.

In depth:
- **Unauthenticated (guest) roles.** Cognito identity pools can allow unauthenticated identities and attach an IAM role to them. If that role grants broad S3, DynamoDB, Lambda or other permissions, anyone who reads the pool ID from the app can obtain temporary AWS credentials and call those services directly.
- **Authenticated but self-service roles.** If anyone can sign up to the user pool, "authenticated" means "anyone with an email". The authenticated role must therefore still be per-user scoped, for example with policy variables for the identity ID.
- **Firebase and similar rules.** Firestore, Realtime Database and Cloud Storage rules left in test mode (allow read and write for everyone, or for any signed-in user) expose entire datasets. Anonymous authentication providers turn "any signed-in user" into "anyone".
- **Role mapping mistakes.** Rule-based role mapping that trusts user-editable attributes, or the classic flow that permits choosing any role, lets callers pick a more privileged role.
- **Direct service access.** Once credentials exist, attackers ignore the app and enumerate tables, buckets and functions the role allows, extracting data at scale or writing malicious content served to other users.

Security researchers have repeatedly found thousands of mobile apps whose Firebase or cloud backends exposed user records through such misconfigurations.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker extracts pool ID or project config from app"] --> B["Requests guest or self-registered identity"]
    B --> C["Receives temporary cloud credentials or database token"]
    C --> D["Calls storage, database or functions directly"]
    D --> E["Mass data read or tampering"]
    P1["Disable guest access or attach a near-empty guest role"] -.blocks.-> C
    P2["Per-identity policy variables and record-level rules"] -.blocks.-> D
    P3["App Check or attestation to limit token minting"] -.blocks.-> B
    P4["Classic flow disabled and role mapping on trusted claims"] -.blocks.-> C
    D1["CloudTrail and database audit logs for guest role activity"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** a credential-vending service is enabled for the app; guest or self-registered identities receive roles or rules broader than a single user's data.
- **Assets at risk / impact:** all data reachable by the guest or authenticated role (user profiles, chat messages, files), integrity of content served to users, and cost from resource abuse.
- **Affected environments:** Amazon Cognito identity pools, AWS Amplify-generated backends, Firebase (Firestore, Realtime Database, Cloud Storage), Google Identity Platform, Azure AD B2C or Entra External ID front ends issuing tokens to storage, and custom token-broker services.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity pool | Disable unauthenticated identities unless required; if required, guest role with minimal actions | Prevent | P1 |
| IAM | Authenticated role scoped with `${cognito-identity.amazonaws.com:sub}` policy variables | Prevent | P1 |
| Identity pool | Disable the basic (classic) auth flow; role mapping only on trusted token claims | Prevent | P1 |
| Firebase | Security rules check `request.auth.uid` per document and path; no test-mode rules | Prevent | P1 |
| Firebase | App Check enforced for databases, storage and functions | Prevent | P2 |
| Org | SCP or permission boundary limiting what guest and app roles can ever do | Prevent | P2 |
| Monitoring | Alert on guest role calls to unexpected services or high-volume reads | Detect | P2 |
| CI | Rules and policy tests in CI before deployment | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all Cognito identity pools with `AllowUnauthenticatedIdentities` true and the roles mapped to guest and authenticated identities.
- Review those roles' policies for wildcard actions or resources.
- For Firebase projects, export Firestore, Realtime Database and Storage rules; flag rules allowing access without `request.auth` or for any authenticated user.
- Check whether anonymous sign-in and open email sign-up are enabled, and whether App Check is enforced.

### Phase 2 — Implement

1. **Minimal guest role**, or disable guest identities. Scope authenticated roles per identity:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:GetObject", "s3:PutObject"],
    "Resource": "arn:aws:s3:::app-user-files-x7k2/private/${cognito-identity.amazonaws.com:sub}/*"
  }]
}
```

2. **Restrict the trust policy** of each role to the specific identity pool and authentication state using the `cognito-identity.amazonaws.com:aud` and `cognito-identity.amazonaws.com:amr` conditions.
3. **Disable the basic flow** (`AllowClassicFlow` false) and use token-based role mapping only from claims your user pool controls.
4. **Firebase rules** that check ownership:

```text
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId}/{document=**} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
```

5. **App attestation.** Enforce Firebase App Check (Play Integrity, App Attest) for databases, storage and functions; recognize it raises cost for attackers but does not replace rules.
6. **Prefer the API.** Move sensitive operations behind an authenticated API rather than giving clients direct database or bucket access.

### Phase 3 — Roll out

- **Pilot:** tighten one app's guest role and rules in staging; watch client errors.
- **Broad:** apply minimal guest roles and owner-checked rules to all apps.
- **Enforce:** CI blocks deployments whose rules allow unauthenticated access; permission boundaries cap app roles.
- **Compatibility risks:** older app versions in the field may depend on broad guest access; plan a forced-update window. **Rollback:** versioned rules releases and IAM policy versions allow quick reverts, but do not restore wildcard guest access to production data.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Identity pool and rules inventory | Cloud security | S |
| Guest and authenticated role redesign | Mobile back-end developers | M |
| Firebase rules rewrite and tests | Mobile developers | M |
| App Check rollout | Mobile developers | M |
| Monitoring and CI checks | Detection / platform engineering | S |

## 7. Verification and testing

- **Rules unit tests:** use the Firebase Local Emulator Suite with the rules testing library to assert unauthenticated reads and cross-user reads are denied and own-document access is allowed.
- **IAM tests:** simulate the guest role with the IAM policy simulator against sensitive resources; expect implicit or explicit deny.
- **Authorized external check:** with a test build in a staging project, obtain guest credentials and confirm they cannot list buckets, scan tables or invoke functions.
- **Config scan:** CSPM rule flags identity pools with unauthenticated access and wildcard guest roles.

## 8. Detection and monitoring

**Log sources:** CloudTrail (`GetCredentialsForIdentity`, `GetId`, and data events made with assumed guest roles), Firebase and Google Cloud audit logs, database usage metrics.

**Key signals:** guest or app roles calling list, scan or describe APIs; high read volumes from few identities; spikes in new identity creation from one IP range; rule denials surging after a release.

```sql
-- Athena over CloudTrail: activity by sessions of the guest role
SELECT useridentity.sessioncontext.sessionissuer.arn AS role_arn,
       eventsource, eventname, sourceipaddress, count(*) AS calls
FROM cloudtrail_logs
WHERE useridentity.sessioncontext.sessionissuer.arn LIKE '%Cognito_Unauth_Role%'  -- placeholder role name
  AND eventname IN ('ListObjectsV2', 'ListBuckets', 'Scan', 'ListFunctions', 'ListTables')
GROUP BY 1, 2, 3, 4
ORDER BY calls DESC
```

**Expected false positives:** app features that legitimately list a user's own prefix, and load tests.

## 9. Incident response playbook

1. **Triage:** determine which data the guest or authenticated role could reach and what was accessed, using data events and database logs.
2. **Contain:** disable unauthenticated identities or replace the guest role policy with deny-all; deploy locked-down rules.
3. **Eradicate:** remove tampered records or files; rotate any secrets stored in exposed data.
4. **Recover:** restore data from backups; release an app update that works with least-privilege roles.
5. **Lessons learned:** add rules and IAM tests to CI and a CSPM control for guest access.

## 10. Implementation checklist

- [ ] Inventory of identity pools, guest roles and Firebase rules
- [ ] Unauthenticated identities disabled or guest role minimal
- [ ] Authenticated roles scoped by identity policy variables
- [ ] Role trust policies conditioned on pool `aud` and `amr`
- [ ] Basic auth flow disabled; role mapping only on trusted claims
- [ ] Firebase rules check ownership; default deny
- [ ] App Check enforced
- [ ] CI tests for rules and guest role permissions
- [ ] Alerts on guest role enumeration and bulk reads

## 11. References

- AWS documentation — Amazon Cognito identity pools: IAM roles, role-based access control and authentication flow
- AWS documentation — IAM policy variables for Cognito identities
- Firebase documentation — Security Rules, rules unit testing with the Local Emulator Suite, App Check
- OWASP Mobile Application Security Testing Guide (MASTG)
- MITRE ATT&CK T1078.004 Valid Accounts: Cloud Accounts
- MITRE CWE-284: Improper Access Control; CWE-306: Missing Authentication for Critical Function
