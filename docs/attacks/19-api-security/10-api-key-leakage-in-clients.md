# API key leakage in clients

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [API key and token abuse](../17-other/04-api-key-token-abuse.md), [App reverse engineering and repackaging](../20-mobile/03-app-reverse-engineering-and-repackaging.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md)
> **Standards:** CWE-798 / CWE-522 / MITRE ATT&CK T1552.001 / OWASP API Security Top 10 2023 API2 Broken Authentication / OWASP Mobile Top 10 2024 M1 Improper Credential Usage

## 1. Summary

API key leakage in clients occurs when secrets meant for server-to-server use — cloud provider keys, payment secret keys, LLM API keys, database or messaging credentials — are embedded in code that runs on user devices: browser JavaScript bundles, mobile app binaries, desktop apps or IoT firmware. Anything shipped to a client can be extracted, so the key is effectively public and can be used to run up bills, read data or act as your application. The control that matters most is architectural: never ship privileged secrets to clients; route privileged calls through your own back end, and give clients only short-lived, user-scoped tokens or deliberately public, tightly restricted keys.

## 2. How the attack works

Developers often call third-party APIs directly from the front end or mobile app for convenience and embed the key in the build. Build tools then inline environment variables into JavaScript bundles; mobile apps keep keys in resources, string tables or native libraries; obfuscation slows extraction but never prevents it.

In depth:
- **Where keys leak.** Minified JavaScript and source maps, mobile app packages (APK/AAB/IPA) and their configuration files, desktop app resources, firmware images, public repositories of client code, and network traffic visible to the device owner.
- **What leaks.** Cloud access keys, payment-provider secret keys, maps/geocoding keys without restrictions, LLM and AI API keys, email/SMS provider keys, analytics write keys, backend-as-a-service admin or service-role keys, and third-party SaaS tokens.
- **Publishable vs secret keys.** Some services issue keys designed to be public (for example payment "publishable" keys, Firebase web config, maps browser keys) whose security relies on server-side rules and key restrictions; others are full-privilege secrets. Confusing the two is the core mistake.
- **Abuse.** Automated scanners harvest keys from app stores and public code within hours. Leaked keys are used for resource hijacking (crypto mining on cloud accounts), running up LLM or SMS bills, sending spam or phishing from your sender reputation, and reading or modifying data the key can reach.
- **Why it matters.** Rotation after a leak is disruptive, because every installed client version still carries the old key, and mobile users update slowly.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Privileged key embedded in client build"] --> B["App or bundle published"]
    B --> C["Attacker extracts key from bundle, binary or traffic"]
    C --> D["Calls provider API directly with your key"]
    D --> E["Data access, fraud or large bill"]
    P["Back-end proxy holds privileged keys"] -.blocks.-> A
    S["Secret scanning on client builds in CI"] -.blocks.-> B
    T["Short-lived user-scoped tokens for clients"] -.blocks.-> C
    R["Key restrictions - referrer, app signature, API scope"] -.blocks.-> D
    Q["Quotas and spend caps on provider"] -.blocks.-> E
    C --> D1["Provider secret-scanning partner alerts"]
    D --> D2["Usage anomaly by key and origin"]
```

## 4. Threat model

- **Preconditions:** a secret with meaningful privileges is included in a client artifact or visible in client traffic; the provider accepts the key from any origin; no quotas or restrictions limit abuse.
- **Assets at risk / impact:** cloud accounts and data, financial exposure from metered usage, customer data accessible through the key, sender reputation for email/SMS, and service availability after emergency rotation.
- **Affected environments:** single-page apps, static sites and Jamstack builds, React Native/Flutter/native mobile apps, Electron desktop apps, browser extensions, IoT firmware, and sample code or SDK demos.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Privileged third-party calls made only from your back end | Prevent | P1 |
| Identity | Clients get short-lived, user-scoped tokens (OAuth 2.0, cloud identity federation) | Prevent | P1 |
| Provider | Public keys restricted by HTTP referrer, app package/signature and API scope | Prevent | P1 |
| Provider | Quotas, rate limits and budget alerts per key | Prevent/Detect | P1 |
| Build | Secret scanning of source and built client artifacts in CI | Prevent | P1 |
| Build | Only explicitly public variables exposed to client bundles; no source maps in production | Prevent | P2 |
| Repository | Push protection for secrets on code hosting | Prevent | P2 |
| Monitoring | Provider leak notifications and usage anomaly alerts | Detect | P1 |
| Response | Rotation runbook per key type, including client update path | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Scan the latest production artifacts — JavaScript bundles, source maps, APK/AAB/IPA packages, desktop builds — with a secret scanner (for example gitleaks or TruffleHog run on the extracted files) and list every credential found.
- Classify each finding: designed-to-be-public key with restrictions, public key without restrictions, or privileged secret.
- Check which client-side environment variables are injected at build time (for example `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` prefixes) and whether any privileged value uses them.
- Review provider consoles for key restrictions, quotas and budget alerts.

### Phase 2 — Implement

1. **Move privileged calls server-side.** The client calls your API with the user's session; your back end holds the provider key, enforces authorization and limits, and calls the provider.

```typescript
// Server route (Next.js App Router): the key never reaches the browser
export async function POST(req: Request) {
  const user = await requireUser(req);                 // your auth
  await enforceUserQuota(user.id, "summarize");        // per-user limits
  const { text } = await req.json();
  const r = await fetch("https://api.llm-provider.example/v1/generate", {
    method: "POST",
    headers: { Authorization: `Bearer ${process.env.LLM_API_KEY}` }, // server-only env
    body: JSON.stringify({ input: String(text).slice(0, 8000) }),
  });
  return new Response(await r.text(), { status: r.status });
}
```

2. **Issue short-lived, scoped credentials to clients** when they must call a provider directly: cloud identity federation (for example Amazon Cognito identity pools or STS with scoped roles), provider-issued ephemeral tokens, or pre-signed URLs with short expiry for uploads and downloads.
3. **Restrict designed-to-be-public keys.** Apply HTTP referrer restrictions for web keys, Android package name plus signing-certificate fingerprint and iOS bundle ID restrictions for mobile keys, and limit each key to the specific APIs it needs. For backend-as-a-service platforms, enforce security rules or row-level security so the public key grants nothing beyond what an anonymous user should do; add app attestation services (for example Firebase App Check, Play Integrity, App Attest) as an additional signal.
4. **Set quotas and budget alerts per key** so a leaked key has a bounded cost.
5. **Control what reaches the bundle.** Only variables with the framework's public prefix are inlined; keep privileged values without it, and fail the build if a known secret pattern appears in output. Do not publish source maps to production hosts.

```yaml
# GitHub Actions step: scan the built client artifacts, not only the repo
- name: Scan build output for secrets
  run: |
    npm run build
    gitleaks detect --no-git --source dist --redact --exit-code 1
```

6. **Enable push protection and secret scanning** on code hosting (for example GitHub secret scanning with push protection) and register with providers' leak-notification programs where offered.
7. **Prepare rotation.** For each key type, document how to issue a new key, deploy it server-side, revoke the old one, and handle old client versions (remote config, forced upgrade).

### Phase 3 — Roll out

- **Pilot:** remove the highest-risk secrets (cloud, payment secret, LLM, messaging keys) from clients first and rotate them immediately, since the old values must be considered compromised.
- **Broad:** add restrictions and quotas to all public keys; introduce the back-end proxy pattern as the standard.
- **Enforce:** make artifact secret scanning a blocking CI check for web, mobile and desktop builds.
- **Compatibility risks:** older mobile versions break when their embedded key is revoked; ship the server-side path first, then force-upgrade, then revoke. **Rollback:** keep the old key with tight quotas only for a short, dated window if a forced upgrade is impossible.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Artifact scanning and classification of found keys | AppSec | S |
| Back-end proxy endpoints for privileged APIs | Back-end developers | M |
| Short-lived client credentials and attestation | Mobile / web developers, identity team | M |
| Key restrictions, quotas and budgets in provider consoles | Platform / FinOps | S |
| CI artifact scanning and push protection | DevOps | S |
| Rotation runbooks and forced-upgrade path | Mobile team / SRE | M |

## 7. Verification and testing

- **Artifact scans:** the CI gate reports zero high-confidence secrets in built bundles and mobile packages; a test build containing a dummy secret pattern fails.
- **Key restriction tests:** call a restricted public key from a disallowed origin or with a wrong app signature (in a test project) and confirm the provider rejects it.
- **Bundle inspection:** search production bundles for provider key prefixes and for `.map` files.

```bash
# Confirm no source maps and no known secret prefixes are served (authorized check of own site)
curl -s https://www.example.com/ | grep -o 'src="[^"]*\.js"' | head
curl -s -o /dev/null -w "%{http_code}\n" https://www.example.com/static/js/main.js.map   # expect 404
```

- **Proxy tests:** integration tests confirm the proxy enforces authentication and per-user quotas.
- **Rotation drill:** periodically rotate one key per type in staging following the runbook and measure time to complete.

## 8. Detection and monitoring

**Log sources:** provider usage and audit logs (cloud audit trails such as AWS CloudTrail, payment and LLM provider dashboards), provider and code-host secret-scanning alerts, your proxy logs, billing and budget alerts.

**Key signals:**
- Code-host or provider notifications that a key was found publicly.
- Usage from unexpected IPs, ASNs, regions, referrers or user agents for a key.
- Sudden spikes in usage or spend, especially outside business patterns.
- For cloud keys, API calls not used by the application (for example instance creation, IAM changes).

```kql
// Placeholder table: ProviderUsageLogs
ProviderUsageLogs
| where TimeGenerated > ago(1h)
| summarize Calls = count(), Countries = dcount(SourceCountry),
            Ips = dcount(SourceIp), Spend = sum(CostUsd) by ApiKeyId
| join kind=leftouter (ProviderUsageBaseline) on ApiKeyId
| where Calls > 5 * BaselineCalls or Countries > BaselineCountries + 3 or Spend > 3 * BaselineSpend
```

**Expected false positives:** launches and marketing spikes, new markets, and test traffic; compare with release calendars.

## 9. Incident response playbook

1. **Triage:** identify the key, its privileges, where it leaked (which app versions or bundles), and whether abuse is visible in provider logs.
2. **Contain:** revoke or restrict the key immediately (tight quotas, referrer or IP restrictions) and issue a replacement held server-side; for cloud keys, deactivate and review for persistence.
3. **Scope:** review provider and cloud audit logs for actions taken with the key: data read, resources created, messages sent, charges incurred.
4. **Eradicate:** remove the key from all client builds and repositories, purge it from caches and published artifacts where possible, and move the call behind the back-end proxy.
5. **Recover:** ship updated clients, force-upgrade if needed, delete attacker-created resources, and request billing relief from the provider.
6. **Lessons learned:** add the key pattern to CI scanning, add restrictions and quotas to similar keys, and update the rotation runbook.

## 10. Implementation checklist

- [ ] Production web, mobile and desktop artifacts scanned for secrets
- [ ] No privileged secrets in any client build
- [ ] Privileged provider calls go through an authenticated back-end proxy
- [ ] Clients use short-lived, user-scoped tokens or pre-signed URLs
- [ ] Public keys restricted by referrer, app signature or bundle ID and API scope
- [ ] Backend-as-a-service security rules deny anything an anonymous user should not do
- [ ] Quotas and budget alerts on every key
- [ ] Source maps not served in production
- [ ] CI fails builds with secrets in output; push protection enabled
- [ ] Usage anomaly and leak-notification alerts routed to the SOC
- [ ] Rotation runbook per key type including old client handling

## 11. References

- OWASP Secrets Management Cheat Sheet
- OWASP API Security Top 10 2023 — API2 Broken Authentication
- OWASP Mobile Top 10 2024 — M1 Improper Credential Usage
- OWASP Mobile Application Security Verification Standard (MASVS) — MASVS-STORAGE and MASVS-RESILIENCE
- MITRE CWE-798: Use of Hard-coded Credentials
- Google Cloud documentation — Best practices for managing API keys
- GitHub documentation — Secret scanning and push protection
