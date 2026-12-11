# API key / token abuse

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Malicious package / typosquatting](../17-other/02-malicious-package-typosquatting.md)
> **Standards:** CWE-798 (Use of Hard-coded Credentials) / CWE-522 (Insufficiently Protected Credentials) / MITRE ATT&CK T1552 (Unsecured Credentials), T1078.004 (Valid Accounts: Cloud Accounts) / OWASP API Security Top 10 2023 API2 and API4

## 1. Summary

API keys and tokens that leak through client code, repositories, logs or CI output are harvested and used directly against APIs to read data or run up cost. Over-broad scopes mean one leaked key can reach far more than intended, and keys without expiry stay useful indefinitely. The control that matters most is issuing narrowly scoped, short-lived, restricted credentials kept only in server-side secret managers, combined with per-key quotas and anomaly alerts.

## 2. How the attack works

Leaked or over-scoped API credentials are used to access data or run up cost. Keys are exposed in front-end and mobile bundles, public or internal repositories, container images, logs, tickets and chat. Attackers scan public sources continuously and test discovered keys within minutes. The key is then used directly against the API: exfiltrating data, abusing paid services (compute, AI, messaging), or pivoting to other resources. Over-broad scopes let one leaked key reach far more than intended, and long-lived keys without restrictions (IP, referrer, app) remain usable from anywhere until someone notices.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Key embedded in client code, repo or logs"] --> A2["Attacker harvests key from public source"]
    A2 --> A3["Key used from attacker infrastructure"]
    A3 --> A4["Data accessed beyond intended scope"]
    A3 --> A5["High-volume calls run up cost"]
    C1["Backend proxy holds secret, none in clients"] -.blocks.-> A1
    C2["Secret scanning and push protection, recognizable prefixes"] -.blocks.-> A2
    C3["IP, referrer or app restrictions and short TTL"] -.blocks.-> A3
    C4["Narrow scopes and least-privilege API permissions"] -.blocks.-> A4
    C5["Per-key quotas and billing budgets"] -.blocks.-> A5
    D1["Detect: new IP, ASN or geography per key"] -.monitors.-> A3
    D2["Detect: volume anomaly and budget alerts"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** a valid key reachable by the attacker (leaked or embedded); key usable from arbitrary networks; no expiry; broad scope.
- **Assets at risk / impact:** data exposed through the API, financial cost (cloud and pay-per-use APIs), service quotas exhausted for legitimate users, reputational damage, abuse of your account to attack others.
- **Affected environments:** SaaS and cloud provider APIs, internal APIs behind gateways, mobile/web apps, CI/CD systems, AI/ML APIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Issuance | Narrow scopes, short TTL (OAuth client credentials, fine-grained PATs), mandatory expiry | Prevent | P1 |
| Restriction | Restrict keys by API, IP, referrer or app (for example GCP API key restrictions) | Prevent | P1 |
| Architecture | Keep keys out of front-end/mobile; proxy calls through a backend | Prevent | P1 |
| Storage | Secrets manager; server stores only key hashes; recognizable prefixes | Prevent | P1 |
| Leak prevention | Secret scanning with push protection in repos and CI | Prevent | P1 |
| Abuse limits | Per-key quotas/throttling (API Gateway usage plans, Apigee/Kong), billing budgets | Prevent/Detect | P1 |
| Monitoring | Per-key anomaly alerts | Detect | P2 |
| Response | Revocation and rotation runbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory keys and tokens per provider and internal gateway: owner, scope, creation date, expiry, restrictions, last use.
- Run secret scanning across repository history, container images and CI logs.
- Identify keys embedded in front-end or mobile apps.
- Identify keys without owners or unused for 90 days.

### Phase 2 — Implement

1. **Issue narrowly scoped, short-lived tokens** (OAuth client-credentials with short TTL, scoped PATs, fine-grained GitHub tokens) and set expiry on every key.
2. **Restrict cloud API keys** by API, IP, referrer or app.

```bash
# GCP: restrict an API key to one API and server IPs
gcloud services api-keys update "$KEY_ID" \
  --api-target=service=maps-backend.googleapis.com \
  --allowed-ips=203.0.113.10,203.0.113.11
```

3. **Server-side handling for keys you issue.** Store only a hash, use a recognizable prefix so scanners can detect leaks, and compare in constant time.

```python
import hashlib, hmac, secrets

PREFIX = "acme_live_"

def issue_key() -> tuple[str, str]:
    raw = PREFIX + secrets.token_urlsafe(32)
    return raw, hashlib.sha256(raw.encode()).hexdigest()   # return raw once, store hash

def verify(presented: str, stored_hash: str) -> bool:
    calc = hashlib.sha256(presented.encode()).hexdigest()
    return hmac.compare_digest(calc, stored_hash)
```

4. **Per-key quotas and throttling** (API Gateway usage plans, Apigee/Kong rate-limit plugins) and billing budgets with alerts.

```yaml
# Kong declarative config: per-consumer rate limit
plugins:
  - name: rate-limiting
    config:
      minute: 600
      hour: 20000
      limit_by: consumer
      policy: redis
```

5. **Keep keys out of front-end and mobile code;** proxy calls through a backend that holds the secret, and authenticate the user to the backend instead.
6. **Secrets manager and scanning.** Store keys in a secrets manager; enable repository secret scanning with push protection and scan CI logs.

### Phase 3 — Roll out

- **Pilot:** one service migrates to short-lived tokens and restricted keys.
- **Broad:** rotate and restrict all inventoried keys, owners confirmed.
- **Enforce:** policy that keys without expiry/owner are revoked; gateway rejects keys missing scopes; push protection enforced.
- **Compatibility risks:** IP restrictions break with changing egress IPs; quotas can throttle legitimate peaks; rotation can break forgotten integrations. Rollback: overlap old and new keys during rotation windows, then revoke.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Key inventory and ownership | Platform / cloud governance | M |
| Short-lived token migration | Service owners | M |
| Gateway quotas and budgets | API platform / FinOps | S |
| Secret scanning and push protection | AppSec | S |
| Backend proxy for client apps | App engineering | M |

## 7. Verification and testing

- Periodic inventory (for example `gcloud services api-keys list`, API-gateway key exports) shows every key has restrictions and an owner, and none is older than the rotation policy.
- Integration test: a revoked or expired key returns 401; an out-of-scope endpoint returns 403; exceeding quota returns 429.
- Secret scanning of repos and build artifacts returns clean; front-end bundles contain no secrets (scan built assets in CI).

```bash
# CI: scan built front-end bundle for secrets
gitleaks detect --no-git --source dist/ --exit-code 1
# Inventory: GCP keys lacking restrictions
gcloud services api-keys list --format=json |
  jq -r '.[] | select(.restrictions == null) | .name'
```

## 8. Detection and monitoring

- **Log sources:** API gateway access logs, cloud audit logs (CloudTrail, GCP Cloud Audit Logs, Azure Activity), billing alerts, secret-scanning alerts.
- **Key signals:** per-key request-volume anomalies; use from new IPs/ASNs/geographies; scope or endpoint usage the key never used before; billing/budget threshold alerts; secret-scanning hits.

```spl
index=api_gateway earliest=-1h
| stats count as requests dc(client_ip) as ips values(geo_country) as countries by api_key_id
| join type=left api_key_id
    [ search index=api_gateway earliest=-30d latest=-1d
      | bin _time span=1h
      | stats count as hourly by api_key_id, _time
      | stats avg(hourly) as baseline_hourly by api_key_id ]
| where requests > 5 * coalesce(baseline_hourly, 10) OR mvcount(countries) > 2
```

- **Expected false positives:** traffic growth after a release, new legitimate client deployments, CDN or NAT changes.

## 9. Incident response playbook

1. **Triage:** identify the key, owner, scope and where it leaked; review gateway/audit logs for use from unknown sources.
2. **Contain:** revoke or disable the key immediately; issue a replacement to the legitimate owner; block attacker IPs.
3. **Eradicate:** remove the secret from the source (repo history, images, logs); fix the code path that exposed it.
4. **Recover:** assess data accessed; dispute fraudulent charges with the provider; notify affected parties if required.
5. **Lessons learned:** add detection rules for that key prefix; move the integration to short-lived credentials.

## 10. Implementation checklist

- [ ] Inventory of keys with owner, scope, expiry and restrictions
- [ ] Every key has an expiry; short-lived tokens where supported
- [ ] Cloud API keys restricted by API and IP/referrer/app
- [ ] No keys in front-end or mobile code; backend proxy in place
- [ ] Keys stored in a secrets manager; server stores only hashes
- [ ] Recognizable key prefixes registered with secret scanners
- [ ] Push protection and CI artifact scanning enabled
- [ ] Per-key quotas and throttling configured
- [ ] Billing budgets with alerts
- [ ] Per-key anomaly detection in SIEM
- [ ] Revocation and rotation runbook tested

## 11. References

- OWASP API Security Top 10 (2023): API2 Broken Authentication, API4 Unrestricted Resource Consumption
- OWASP Secrets Management Cheat Sheet
- Google Cloud documentation: Best practices for managing API keys
- AWS documentation: API Gateway usage plans; AWS Budgets
- GitHub documentation: Secret scanning and push protection; fine-grained personal access tokens
- NIST SP 800-57 Part 1, Recommendation for Key Management
