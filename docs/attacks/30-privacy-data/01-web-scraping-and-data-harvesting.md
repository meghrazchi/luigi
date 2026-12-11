# Web scraping and data harvesting

> **Category:** Privacy & data protection · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Excessive data exposure](../19-api-security/04-excessive-data-exposure.md), [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md), [Enumeration and rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Insecure direct object reference (IDOR)](../08-web-application/13-insecure-direct-object-reference-idor.md), [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md)
> **Standards:** CWE-359 / CWE-799 / MITRE ATT&CK T1593 / OWASP Automated Threats OAT-011 Scraping / OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption

## 1. Summary

Web scraping and data harvesting is the automated, large-scale collection of data from a site, app or API, often personal data such as profiles, contact details, phone numbers or user-generated content. Each individual request looks legitimate, but the aggregate builds datasets used for spam, phishing, fraud, competitive abuse or resale, and it can count as a personal data breach. The control that matters most is minimizing what each response exposes (field-level data minimization and authorization on every object), backed by per-identity rate limits and bot management. Bot detection alone fails if the API returns more data than the user interface needs.

## 2. How the attack works

Scrapers send high volumes of requests that mimic normal users or API clients and store every response. The value comes from aggregation: a single public profile is harmless, millions of profiles joined with phone numbers or emails are a dataset that enables targeted phishing and identity fraud.

In depth:
- **Public page crawling.** Headless browsers or simple HTTP clients walk listing, search and profile pages, parsing personal data out of HTML.
- **API harvesting.** Mobile and single-page-app backends often return full objects (email, phone, location, internal IDs) even when the UI shows only a name. Scrapers call these APIs directly; this overlaps with excessive data exposure.
- **Enumeration features.** Contact-import, "find friends by phone number" and password-reset or sign-up checks can be abused to map phone numbers or emails to accounts at scale. Several large social platform leaks of hundreds of millions of records came from abused contact-lookup APIs rather than intrusions.
- **Sequential identifiers.** Predictable user or object IDs let a scraper iterate the whole dataset.
- **Evasion.** Residential proxy networks, rotating user agents, distributed fake accounts and CAPTCHA-solving services spread requests so that per-IP limits never trigger.
- **Logged-in scraping.** Fake or compromised accounts reach data visible only to members, making scraping look like normal member browsing.

Why it matters: harvested datasets are resold and reused for credential stuffing, phishing and social engineering; regulators have fined platforms under GDPR for failing to protect against scraping (Article 25 data protection by design and Article 32 security of processing), and scraped data counts as personal data whether or not it was "public".

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Scraper discovers listing, search or lookup endpoints"] --> B["Distributes requests over proxies and accounts"]
    B --> C["Iterates IDs, queries or contact lookups"]
    C --> D["API returns more fields than the UI needs"]
    D --> E["Records aggregated into a dataset"]
    E --> F["Dataset sold or reused for phishing and fraud"]
    M["Field-level data minimization"] -.blocks.-> D
    O["Object authorization and non-sequential IDs"] -.blocks.-> C
    R["Per-account and per-token rate limits"] -.blocks.-> C
    BM["Bot management and device signals"] -.blocks.-> B
    AC["Account creation controls"] -.blocks.-> B
    C --> D1["Volume and coverage anomaly alerts"]
    E --> D2["Canary records detected in leaked data"]
```

## 4. Threat model

- **Preconditions:** endpoints return personal data in bulk or per object without tight limits; identifiers are enumerable or searchable; account creation is cheap; rate limits are per-IP only or absent.
- **Assets at risk / impact:** user profile and contact data, user-generated content, pricing and catalog data; reputational damage, regulatory exposure (breach notification, fines), downstream phishing against users, infrastructure cost.
- **Affected environments:** consumer web and mobile apps, social and marketplace platforms, public APIs, contact-discovery and people-search features, job and real-estate listings, GraphQL endpoints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| API design | Return only fields the client needs, per role | Prevent | P1 |
| API design | Object-level authorization and non-sequential IDs | Prevent | P1 |
| API design | Pagination caps and maximum page size | Prevent | P1 |
| Edge | Rate limits per account, token and device, not only per IP | Prevent | P1 |
| Edge | Bot management (behavioral and client signals) | Prevent/Detect | P2 |
| Identity | Account creation friction and verification | Prevent | P2 |
| Feature | Contact lookup restricted to mutual or opt-in matches | Prevent | P1 |
| Data | User privacy settings defaulting to limited visibility | Prevent | P2 |
| Monitoring | Coverage and volume anomaly detection | Detect | P2 |
| Monitoring | Canary or honeytoken records | Detect | P3 |
| Legal | Terms of service and takedown process | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory endpoints that return personal data: profile, search, listing, export, contact-import and lookup, GraphQL queries. Note the fields returned versus fields displayed.
- Check identifiers: are user and object IDs sequential or guessable?
- Review current rate limits: what key are they on (IP, account, token), what thresholds, what endpoints are uncovered.
- Pull a week of access logs and compute per-client coverage: how many distinct profiles each account or token touched.
- Check default profile visibility and search-engine indexing settings (`robots.txt`, `noindex`) for personal pages.

### Phase 2 — Implement

1. **Minimize response fields.** Use explicit response DTOs or serializers instead of returning ORM objects; strip email, phone and precise location unless the caller is authorized for them.

```python
# Explicit allowlisted serializer: only public fields leave the API
class PublicProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = ["handle", "display_name", "avatar_url"]  # no email, phone, geo
```

2. **Cap pagination.** Enforce a server-side maximum page size and a maximum depth of results per query (for example no more than a few hundred results per search, regardless of offset).
3. **Use opaque identifiers.** Expose random UUIDs or slugs instead of sequential integers, and enforce object-level authorization on every lookup.
4. **Rate-limit per identity.** Key limits on authenticated account and API token, plus device or session, with separate stricter quotas for search and lookup endpoints.

```nginx
# Per-token limit keyed on the Authorization header, plus per-IP fallback
limit_req_zone $http_authorization zone=per_token:20m rate=5r/s;
limit_req_zone $binary_remote_addr zone=per_ip:20m rate=10r/s;
location /api/search {
    limit_req zone=per_token burst=10 nodelay;
    limit_req zone=per_ip burst=20 nodelay;
    limit_req_status 429;
}
```

5. **Harden contact discovery.** Return matches only for users who opted in to being found by phone or email, limit lookup batch sizes and daily totals per account, and never return the matched identifier back if the caller did not supply it.
6. **Bot management.** Enable a managed bot product at the CDN or WAF (bot score, JavaScript challenge, TLS and HTTP client signals) on high-value endpoints; apply challenges, not blanket blocks, to suspicious clients.
7. **Raise account cost.** Phone or email verification, sign-up velocity limits and reputation checks reduce the pool of fake accounts used for logged-in scraping.
8. **Canary records.** Seed a few synthetic profiles with unique, monitored email addresses or phone numbers; any contact to them signals that a dataset left the platform.
9. **Privacy-friendly defaults.** Default new accounts to limited search visibility and let users opt out of lookup by phone number.

### Phase 3 — Roll out

- **Pilot:** apply new serializers and rate limits in log-only mode on one endpoint family; measure how many legitimate clients would exceed thresholds.
- **Broad:** roll serializers across all APIs (mobile apps may need a release cycle first); enable bot management in challenge mode.
- **Enforce:** move limits to blocking with `429` responses; publish partner API quotas.
- **Compatibility risks:** mobile apps or partners that depend on removed fields; accessibility tools and search engine crawlers being challenged; customers behind shared NAT hitting per-IP limits. **Rollback:** feature flags for serializers and per-endpoint limit overrides.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Response minimization and DTOs | API developers | M |
| Opaque IDs and object authorization | API developers | M |
| Rate limits and bot management | Platform / edge team | M |
| Contact discovery redesign | Product and privacy engineering | M |
| Canary records and anomaly detection | Detection engineering | S |
| Privacy default settings | Product / DPO | S |

## 7. Verification and testing

- **Contract tests:** assert that public endpoints return only allowlisted fields; fail CI if a new field such as `email` or `phone` appears in a public response schema.
- **Pagination tests:** request a page size above the cap and assert the server clamps it.
- **Rate-limit tests:** in staging, a test harness sends requests above the configured quota with one token and asserts `429` responses.
- **ID audit:** confirm no public URL or API path accepts sequential integer IDs for personal records.
- **Authorized testing:** an in-scope assessment confirms that contact lookup does not reveal non-opted-in users.

```python
def test_public_profile_has_no_contact_fields(client, user):
    body = client.get(f"/api/profiles/{user.public_id}").json()
    assert set(body) <= {"handle", "display_name", "avatar_url"}
```

## 8. Detection and monitoring

**Log sources:** CDN and WAF logs, bot management scores, API gateway logs, application audit logs with account IDs, sign-up logs.

**Key signals:**
- One account or token touching an unusually high number of distinct profiles or search results.
- Sequential or near-complete coverage of an ID space.
- Many accounts sharing device fingerprints, ASN or creation time performing the same queries.
- Contact-lookup volume per account far above normal.
- Canary record contacted externally.

```kql
// Placeholder table: ApiAccessLogs
ApiAccessLogs
| where TimeGenerated > ago(1h) and Path startswith "/api/profiles/"
| summarize Distinct=dcount(ObjectId), Requests=count() by AccountId, bin(TimeGenerated, 1h)
| where Distinct > 500
| order by Distinct desc
```

**Expected false positives:** partner integrations, internal QA and analytics jobs, search-engine crawlers on public pages, power users and moderators.

## 9. Incident response playbook

1. **Triage:** confirm the pattern (accounts, tokens, IPs, endpoints) and estimate volume and fields collected.
2. **Contain:** suspend the accounts and tokens involved, apply targeted challenges or blocks, and tighten limits on the abused endpoint.
3. **Scope:** reconstruct which records and fields were returned from logs; check whether the dataset appeared publicly (canary hits, leak monitoring).
4. **Eradicate:** fix the root cause: remove over-exposed fields, close the enumeration path, restrict contact lookup.
5. **Recover:** notify the regulator and affected users where the harvest counts as a personal data breach (GDPR Art. 33 within 72 hours where applicable); send takedown requests to hosts of the dataset.
6. **Lessons learned:** add the endpoint to contract tests and anomaly baselines; review product defaults.

## 10. Implementation checklist

- [ ] Inventory of endpoints returning personal data, with fields returned versus displayed
- [ ] Explicit response serializers on all public and member APIs
- [ ] Server-side pagination caps on search and listing endpoints
- [ ] Opaque, non-sequential identifiers for personal records
- [ ] Rate limits keyed on account and token, with stricter quotas for lookup endpoints
- [ ] Contact discovery limited to opted-in users and batch-capped
- [ ] Bot management in challenge mode on high-value endpoints
- [ ] Sign-up velocity and verification controls
- [ ] Canary records seeded and monitored
- [ ] Coverage-anomaly detection rule deployed
- [ ] Contract tests that block new personal fields in public responses
- [ ] Scraping incident playbook with breach-notification decision step

## 11. References

- OWASP Automated Threats to Web Applications — OAT-011 Scraping
- OWASP API Security Top 10 2023 — API3 Broken Object Property Level Authorization and API4 Unrestricted Resource Consumption
- MITRE CWE-359: Exposure of Private Personal Information to an Unauthorized Actor
- MITRE CWE-799: Improper Control of Interaction Frequency
- GDPR Article 25 (data protection by design and by default) and Article 32 (security of processing)
- European Data Protection Board guidance on data protection by design and by default
- NIST Privacy Framework v1.0
