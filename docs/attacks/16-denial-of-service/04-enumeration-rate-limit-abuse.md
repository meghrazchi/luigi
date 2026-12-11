# Enumeration / rate-limit abuse

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Password spraying](../09-authentication-session/03-password-spraying.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Insecure direct object reference (IDOR)](../08-web-application/13-insecure-direct-object-reference-idor.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** CWE-204 / CWE-799 / CWE-307 / OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption, API6 Unrestricted Access to Sensitive Business Flows / OWASP Automated Threats OAT-011 Scraping

## 1. Summary

Enumeration and rate-limit abuse use high-volume automated requests to discover valid usernames, IDs, or coupon codes, or to scrape data, because endpoints lack throttling or leak a valid/invalid oracle. The results feed credential stuffing, spraying, targeted phishing, and fraud. The most important controls are layered rate limits on sensitive endpoints combined with uniform responses that give no oracle, plus unguessable identifiers with object-level authorization.

## 2. How the attack works

Automated requests enumerate users, IDs, or coupons, or scrape data, because limits are missing. Login, registration and reset responses that differ for valid vs invalid users — in status code, body text, headers, or timing — form an oracle for username enumeration. Unthrottled APIs allow mass scraping, sequential-ID walking, and coupon/gift-card/OTP testing.

Attackers distribute requests across many IPs and accounts to slip under naive per-IP limits, so effective defences key limits on several dimensions (IP, account, device, API key) and remove the oracle itself.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Bot sends many requests to login, signup, reset, OTP or coupon endpoints"] --> A2["Response difference reveals valid vs invalid"]
    A1 --> A3["Sequential or guessable IDs walked"]
    A2 --> A4["Valid usernames, codes or records harvested"]
    A3 --> A4
    A4 --> A5["Follow-on stuffing, phishing, fraud or scraping"]
    C1["Rate limits by IP, account, device and key, then CAPTCHA or bot management"] -.blocks.-> A1
    C2["Identical responses and equalized timing"] -.blocks.-> A2
    C3["Random identifiers and object-level authorization"] -.blocks.-> A3
    C4["Progressive delays and lockout notifications"] -.blocks.-> A5
    D1["Detect: WAF rate matches, high 401 or 404 ratio, sequential ID access"] -.monitors.-> A1
```

## 4. Threat model

- **Preconditions:** Endpoints without effective rate limits; responses or timing that differ for valid and invalid inputs; predictable identifiers or codes.
- **Assets at risk / impact:** User privacy (account existence), customer data via scraping, coupon and gift-card value, OTP integrity, downstream account takeover, infrastructure cost.
- **Affected environments:** Web and mobile APIs, authentication flows, e-commerce promotions, public directories and search, GraphQL endpoints (batching).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Rate limits by IP on login, signup, reset, OTP, coupon endpoints | Prevent | P1 |
| Application | Rate limits keyed on account, device fingerprint, API key | Prevent | P1 |
| Edge | Bot management or CAPTCHA after thresholds | Prevent | P2 |
| Application | Identical responses for valid/invalid users; dummy hash verify for unknown users | Prevent | P1 |
| Application | Unguessable identifiers (UUIDv4/random tokens) plus object-level authorization | Prevent | P1 |
| Application | Progressive delays and lockout notifications instead of hard lockout | Prevent | P2 |
| API platform | API Gateway usage plans and quotas per key | Prevent | P2 |
| Monitoring | WAF rate matches, 401/404 ratios, distinct usernames, sequential IDs | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List sensitive endpoints (login, signup, password reset, OTP verify, coupon/gift-card redeem, search, export, object fetch by ID).
- For each, compare responses (status, body, headers, timing) for valid vs invalid inputs.
- Check identifier formats (sequential integers, short codes) and existing rate limits per endpoint.

### Phase 2 — Implement

1. **Rate limits.** Rate-limit by IP, account, and device fingerprint on login, signup, password reset, OTP, and coupon endpoints (nginx `limit_req`, AWS WAF rate-based rules, API Gateway usage plans); add bot management or a CAPTCHA after thresholds.

```nginx
limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;
location = /login {
  limit_req zone=login burst=5 nodelay;
  limit_req_status 429;
  proxy_pass http://app;
}
```

```python
# Per-account sliding window with Redis (app layer)
def allow(r, key: str, limit: int, window_s: int) -> bool:
    now = time.time()
    p = r.pipeline()
    p.zremrangebyscore(key, 0, now - window_s)
    p.zadd(key, {str(now): now})
    p.zcard(key)
    p.expire(key, window_s)
    return p.execute()[2] <= limit
# allow(r, f"rl:reset:{email_norm}", 3, 3600)
```

2. **Uniform responses.** Make responses identical for valid and invalid users ("If an account exists, we've sent an email"), and run a dummy password-hash verify for unknown users to equalize timing; send emails asynchronously so delivery time does not leak.

```python
DUMMY_HASH = ph.hash("not-a-real-password")
def login(username, password):
    user = users.get(username)
    stored = user.password_hash if user else DUMMY_HASH
    ok = verify_quietly(stored, password)        # always runs the hash
    if not (user and ok):
        return error(401, "Invalid username or password")
    return start_session(user)
```

3. **Identifiers and authorization.** Use unguessable identifiers (UUIDv4 or random tokens) and enforce object-level authorization so enumeration yields nothing; coupons and gift codes need ≥ 64 bits of randomness plus redemption limits.
4. **Lockout model.** Apply progressive delays and account-level lockout notifications rather than hard lockout that enables DoS against legitimate users.
5. **API quotas.** API Gateway usage plans / per-key quotas; cap GraphQL batching and aliases per request.

```hcl
  rule {   # inside aws_wafv2_web_acl
    name     = "rate-limit-reset"
    priority = 10
    action { block {} }
    statement {
      rate_based_statement {
        limit              = 100
        aggregate_key_type = "IP"
        scope_down_statement {
          byte_match_statement {
            search_string         = "/password/reset"
            field_to_match { uri_path {} }
            positional_constraint = "STARTS_WITH"
            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }
    # visibility_config { ... } required: enable CloudWatch metrics and sampling
  }
```

### Phase 3 — Roll out

- **Pilot:** Rate rules in count mode; measure legitimate peaks per endpoint; ship uniform responses behind a flag.
- **Broad:** Enforce limits on all sensitive endpoints; migrate public identifiers to random IDs for new objects.
- **Enforce:** Response-parity tests in CI; limits as code reviewed with each new endpoint.
- **Compatibility risks:** Shared NATs and mobile carriers hitting IP limits (combine dimensions); UX change from explicit "no such user" messages; external integrations depending on sequential IDs.
- **Rollback:** Switch WAF actions to count; raise thresholds via config.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Edge/WAF rate limits | Edge / platform team | S |
| App-layer multi-key rate limits | Application engineering | M |
| Uniform responses and timing | Application engineering | M |
| Random IDs and object authorization | Application engineering | L |
| Detection rules | SOC | S |

## 7. Verification and testing

- An automated test compares responses (status, body, headers, timing) for existing vs non-existing usernames and asserts they match.
- Config review confirms limits on every sensitive endpoint (WAF rule list vs endpoint inventory).
- Staging test confirms 429 after thresholds per IP and per account.
- Authorization tests confirm accessing another user's object ID returns 403/404 uniformly.

```python
def test_reset_response_parity(client):
    a = client.post("/password/reset", data={"email": "exists@test.example"})
    b = client.post("/password/reset", data={"email": "nobody@test.example"})
    assert (a.status_code, a.text) == (b.status_code, b.text)
    assert set(a.headers) == set(b.headers)
```

## 8. Detection and monitoring

**Log sources:** WAF logs, API gateway logs, application access and auth logs, bot management dashboards.

**Key signals:** WAF rate-rule matches; high 401/404 ratios per IP or ASN; many distinct usernames tried from one source; sequential-ID access patterns in API logs; coupon redemption failure spikes.

```spl
index=api sourcetype=access status IN (401, 403, 404)
| bin _time span=5m
| stats count AS fails, dc(uri_path) AS paths, dc(user) AS users BY _time, src_ip
| where fails > 200 OR users > 50 OR paths > 500
```

**Expected false positives:** search-engine crawlers on public pages, monitoring/synthetic checks, integration partners doing bulk sync (give them API keys with dedicated quotas).

## 9. Incident response playbook

1. **Triage:** Identify the endpoint, the data or oracle exposed, sources, and volume; determine whether data was successfully harvested.
2. **Contain:** Enforce or tighten rate rules, enable bot challenges, block abusive sources, disable the affected coupon campaign if needed.
3. **Eradicate:** Remove the oracle (uniform responses), fix authorization, rotate exposed codes/IDs where feasible.
4. **Recover:** Invalidate fraudulently redeemed codes; monitor harvested accounts for stuffing attempts; notify users if personal data was scraped.
5. **Lessons learned:** Add the endpoint to the sensitive-endpoint inventory and CI parity tests.

## 10. Implementation checklist

- [ ] Sensitive endpoint inventory completed
- [ ] Edge rate limits on login, signup, reset, OTP, coupon endpoints
- [ ] App-layer limits per account, device and API key
- [ ] Bot management or CAPTCHA after thresholds
- [ ] Identical responses for valid/invalid users
- [ ] Dummy hash verify for unknown users; async email sending
- [ ] Unguessable identifiers and object-level authorization
- [ ] High-entropy coupon/gift codes with redemption limits
- [ ] Progressive delays instead of hard lockout
- [ ] API gateway quotas and GraphQL batching caps
- [ ] CI response-parity tests
- [ ] Alerts on rate-rule matches, 401/404 ratios and sequential access

## 11. References

- OWASP API Security Top 10 2023 — API4 Unrestricted Resource Consumption and API6 Unrestricted Access to Sensitive Business Flows
- OWASP Authentication Cheat Sheet (authentication and error messages)
- OWASP Forgot Password Cheat Sheet
- OWASP Automated Threats to Web Applications handbook
- OWASP Web Security Testing Guide — Testing for Account Enumeration
- AWS WAF documentation: Rate-based rule statements
- nginx `ngx_http_limit_req_module` documentation
