# Webhook spoofing and abuse

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Replay attack](../15-cryptography-data/06-replay-attack.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [Timing attacks on crypto comparisons](../15-cryptography-data/12-timing-attacks-on-crypto-comparisons.md), [Unsafe consumption of third-party APIs](../19-api-security/08-unsafe-consumption-of-third-party-apis.md), [Card testing and payment fraud](../29-business-logic-fraud/03-card-testing-and-payment-fraud.md)
> **Standards:** CWE-345 / CWE-294 / CWE-918 / OWASP API Security Top 10 2023 API10 Unsafe Consumption of APIs and API7 Server Side Request Forgery

## 1. Summary

Webhooks are HTTP callbacks that one system sends to a URL another system exposes, for events such as "payment succeeded" or "repository pushed". On the receiving side, an endpoint that does not verify who sent the event can be fed forged or replayed events — marking unpaid orders as paid or triggering deployments. On the sending side, a platform that lets customers register arbitrary webhook URLs can be abused for SSRF into internal networks. The control that matters most for receivers is verifying an HMAC or asymmetric signature over the raw body with a timestamp and replay window; for senders it is strict destination validation and egress isolation.

## 2. How the attack works

A webhook receiver is a public, usually unauthenticated URL whose path is often guessable or leaked in logs, client code or documentation. If the handler acts on any well-formed JSON it receives, anyone who knows the URL and event format can trigger the action.

In depth (receiver side):
- **Forged events.** An attacker posts a fabricated `payment.succeeded` or `subscription.renewed` event to the receiver; without signature verification, the application fulfils an order that was never paid.
- **Replay.** A legitimately signed event captured from logs, a proxy or a misconfigured debug tool is re-sent later; without timestamp checks and event-ID de-duplication, the action repeats (double credit, repeated shipment).
- **Weak verification.** Signature checks that parse and re-serialize JSON before hashing, use non-constant-time comparison, accept missing signatures, or share one secret across all tenants.
- **Trusting payload contents.** Even with a valid signature, acting on amounts or statuses in the payload instead of re-fetching the object from the provider's API makes the receiver dependent on every field being correct.

In depth (sender side):
- **SSRF via registered URLs.** A SaaS platform that lets users configure webhook destinations will make server-side requests to whatever URL is registered, including internal hosts, cloud metadata endpoints, or hosts that later resolve to internal IPs (DNS rebinding).
- **Amplification and spam.** Webhook features can be abused to flood third-party endpoints or to exfiltrate data to attacker-controlled URLs from compromised accounts.

Payment and source-control providers (for example Stripe, GitHub, Shopify, Slack) all sign webhook deliveries with HMAC-SHA256 and document timestamp tolerance, which is the pattern to follow.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker learns webhook URL and event format"] --> B["Sends forged or replayed event"]
    B --> C["Receiver parses payload"]
    C --> D["Business action executes - order fulfilled, deploy triggered"]
    S["HMAC or asymmetric signature over raw body"] -.blocks.-> C
    T["Timestamp tolerance and event ID de-duplication"] -.blocks.-> C
    F["Re-fetch object state from provider API"] -.blocks.-> D
    I["Source IP allowlist where provider publishes ranges"] -.blocks.-> B
    C --> D1["Signature failure alerts"]
    U["User registers internal URL on sending platform"] --> V["Platform sends request to internal host"]
    E["Destination validation and isolated egress proxy"] -.blocks.-> V
```

## 4. Threat model

- **Preconditions (receiver):** the webhook endpoint is reachable; signature verification is absent, optional or flawed; no replay protection; the handler trusts payload fields. **(Sender):** users can register arbitrary destination URLs; the delivery worker has network access to internal ranges.
- **Assets at risk / impact:** order and payment integrity, CI/CD and infrastructure automation triggered by events, account state changes (subscriptions, entitlements), and, on the sender side, internal services and cloud credentials reachable via SSRF.
- **Affected environments:** e-commerce and billing integrations, Git-triggered CI/CD, chat-ops bots, identity provisioning (SCIM-style push), IoT and payment notifications, and any SaaS offering outgoing webhooks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Receiver | Verify signature over the raw request body with constant-time comparison | Prevent | P1 |
| Receiver | Reject requests with missing signature; per-integration secrets | Prevent | P1 |
| Receiver | Timestamp tolerance window and event-ID de-duplication | Prevent | P1 |
| Receiver | Re-fetch authoritative state from provider API before high-value actions | Prevent | P2 |
| Receiver | Idempotent handlers and asynchronous processing via a queue | Prevent | P2 |
| Network | Source IP allowlist where the provider publishes ranges | Prevent | P3 |
| Secrets | Webhook secrets in a secret manager, rotated with overlap | Prevent | P2 |
| Sender | Destination URL validation, block private and metadata ranges at connect time | Prevent | P1 |
| Sender | Delivery workers in isolated network with egress proxy | Prevent | P1 |
| Monitoring | Alerts on signature failures, replays and blocked destinations | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every inbound webhook endpoint, its provider, the action it triggers, and how it is verified.
- Check verification code for: hashing the raw body vs re-serialized JSON, constant-time comparison, timestamp checks, de-duplication, and handling of missing headers.
- Locate where webhook secrets are stored and whether they are shared across environments or tenants.
- If you send webhooks, review destination validation, redirect handling, and the network reachable from delivery workers.

### Phase 2 — Implement

1. **Verify signatures over the raw body** using the provider's documented scheme, a constant-time compare and a timestamp tolerance. Generic HMAC-SHA256 example:

```python
import hmac, hashlib, time

TOLERANCE_S = 300

def verify_webhook(raw_body: bytes, sig_header: str, ts_header: str, secret: bytes) -> bool:
    if not sig_header or not ts_header:
        return False
    ts = int(ts_header)
    if abs(time.time() - ts) > TOLERANCE_S:
        return False                                    # stale or future: replay guard
    signed = ts_header.encode() + b"." + raw_body
    expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header)    # constant time
```

2. **Use provider SDK helpers where available** (for example Stripe's `Webhook.construct_event` / `webhooks.constructEvent`, GitHub's `X-Hub-Signature-256` with the documented HMAC procedure), and make sure the framework does not parse the body before verification.

```javascript
// Express: keep the raw body for this route only
app.post("/webhooks/stripe", express.raw({ type: "application/json" }), (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.get("Stripe-Signature"), endpointSecret);
  } catch {
    return res.sendStatus(400);
  }
  queue.publish("stripe-events", event);   // process asynchronously and idempotently
  res.sendStatus(200);
});
```

3. **De-duplicate by event ID.** Store processed event IDs with a unique constraint and skip repeats; make handlers idempotent.
4. **Re-fetch authoritative state** for high-value actions (retrieve the payment intent or order from the provider's API using your API credentials) instead of trusting payload amounts and statuses.
5. **Scope and protect secrets.** One secret per endpoint and environment, stored in a secret manager, rotated with a dual-secret overlap window supported by most providers.
6. **Add network filtering as defense in depth** where the provider publishes source IP ranges, but never as the only control.
7. **When sending webhooks:** resolve the destination, reject private, loopback, link-local and metadata ranges at connection time (not only at registration), disable redirects, enforce HTTPS, sign your deliveries, and run delivery workers in an isolated network segment behind an egress proxy.

### Phase 3 — Roll out

- **Pilot:** enable verification in log-only mode on one endpoint to confirm that legitimate deliveries pass (body-parsing middleware is the usual cause of false failures).
- **Broad:** enforce verification, timestamps and de-duplication on all receivers; migrate secrets into the secret manager.
- **Enforce:** reject unsigned requests; add a CI test per receiver proving that unsigned and stale events are refused.
- **Compatibility risks:** clock skew on receivers, proxies that alter bodies or headers, and secret rotation mistakes. **Rollback:** support two active secrets during rotation; widen the tolerance window temporarily rather than disabling verification.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory of webhook receivers and senders | AppSec / integration owners | S |
| Signature, timestamp and de-duplication logic | Application developers | M |
| Secret management and rotation | Platform / security engineering | S |
| Re-fetch of authoritative state for high-value events | Application developers | M |
| Outgoing webhook destination validation and isolation | Platform developers / network | M |
| Monitoring and alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** valid signature passes; missing, wrong, or re-serialized-body signatures fail; timestamps outside tolerance fail; a duplicate event ID is processed once.

```python
def test_rejects_stale_and_forged(client, secret):
    body = b'{"id":"evt_1","type":"payment.succeeded"}'
    old_ts = str(int(time.time()) - 3600)
    assert post_signed(client, body, old_ts, secret).status_code == 400
    assert post_signed(client, body, now_ts(), b"wrong-secret").status_code == 400
    r1 = post_signed(client, body, now_ts(), secret)
    r2 = post_signed(client, body, now_ts(), secret)
    assert r1.status_code == 200 and r2.status_code == 200
    assert processed_count("evt_1") == 1
```

- **Provider test tools:** use the provider's own test-event or CLI tooling in a sandbox to confirm end-to-end verification.
- **Sender SSRF tests:** register destinations pointing at loopback, private ranges, metadata addresses and redirecting hosts in a test tenant and confirm deliveries are refused.
- **Secrets:** confirm no webhook secret appears in source code or logs (secret scanning in CI).

## 8. Detection and monitoring

**Log sources:** webhook receiver logs (verification result, event ID, timestamp skew, source IP), application audit logs for resulting actions, outgoing delivery logs and egress proxy logs.

**Key signals:**
- Signature verification failures, especially bursts from one source.
- Events outside the timestamp window or duplicate event IDs.
- High-value actions triggered by events whose re-fetched state does not match the payload.
- On the sending side, destinations blocked for resolving to private or metadata addresses.

```spl
index=app sourcetype=webhook_receiver
| eval failed=if(verification!="ok",1,0)
| bin _time span=5m
| stats sum(failed) AS failures count AS total dc(event_id) AS unique_events BY _time, endpoint, src_ip
| where failures > 5 OR total > unique_events * 1.5
```

**Expected false positives:** secret rotation windows, provider retries (legitimate duplicates, which de-duplication absorbs), clock drift, and middleware changes that alter the body.

## 9. Incident response playbook

1. **Triage:** confirm whether forged or replayed events were accepted, using verification logs, event IDs and the provider's event history.
2. **Contain:** enforce verification immediately, rotate the webhook secret, and pause automated actions (fulfilment, deployments) for the endpoint pending review.
3. **Scope:** reconcile all actions triggered during the window against the provider's authoritative records (orders vs payments, deployments vs commits).
4. **Eradicate:** fix verification logic, add timestamp and de-duplication controls, and remove leaked secrets from logs or repositories.
5. **Recover:** reverse fraudulent fulfilments or entitlements, roll back unauthorized deployments, and recover goods or funds where possible.
6. **Lessons learned:** add negative tests for each receiver and adopt re-fetch of authoritative state for high-value events.

## 10. Implementation checklist

- [ ] Every webhook receiver inventoried with provider and triggered action
- [ ] Signatures verified over the raw body with constant-time comparison
- [ ] Requests without signatures rejected
- [ ] Timestamp tolerance enforced (for example 5 minutes)
- [ ] Event IDs de-duplicated; handlers idempotent
- [ ] Authoritative state re-fetched before high-value actions
- [ ] Per-endpoint secrets stored in a secret manager and rotated with overlap
- [ ] Source IP allowlist applied where providers publish ranges
- [ ] Outgoing webhook destinations validated at connect time; redirects disabled
- [ ] Delivery workers isolated behind an egress proxy
- [ ] Alerts on signature failures, replays and blocked destinations
- [ ] Negative tests for unsigned, forged and stale events in CI

## 11. References

- OWASP API Security Top 10 2023 — API7 Server Side Request Forgery; API10 Unsafe Consumption of APIs
- OWASP Server Side Request Forgery Prevention Cheat Sheet
- Standard Webhooks specification
- Stripe documentation — Check webhook signatures
- GitHub documentation — Validating webhook deliveries
- IETF RFC 2104 — HMAC: Keyed-Hashing for Message Authentication
- MITRE CWE-345: Insufficient Verification of Data Authenticity; CWE-294: Authentication Bypass by Capture-replay
