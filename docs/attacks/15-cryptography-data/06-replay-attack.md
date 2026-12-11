# Replay attack

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** Medium · **Related:** [RF replay, jamming and signal injection](../07-embedded-iot-radio/03-rf-replay-jamming-signal-injection.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [NFC/RFID relay](../07-embedded-iot-radio/08-nfc-rfid-relay.md), [Application race condition (TOCTOU)](../17-other/05-application-race-condition-toctou.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** CWE-294 / OWASP Top 10 A07:2021 Identification and Authentication Failures, A08:2021 Software and Data Integrity Failures

## 1. Summary
A replay attack re-sends a previously captured, valid message — a login, a signed API call, a payment instruction, a door-unlock signal — to repeat its effect. The message does not need to be decrypted or modified; it only needs to still be accepted. The most important control is freshness: every security-relevant message must carry a nonce and timestamp (or sequence number) covered by its signature/MAC, and the receiver must reject anything stale or already seen; state-changing APIs additionally need idempotency keys.

## 2. How the attack works
A captured valid message — an authentication, a transaction — is re-sent to repeat an action.

Without freshness, a recorded request (a payment, a door-unlock, an API call) is replayed to repeat its effect; this is common against protocols lacking nonces or timestamps. Captures come from network interception (weak or absent TLS, compromised proxies), logs that record full signed requests, browser history or referrers leaking one-time links, stolen bearer tokens, or radio capture of fixed-code remotes and badges. Signatures alone do not help: a correctly signed message is still correctly signed when re-sent. Long-lived bearer tokens are effectively replayable credentials, and without idempotency controls, even legitimate client retries can duplicate transactions.

## 3. Attack and defense diagram
```mermaid
sequenceDiagram
    participant C as Legitimate client
    participant A as Attacker
    participant S as Server
    C->>S: Signed request with timestamp, nonce, idempotency key
    A-->>A: Captures request in transit or from logs
    S->>S: Verify signature, timestamp window, store nonce
    S-->>C: 200 OK - action performed once
    A->>S: Replays identical request
    S->>S: Nonce already seen or timestamp stale - reject
    S-->>A: 401 or 409 - no side effect
    Note over S: Detection: log and alert on duplicate nonce or jti
```

```mermaid
flowchart LR
    A1["Capture valid message"] --> A2["Re-send unchanged later"]
    A2 --> A3["Receiver accepts it as fresh"]
    A3 --> A4["Action repeated - payment, unlock, login"]
    C1["TLS everywhere, no full requests in logs"] -.blocks.-> A1
    C2["Signed timestamp + nonce with tight window"] -.blocks.-> A3
    C3["Short exp, one-time jti, DPoP or mTLS-bound tokens"] -.blocks.-> A3
    C4["Idempotency-Key with unique constraint"] -.blocks.-> A4
    C5["Rolling codes or challenge-response for IoT"] -.blocks.-> A3
    D1["Rejected duplicate nonce alerts"] -.detects.-> A2
```

## 4. Threat model
- **Preconditions:** attacker can capture a valid message or token; the receiver does not enforce freshness/uniqueness, or the token remains valid long enough to reuse.
- **Assets at risk / impact:** duplicated payments or transfers, unauthorized physical access, account access via replayed auth tokens, repeated privileged API actions.
- **Affected environments:** REST/webhook APIs, payment systems, SSO/OAuth tokens, IoT and physical access systems (RF remotes, badges), message queues, legacy authentication protocols.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Message | Signature/HMAC over method, path, body hash, timestamp, nonce | Prevent | P1 |
| Receiver | Timestamp window (e.g. +/-300 s) and nonce cache for that window | Prevent | P1 |
| Tokens | Short `exp`; one-time `jti` tracking; sender-constrained tokens (DPoP, mTLS) | Prevent | P1 |
| API | `Idempotency-Key` on state-changing endpoints with unique constraint | Prevent | P1 |
| Transport | TLS everywhere; do not log full signed requests or tokens | Prevent | P1 |
| Physical/IoT | Rolling codes or challenge-response | Prevent | P2 |
| Infra | Clock synchronization (NTP) for timestamp checks | Prevent | P2 |
| Monitoring | Duplicate nonce/`jti`/idempotency-key alerts | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- List state-changing endpoints, webhook receivers, token types and their lifetimes, and any device/radio protocols.
- For each, check: is there a nonce/timestamp/sequence covered by the MAC? Is it enforced? Are idempotency keys required? Are tokens bearer or sender-constrained?
- Review logs and analytics pipelines for stored full requests, signatures, or tokens.

### Phase 2 — Implement
1. Sign requests (HMAC or asymmetric) over method, path, body hash, timestamp, and nonce; reject timestamps outside a small window (e.g. +/-300 s) and nonces already seen within it.
```python
def check_fresh(ts, nonce):
    if abs(time.time() - ts) > 300:
        raise Unauthorized("stale")
    # SET NX with TTL: fails if nonce already used
    if not redis.set(f"nonce:{nonce}", 1, nx=True, ex=600):
        raise Unauthorized("replay")
```
2. Build the canonical string and verify in constant time before the freshness check:
```python
import hmac, hashlib
def verify(req, key):
    body_hash = hashlib.sha256(req.body).hexdigest()
    canon = "\n".join([req.method, req.path, body_hash, req.headers["X-Timestamp"], req.headers["X-Nonce"]])
    expected = hmac.new(key, canon.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, req.headers["X-Signature"]):
        raise Unauthorized("bad signature")
    check_fresh(int(req.headers["X-Timestamp"]), req.headers["X-Nonce"])
```
3. For tokens, require short `exp` and track `jti` for one-time tokens; consider sender-constrained tokens (OAuth DPoP or mTLS-bound).
4. Require an `Idempotency-Key` header on payment/state-changing APIs, stored with a unique constraint and the original response:
```sql
CREATE TABLE idempotency_keys (
  client_id     text        NOT NULL,
  idem_key      text        NOT NULL,
  request_hash  text        NOT NULL,
  response_body jsonb,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (client_id, idem_key)
);
-- Same key + same request_hash: return stored response.
-- Same key + different request_hash: reject with 409/422.
```
5. Run everything over TLS; for IoT/physical systems use rolling codes or challenge-response rather than static signals; for webhooks, verify provider signatures including their timestamp tolerance.
6. Keep servers time-synchronized (NTP/chrony) so timestamp windows can stay tight.
7. Make one-time links (password reset, email verification, magic links) single-use and short-lived, invalidated on first use.
8. Strip tokens and signatures from logs (redaction middleware).

### Phase 3 — Roll out
- **Pilot:** enforce freshness and idempotency on one payment or admin endpoint; log-only mode for other endpoints to measure clock skew and retries.
- **Broad:** publish client SDK changes that add timestamp/nonce/idempotency headers; roll out DPoP or mTLS for high-value clients.
- **Enforce:** reject requests lacking freshness fields after the SDK adoption deadline.
- **Compatibility risks:** client clock skew, legitimate retries, nonce store outages (fail closed vs. open decision). **Rollback:** widen the timestamp window temporarily; feature-flag enforcement per client.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Endpoint and token inventory | AppSec engineer | S |
| Signing, nonce and idempotency middleware | Backend developers | M |
| Client SDK updates | SDK / mobile teams | M |
| Sender-constrained tokens | Identity team | M |
| IoT rolling codes / challenge-response | Firmware engineering | L |

## 7. Verification and testing
- An integration test re-sends an identical signed request and asserts it is rejected (401/409) and the side effect occurred only once.
- Tests: request with timestamp outside the window is rejected; same idempotency key with a different body returns 409/422; same key with same body returns the original response without re-executing.
- Token tests: a used one-time `jti` is rejected; a DPoP-bound token presented without a matching proof is rejected.
- Log review confirms no full tokens or signatures are stored.
- Authorized, in-scope test of device/radio protocols confirms captured signals are not accepted again.

## 8. Detection and monitoring
- **Log sources:** API gateway and application logs (rejection reasons), identity provider logs, payment ledger, physical access control logs.
- **Signals:** rejected duplicate nonces/`jti`s; repeated idempotency keys with differing payloads from the same client; identical transactions within short intervals; same badge/remote code used out of sequence.

```kql
AppRequests
| where ResultCode in ("401","409") and tostring(Properties.reject_reason) in ("replay","stale","idempotency_mismatch")
| summarize rejects = count(), reasons = make_set(tostring(Properties.reject_reason))
    by ClientId = tostring(Properties.client_id), bin(TimeGenerated, 10m)
| where rejects > 10
```
- **Expected false positives:** network retries by mobile clients, clients with skewed clocks, load-testing tools.

## 9. Incident response playbook
1. **Triage:** identify replayed messages, endpoint, and whether any duplicate actions succeeded (ledger reconciliation).
2. **Contain:** revoke the captured token/credential; enforce freshness on the endpoint; block the source.
3. **Eradicate:** close the capture vector (TLS gaps, logging of tokens, compromised proxy); roll keys used for signing if they leaked.
4. **Recover:** reverse duplicated transactions; reissue credentials or re-key devices.
5. **Lessons learned:** add replay test cases to CI; extend freshness requirements to similar endpoints.

## 10. Implementation checklist
- [ ] Inventory of state-changing endpoints, tokens and device protocols
- [ ] Signatures cover method, path, body hash, timestamp and nonce
- [ ] Timestamp window enforced and NTP in place
- [ ] Nonce cache with TTL >= window
- [ ] Short token lifetimes; one-time `jti` tracking
- [ ] DPoP or mTLS-bound tokens for high-value clients
- [ ] `Idempotency-Key` required with unique constraint
- [ ] One-time links single-use and short-lived
- [ ] Tokens and signatures redacted from logs
- [ ] Rolling codes / challenge-response for physical systems
- [ ] Replay integration tests in CI
- [ ] Duplicate nonce/idempotency alerts live

## 11. References
- OWASP REST Security Cheat Sheet and Session Management Cheat Sheet
- RFC 9449 (OAuth 2.0 Demonstrating Proof of Possession — DPoP)
- RFC 8705 (OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens)
- RFC 7519 (JSON Web Token — `exp`, `jti` claims)
- IETF draft "The Idempotency-Key HTTP Header Field"
- NIST SP 800-63B — replay resistance requirements for authenticators
