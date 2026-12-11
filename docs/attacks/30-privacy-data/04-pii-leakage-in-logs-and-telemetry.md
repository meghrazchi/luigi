# PII leakage in logs and telemetry

> **Category:** Privacy & data protection · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [Excessive data retention](../30-privacy-data/06-excessive-data-retention.md), [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md)
> **Standards:** CWE-532 / CWE-359 / CWE-209 / OWASP Top 10 2021 A09 Security Logging and Monitoring Failures

## 1. Summary

PII leakage in logs and telemetry happens when applications, proxies, crash reporters and observability tools record personal data, credentials or tokens (emails, card numbers, passwords, session tokens, request bodies, location) into logs, traces, metrics labels or error reports. Those stores are widely accessible, copied to third-party SaaS, kept for long periods and rarely protected like production databases, so they become a shadow copy of sensitive data. The control that matters most is structured logging with redaction at the source: log allowlisted fields only, never raw request bodies or headers, and enforce masking in a shared logging library and in the collection pipeline. Access control and short retention on log stores limit what remains.

## 2. How the attack works

This is usually a design flaw rather than an active attack: sensitive data flows into telemetry by default, then anyone with log access (or anyone who compromises the log platform or a vendor) can read it.

In depth:
- **Request and response dumping.** Debug or "log everything" middleware records full HTTP bodies and headers, capturing passwords at login, `Authorization` bearer tokens, cookies and payment fields.
- **Exception messages.** Errors include the SQL statement with values, the object that failed validation, or the full user record; stack traces in error trackers capture local variables.
- **URLs and query strings.** Tokens, emails and search terms in query strings end up in web server access logs, CDN logs, proxy logs and browser history.
- **Observability metadata.** Personal values used as metric labels, span attributes or log fields (user email as a trace attribute) propagate to every backend.
- **Client telemetry.** Mobile and web crash reporters, analytics SDKs and session replay can capture screens and typed input.
- **LLM and support tooling.** Prompts and chat transcripts logged for debugging contain whatever users pasted.
- **Downstream copies.** Logs are shipped to SIEMs, data lakes, vendor support tickets and developer laptops, multiplying exposure.

Real-world context: several large providers have disclosed that user passwords were written in plaintext to internal logs, and attackers who breach logging or observability platforms target them precisely because they hold tokens and secrets.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User submits personal data or credentials"] --> B["App or proxy logs raw request or error"]
    B --> C["Log shipper forwards to central store and SaaS"]
    C --> D["Broad staff and vendor access, long retention"]
    D --> E["Insider, compromised account or vendor breach reads data"]
    S["Structured logging with field allowlist"] -.blocks.-> B
    R["Redaction library and pipeline masking"] -.blocks.-> C
    AC["Role-based access to log indexes"] -.blocks.-> D
    RT["Short retention for raw logs"] -.blocks.-> D
    T["Secrets and PII scanners on log streams"] -.blocks.-> C
    C --> D1["PII pattern detection alerts"]
    D --> D2["Log store access audit"]
```

## 4. Threat model

- **Preconditions:** logging of request bodies, headers or whole objects; no shared redaction; log stores with broad read access; logs exported to third parties; long or unlimited retention.
- **Assets at risk / impact:** credentials and session tokens (enabling account takeover), payment data (PCI DSS scope expansion), personal and special-category data; breach notification duties; compliance failures (PCI DSS Requirement 3 prohibits storing sensitive authentication data after authorization).
- **Affected environments:** application logs, web server, load balancer and CDN access logs, API gateways, APM and tracing (OpenTelemetry), error trackers, mobile crash reporting, SIEM and data lakes, CI/CD build logs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Structured logging with allowlisted fields | Prevent | P1 |
| Code | Shared redaction library and sensitive-type wrappers | Prevent | P1 |
| Code | No secrets or personal data in URLs | Prevent | P1 |
| Pipeline | Masking processors in the collector or shipper | Prevent | P1 |
| Telemetry | Error tracker and APM data scrubbing enabled | Prevent | P1 |
| Platform | Role-based access and index separation | Prevent | P2 |
| Platform | Retention limits by log class | Prevent | P2 |
| SDLC | Static rules flagging logging of sensitive variables | Prevent | P2 |
| Monitoring | PII and secret pattern scanning on log streams | Detect | P2 |
| Response | Purge procedure for contaminated indexes | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory log producers and sinks: apps, proxies, CDN, APM, error trackers, SIEM, data lake, vendor exports.
- Sample recent logs and scan them for emails, card numbers (Luhn-valid 13–19 digit strings), national IDs, JWTs, `Authorization` headers, `password=` fields and API key formats.
- Grep code for risky patterns: logging `request.body`, `req.headers`, whole user objects, `toString()` of entities, `printStackTrace` with values.
- Review who can read each log index and how long it is retained.

### Phase 2 — Implement

1. **Structured logging with allowlisted fields.** Log events with explicit keys (request ID, route, status, latency, user pseudonym); never log full bodies or header maps.
2. **Redaction filter in the logging library.**

```python
import logging, re

PATTERNS = [
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "[EMAIL]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[PAN]"),
    (re.compile(r"(?i)bearer\s+[\w.-]+"), "Bearer [TOKEN]"),
]

class RedactFilter(logging.Filter):
    def filter(self, record):
        msg = record.getMessage()
        for rx, repl in PATTERNS:
            msg = rx.sub(repl, msg)
        record.msg, record.args = msg, ()
        return True
```

3. **Sensitive types.** Wrap secrets in types whose string form is masked (for example Pydantic `SecretStr`, or a Java class overriding `toString()`), and annotate entity fields to exclude them from logging.
4. **Pipeline masking.** Add a processor in the collector so that anything missed in code is masked before storage.

```yaml
# OpenTelemetry Collector (contrib) excerpt
processors:
  attributes/scrub:
    actions:
      - key: http.request.header.authorization
        action: delete
      - key: user.email
        action: hash
  redaction:
    allow_all_keys: true
    blocked_values:
      - "[0-9]{13,19}"
```

5. **Scrub error and APM tools.** Enable server-side data scrubbing in the error tracker, disable sending default personal data, and configure SDK `before_send` hooks to drop request bodies and cookies.
6. **Keep secrets out of URLs.** Move tokens to headers or bodies; strip query strings from access logs where they may carry personal data.
7. **Access and retention.** Separate security, application and debug indexes; restrict debug logs to on-call engineers; set retention per class (for example 30 days raw application logs, longer only for security audit logs that are already scrubbed).
8. **Static analysis.** Add Semgrep or CodeQL rules that flag logging calls receiving password, token or request-body variables (CodeQL has `py/clear-text-logging-sensitive-data` and `java/sensitive-log`).

### Phase 3 — Roll out

- **Pilot:** ship the shared logging library and collector processors for one service; compare log usefulness before and after.
- **Broad:** require the library for all services; enable pipeline masking globally.
- **Enforce:** SAST rules blocking; log scanning alerts routed to service owners with SLAs.
- **Compatibility risks:** over-masking hides data needed for debugging (use pseudonymous user IDs and request IDs instead); regex redaction costs CPU at high volume. **Rollback:** processors can be switched to log-only counting while tuned.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Shared logging and redaction library | Platform engineering | M |
| Collector and shipper masking | Observability team | S |
| Service migration to structured logging | Application developers | L |
| Error tracker and APM scrubbing | Observability team | S |
| Log access and retention policy | Security and privacy office | S |
| SAST rules for sensitive logging | AppSec | S |

## 7. Verification and testing

- **Unit tests:** feed a log call with an email, card number and bearer token and assert the emitted record is masked.
- **Integration test:** run a login and checkout flow in staging and scan resulting logs for known test values; the job fails on any match.
- **Pipeline check:** send a synthetic event containing test PII through the collector and confirm it arrives masked.
- **Access review:** list roles with read access to each log index and confirm they match policy.

```python
def test_redaction(caplog):
    log = logging.getLogger("t"); log.addFilter(RedactFilter())
    log.warning("user a@b.com paid with 4111 1111 1111 1111")
    assert "a@b.com" not in caplog.text and "4111" not in caplog.text
```

## 8. Detection and monitoring

**Log sources:** the log platform itself (scheduled searches), collector metrics on masked fields, log store access audit logs, DLP on exports.

**Key signals:**
- Pattern matches for card numbers, emails, JWTs or `password` fields in newly ingested logs.
- New service emitting request bodies.
- Bulk export or unusual search volume on application log indexes by a single user.

```spl
index=app_logs earliest=-1h
| regex _raw="(?i)(password=|authorization:\s*bearer|eyJ[A-Za-z0-9_-]{10,}\.)"
| stats count BY service, host
| where count > 0
```

**Expected false positives:** test data in non-production logs, already-masked placeholders matching loose patterns, numeric IDs that resemble card numbers.

## 9. Incident response playbook

1. **Triage:** identify the service, field and time window that logged sensitive data; classify the data (credentials, payment, special category).
2. **Contain:** deploy a hotfix or collector rule to stop further logging; restrict access to affected indexes.
3. **Scope:** list every sink and copy (SIEM, data lake, vendor, backups) and who accessed the data during the window.
4. **Eradicate:** delete or rewrite affected records in each store following vendor procedures; purge from backups where feasible.
5. **Recover:** force password resets or token revocation if credentials were logged; assess breach notification with legal.
6. **Lessons learned:** add a regression test and SAST rule for the pattern; extend scanning patterns.

## 10. Implementation checklist

- [ ] Inventory of log producers, sinks and third-party log destinations
- [ ] Structured logging with allowlisted fields in all services
- [ ] Shared redaction library and masked secret types
- [ ] No tokens or personal data in URLs and query strings
- [ ] Collector pipeline masks headers, tokens and card-number patterns
- [ ] Error tracker and APM scrubbing enabled, bodies and cookies dropped
- [ ] Log index access limited by role, debug logs restricted
- [ ] Retention periods defined per log class
- [ ] SAST rules for clear-text logging of sensitive data
- [ ] Scheduled PII and secret pattern searches with alerting
- [ ] Unit and staging tests that fail when test PII reaches logs
- [ ] Purge and credential-rotation playbook for contaminated logs

## 11. References

- OWASP Logging Cheat Sheet
- OWASP Top 10 2021 — A09 Security Logging and Monitoring Failures
- MITRE CWE-532: Insertion of Sensitive Information into Log File
- MITRE CWE-209: Generation of Error Message Containing Sensitive Information
- NIST SP 800-92 — Guide to Computer Security Log Management
- NIST SP 800-122 — Guide to Protecting the Confidentiality of Personally Identifiable Information
- PCI DSS v4.0 Requirement 3 (protect stored account data) and Requirement 10 (logging)
- OpenTelemetry Collector documentation (attributes and redaction processors)
