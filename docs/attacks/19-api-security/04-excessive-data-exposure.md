# Excessive data exposure

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Mass assignment](../19-api-security/03-mass-assignment.md), [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md), [Web scraping and data harvesting](../30-privacy-data/01-web-scraping-and-data-harvesting.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-213 / CWE-200 / OWASP API Security Top 10 2023 API3 Broken Object Property Level Authorization

## 1. Summary

Excessive data exposure happens when an API returns more data than the caller needs or is entitled to see, typically by serializing whole database objects and relying on the client to hide sensitive fields. Anyone who reads the raw response (browser developer tools, a proxy, a script) sees password hashes, internal flags, other users' contact details or tokens. The control that matters most is server-side response shaping: explicit, per-audience response DTOs or serializers that include only allowlisted fields.

## 2. How the attack works

A mobile or single-page client asks for "the user profile" and displays three fields. The API, built for convenience, returns the full `User` record with 40 fields, and the client filters on display. Nothing is hidden from a caller who reads the HTTP response itself.

In depth:
- **Generic serializers.** `return user` / `res.json(user)` / `to_json` with no field list emits every column, including ones added to the model later (the exposure grows silently over time).
- **Embedded relations.** An order response embeds the full customer, which embeds addresses, phone numbers and internal risk scores.
- **Other users' data in shared views.** A comment or chat API returns each author's full profile, including email and phone, so any participant can harvest other users' PII.
- **Secrets in responses.** Password hashes, MFA secrets, reset tokens, API keys or internal IDs used for authorization leak and enable follow-on attacks.
- **GraphQL and filter APIs.** Over-broad types let callers select sensitive fields that the UI never asks for; `?fields=` or `?expand=` parameters can reach unintended relations.
- **Why it matters.** It is high-volume and quiet: data leaves through normal, successful 200 responses, often at scraping scale, and many large scraping incidents of social and dating platforms relied on APIs returning fields the apps never displayed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Caller requests a resource"] --> B["API serializes full model"]
    B --> C["Response contains sensitive and internal fields"]
    C --> D["Caller reads raw response, not the UI"]
    D --> E["PII, secrets or internal data harvested at scale"]
    S["Per-audience response DTOs and allowlisted fields"] -.blocks.-> B
    F["Field-level authorization for sensitive attributes"] -.blocks.-> C
    G["Gateway response schema validation"] -.blocks.-> C
    R["Rate limits and anti-scraping"] -.blocks.-> E
    C --> D1["DLP scan of responses for secrets and PII"]
    E --> D2["High-volume read anomaly per caller"]
```

## 4. Threat model

- **Preconditions:** the API serializes models without an explicit field list or exposes caller-selectable fields; the client filters data for display; the attacker can read raw responses with any valid or anonymous session.
- **Assets at risk / impact:** PII of the caller and of other users, credentials and secrets (hashes, tokens, keys), internal business data (scores, margins, flags), and identifiers that enable BOLA or mass assignment.
- **Affected environments:** REST and GraphQL APIs behind mobile and SPA clients, ORMs with default serialization (Django, Rails, Sequelize, Hibernate with Jackson), public APIs with `expand`/`fields` parameters, search and listing endpoints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Response DTOs or serializers with explicit field allowlists per audience | Prevent | P1 |
| Code | Never serialize persistence entities directly | Prevent | P1 |
| Code | Field-level authorization for sensitive properties | Prevent | P1 |
| Data | Secrets (hashes, MFA seeds, tokens) excluded at the model layer | Prevent | P1 |
| API contract | Response schemas with `additionalProperties: false`, contract tests | Prevent | P2 |
| Edge | Gateway response validation or DLP masking for PII and secret patterns | Detect/Prevent | P3 |
| Edge | Rate limiting and anti-scraping on list and search endpoints | Prevent | P2 |
| Monitoring | Alerts on response-size and record-volume anomalies | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Capture real responses for each operation (from staging traffic or contract tests) and diff the returned fields against the fields the clients actually use.
- Search code for direct entity serialization: `res.json(model)`, `return entity` in controllers, DRF `fields = "__all__"`, Rails `render json: @user` without `only:`, Jackson-serialized JPA entities.
- Tag sensitive attributes in the data model (PII, credentials, internal scores) and check which responses include them.
- List `fields`, `expand`, `include` and GraphQL selections that reach sensitive types.

### Phase 2 — Implement

1. **Shape every response explicitly.** Map to a response DTO per audience (self, other user, admin).

```typescript
type PublicAuthor = { id: string; displayName: string; avatarUrl?: string };

function toPublicAuthor(u: UserEntity): PublicAuthor {
  return { id: u.publicId, displayName: u.displayName, avatarUrl: u.avatarUrl };
}

app.get("/api/posts/:id/comments", async (req, res) => {
  const comments = await repo.commentsFor(req.params.id, req.caller);
  res.json(comments.map(c => ({
    id: c.id, body: c.body, createdAt: c.createdAt,
    author: toPublicAuthor(c.author),      // no email, phone or flags
  })));
});
```

2. **Exclude secrets at the model layer** so they cannot be serialized by accident (for example Jackson `@JsonIgnore` or `@JsonProperty(access = WRITE_ONLY)`, Sequelize `defaultScope` with `attributes: { exclude: [...] }`, Django serializer `extra_kwargs = {"password": {"write_only": True}}`).

```java
public class UserEntity {
    @JsonIgnore private String passwordHash;
    @JsonIgnore private String totpSecret;
    @JsonIgnore private Integer riskScore;
    // still: controllers return DTOs, not this entity
}
```

3. **Apply field-level authorization** for sensitive attributes: a user sees their own email, others see only a display name; admins see more through a separate endpoint.
4. **Restrict `fields`/`expand` parameters** to an allowlist per audience; in GraphQL, put authorization on sensitive fields with resolver-level checks or schema directives.
5. **Define response schemas** with `additionalProperties: false` and run contract tests that fail when a response contains undeclared fields.
6. **Paginate and cap** list and search endpoints (maximum page size, no unbounded exports) and rate-limit them per caller.
7. **Optionally mask at the edge**: configure the gateway or WAF to detect and redact patterns such as card numbers or hash formats in responses as a backstop.

### Phase 3 — Roll out

- **Pilot:** start with user, account and comment/message resources, which most often leak PII about other users.
- **Broad:** introduce DTOs for all resources; add contract tests generated from OpenAPI response schemas.
- **Enforce:** fail CI when a response includes undeclared fields or a controller returns an entity type.
- **Compatibility risks:** clients relying on fields that disappear will break; coordinate removals with client teams and version the API. **Rollback:** keep the previous serializer behind a version header for a defined deprecation window.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Field usage analysis per client | API owners / client teams | M |
| Response DTOs and model-level exclusions | Application developers | L |
| Field-level authorization | Application developers / AppSec | M |
| Response contract tests | QA / DevOps | M |
| Gateway DLP and rate limits | API platform team | S |
| Volume anomaly detection | SOC / detection engineering | S |

## 7. Verification and testing

- **Contract tests:** validate every response in the integration suite against its schema with undeclared properties forbidden.

```python
from jsonschema import Draft202012Validator

def test_comment_author_has_no_pii(client, user_token, schemas):
    r = client.get("/api/posts/1/comments", headers=auth(user_token))
    validator = Draft202012Validator(schemas["CommentList"])
    validator.validate(r.json())          # additionalProperties: false
    for c in r.json():
        assert "email" not in c["author"]
        assert "phone" not in c["author"]
```

- **Secret scanning on responses:** run a test that asserts no response contains password-hash or token patterns (for example strings beginning `$2b$` or `$argon2`).
- **Static checks:** SAST or lint rules flag controllers that return entity types or serializers with `__all__`.
- **Authorized review:** an in-scope API assessment compares raw responses with UI-displayed fields in staging.

## 8. Detection and monitoring

**Log sources:** gateway logs with response sizes and record counts, application logs, DLP or API security platform alerts on response content.

**Key signals:**
- Per-caller spikes in records returned, response bytes, or pagination depth on list and search endpoints.
- Sequential pagination through an entire collection in a short window.
- DLP hits for secret or PII patterns in API responses.

```spl
index=api_gateway method=GET status=200 uri_path IN ("/api/users*","/api/search*","/api/*/comments")
| bin _time span=10m
| stats sum(response_bytes) AS bytes sum(record_count) AS records dc(uri_query) AS pages BY _time, caller_id
| where records > 5000 OR pages > 200
```

**Expected false positives:** data-sync clients, partner integrations with bulk entitlements, and internal analytics jobs; allowlist known service principals.

## 9. Incident response playbook

1. **Triage:** determine which fields leaked, from which endpoints, since when, and to which callers (gateway logs, response sampling).
2. **Contain:** hotfix the serializer or add gateway response filtering; throttle or block harvesting accounts and tokens.
3. **Scope:** estimate affected users and fields from request logs (records returned per caller during the exposure window).
4. **Eradicate:** introduce response DTOs for the endpoint and siblings; add contract tests.
5. **Recover:** rotate any secrets or tokens that were exposed, force password resets if hashes leaked, and handle regulatory notification for exposed PII.
6. **Lessons learned:** make "no entity serialization" a CI rule and add the leaked fields to the sensitive-attribute register.

## 10. Implementation checklist

- [ ] Every operation returns an explicit response DTO or allowlisted serializer
- [ ] No persistence entities serialized directly
- [ ] Password hashes, MFA secrets and tokens excluded at the model layer
- [ ] Different response shapes for self, other users and admins
- [ ] Field-level authorization on sensitive attributes, including GraphQL fields
- [ ] `fields`/`expand` parameters limited to allowlists
- [ ] Response schemas forbid undeclared properties and are contract-tested in CI
- [ ] Page size caps and per-caller rate limits on list and search endpoints
- [ ] Alerts on record-volume and pagination anomalies
- [ ] Incident playbook covers secret rotation and PII notification

## 11. References

- OWASP API Security Top 10 2023 — API3 Broken Object Property Level Authorization
- OWASP API Security Top 10 2019 — API3 Excessive Data Exposure
- OWASP REST Security Cheat Sheet
- MITRE CWE-213: Exposure of Sensitive Information Due to Incompatible Policies
- MITRE CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
- OpenAPI Specification 3.1 — Response objects and schemas
- NIST SP 800-122 — Guide to Protecting the Confidentiality of Personally Identifiable Information
