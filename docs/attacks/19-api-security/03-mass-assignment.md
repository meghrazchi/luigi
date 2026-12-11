# Mass assignment

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Excessive data exposure](../19-api-security/04-excessive-data-exposure.md), [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Prototype pollution](../08-web-application/23-prototype-pollution.md), [HTTP parameter pollution](../08-web-application/31-http-parameter-pollution.md), [Business logic abuse and price manipulation](../29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md)
> **Standards:** CWE-915 / MITRE ATT&CK T1190 / OWASP API Security Top 10 2023 API3 Broken Object Property Level Authorization

## 1. Summary

Mass assignment (also called auto-binding or over-posting) occurs when an API binds every field in a request body directly onto an internal model, so a caller can set properties the client never exposes, such as `role`, `isAdmin`, `balance`, `tenantId` or `emailVerified`. It turns an ordinary update endpoint into a privilege-escalation or fraud primitive. The control that matters most is binding requests to dedicated input DTOs (or explicit allowlists) that contain only the fields the caller is permitted to change.

## 2. How the attack works

Modern frameworks make it convenient to deserialize JSON straight into ORM entities (`User.update(req.body)`, `@RequestBody User user`, Rails `update(params[:user])`). The client form shows only `name` and `email`, but the model also has sensitive properties. If the binder accepts any property that matches a field name, the server writes whatever extra properties the caller includes.

In depth:
- **Privilege fields.** Adding `role`, `is_admin`, `permissions` or `account_type` to a profile-update request upgrades the caller.
- **State and workflow fields.** Fields like `status`, `approved`, `email_verified`, `kyc_passed` or `paid` let the caller skip business steps.
- **Financial and ownership fields.** `price`, `discount`, `balance`, `owner_id` or `tenant_id` enable fraud or move objects between accounts (overlapping with BOLA).
- **Nested binding.** Nested objects (`profile.account.plan`) or association attributes (`*_attributes` in Rails) can reach related models.
- **Discovery.** Hidden property names leak through API responses (see excessive data exposure), API docs, client code or error messages, which is why mass assignment and over-exposure often appear together.

A well-known example is the 2012 GitHub incident in which a Rails mass-assignment flaw allowed a public key to be added to an organization the user did not belong to, which led Rails to adopt strong parameters by default.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker learns internal property names"] --> B["Adds extra fields to update request"]
    B --> C["Framework auto-binds body to entity"]
    C --> D["Sensitive property overwritten"]
    D --> E["Privilege escalation, fraud or workflow bypass"]
    R["Minimal response DTOs hide internal fields"] -.blocks.-> A
    S["Strict schema rejects unknown properties"] -.blocks.-> B
    I["Input DTO or field allowlist"] -.blocks.-> C
    P["Property-level authorization for sensitive fields"] -.blocks.-> D
    B --> D1["Schema violation logs for unknown fields"]
    D --> D2["Audit alert on role or status change"]
```

## 4. Threat model

- **Preconditions:** a create or update endpoint binds request data to a model without an allowlist; the model contains sensitive properties; the attacker can guess or observe the property names.
- **Assets at risk / impact:** authorization state (roles, permissions), business integrity (prices, balances, approvals), tenant and ownership boundaries, account verification flags.
- **Affected environments:** Rails, Django REST Framework serializers with `fields = "__all__"`, Laravel models without `$fillable`, Spring and ASP.NET binding to entities, Node/Express with `Object.assign` or ORM `update(req.body)`, GraphQL input types that mirror entities.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Dedicated input DTOs per operation, never bind to entities | Prevent | P1 |
| Code | Framework allowlists (strong parameters, `$fillable`, explicit serializer fields) | Prevent | P1 |
| API contract | JSON Schema or OpenAPI with `additionalProperties: false`, validated at runtime | Prevent | P1 |
| Code | Property-level authorization for role, status and financial fields | Prevent | P2 |
| SDLC | SAST rules for entity binding and `__all__` serializers | Prevent | P2 |
| Monitoring | Logs of rejected unknown properties; audit of sensitive-field changes | Detect | P2 |
| Response | Revert changed fields from audit history | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List all create and update operations (POST, PUT, PATCH, GraphQL mutations) and the type each binds to.
- Flag operations that bind directly to persistence entities or use catch-all patterns: `@RequestBody <Entity>`, `[FromBody] <Entity>`, `Model.update(req.body)`, `Object.assign(entity, body)`, DRF `fields = "__all__"`, Laravel `$guarded = []`, Rails `permit!`.
- For each entity, list sensitive properties (privilege, state, money, ownership, tenancy, verification).
- Check whether OpenAPI request schemas set `additionalProperties: false` and whether the runtime validates against them.

### Phase 2 — Implement

1. **Bind to purpose-built input types.** Define one DTO per operation with only the caller-editable fields, then map explicitly to the entity.

```java
public record UpdateProfileRequest(
    @Size(max = 100) String displayName,
    @Email String email) {}

@PatchMapping("/me")
public ProfileDto update(@Valid @RequestBody UpdateProfileRequest req,
                         @AuthenticationPrincipal Caller caller) {
    User u = users.require(caller.userId());
    if (req.displayName() != null) u.setDisplayName(req.displayName());
    if (req.email() != null) u.requestEmailChange(req.email()); // re-verify
    return ProfileDto.from(users.save(u));
}
```

2. **Reject unknown properties** rather than silently ignoring them, so probing is visible and contracts stay strict.

```python
from pydantic import BaseModel, ConfigDict, EmailStr, Field

class UpdateProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")   # unknown fields -> 422
    display_name: str | None = Field(default=None, max_length=100)
    email: EmailStr | None = None
```

For Jackson, enable `DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES` on the mapper used for request bodies.

3. **Use framework allowlists where DTOs are not used.** Rails: `params.require(:user).permit(:name, :email)`; Laravel: declare `protected $fillable = ['name', 'email'];`; DRF: list `fields` explicitly and mark sensitive ones `read_only_fields`.
4. **Enforce the contract at the edge.** Validate request bodies against the OpenAPI schema with `additionalProperties: false` in the gateway or validation middleware.

```yaml
UpdateProfileRequest:
  type: object
  additionalProperties: false
  properties:
    displayName: { type: string, maxLength: 100 }
    email: { type: string, format: email }
```

5. **Authorize sensitive properties separately.** Role, status, price and ownership changes go through dedicated, privileged operations with their own authorization and audit, never through a generic update.
6. **Never accept tenant or owner IDs from the body**; derive them from the authenticated principal.

### Phase 3 — Roll out

- **Pilot:** convert the highest-risk entities (users, accounts, orders, payments) to DTOs and strict schemas first.
- **Broad:** enable unknown-property rejection globally in log-only mode, review which clients send extra fields, then switch to rejecting.
- **Enforce:** add SAST rules that fail CI on entity binding and catch-all allowlists.
- **Compatibility risks:** older clients that send extra, harmless fields will start receiving 400/422 errors. **Rollback:** keep the reject setting per route behind configuration and version the API if a client cannot be updated.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory of binding patterns and sensitive fields | AppSec / developers | S |
| DTO refactor for create and update operations | Application developers | L |
| Strict schemas and edge validation | API platform team | M |
| SAST rules for unsafe binding | AppSec / DevOps | S |
| Sensitive-field audit alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** for each update operation, send a body containing sensitive fields and assert they are rejected (422/400) and unchanged in storage.

```javascript
test("profile update cannot set role", async () => {
  const res = await request(app).patch("/api/me")
    .set("Authorization", `Bearer ${userToken}`)
    .send({ displayName: "A", role: "admin" });
  expect(res.status).toBe(422);
  const me = await db.users.findById(userId);
  expect(me.role).toBe("user");
});
```

- **Contract tests:** generate requests from the OpenAPI schema with an extra property and confirm the gateway rejects them.
- **SAST:** CodeQL or Semgrep rules flag `permit!`, `fields = "__all__"`, `$guarded = []` and entity-typed request bodies; CI fails a test branch that adds one.
- **Authorized testing:** an in-scope API test adds known internal property names to update requests in staging and confirms no change.

## 8. Detection and monitoring

**Log sources:** validation-failure logs (rejected unknown properties), application audit logs for sensitive-field changes, gateway logs.

**Key signals:**
- Requests rejected for unknown properties whose names match sensitive fields (`role`, `isAdmin`, `tenantId`, `price`, `status`).
- Changes to privilege, verification or financial fields made through generic update endpoints rather than the dedicated privileged operations.
- Self-service users whose role changed without an admin actor in the audit trail.

```kql
// Placeholder table: AppValidationLogs
AppValidationLogs
| where TimeGenerated > ago(24h) and Reason == "unknown_property"
| where PropertyName in~ ("role","isAdmin","is_admin","tenantId","owner_id","price","balance","status","emailVerified")
| summarize Attempts = count(), Props = make_set(PropertyName) by CallerId, Route
| where Attempts >= 2
```

**Expected false positives:** outdated clients sending deprecated fields, and integration partners using a newer schema version; review by client ID.

## 9. Incident response playbook

1. **Triage:** identify the endpoint and which sensitive fields were successfully written, using audit history or database change logs.
2. **Contain:** deploy strict schema validation or an emergency allowlist on the route; suspend accounts that self-escalated and revoke their sessions.
3. **Scope:** list all records where sensitive fields changed through the vulnerable route during the exposure window.
4. **Eradicate:** convert the route to an input DTO, add a regression test, and scan for the same binding pattern elsewhere.
5. **Recover:** revert altered fields from audit history, reverse fraudulent transactions, and re-run verification for accounts whose verification flags were set illegitimately.
6. **Lessons learned:** add the pattern to SAST rules and make unknown-property rejection the global default.

## 10. Implementation checklist

- [ ] All create and update operations bind to operation-specific input DTOs
- [ ] No entity types used directly as request bodies
- [ ] Unknown properties rejected (`extra="forbid"`, `FAIL_ON_UNKNOWN_PROPERTIES`)
- [ ] Framework allowlists set (`permit`, `$fillable`, explicit serializer fields)
- [ ] OpenAPI request schemas use `additionalProperties: false` and are enforced at runtime
- [ ] Role, status, price and ownership changes only via dedicated privileged operations
- [ ] Tenant and owner IDs derived from the principal, never the body
- [ ] SAST rules block unsafe binding patterns in CI
- [ ] Unit tests assert sensitive fields cannot be set by regular users
- [ ] Alerts on unknown-property probes for sensitive field names
- [ ] Audit trail on sensitive-field changes supports rollback

## 11. References

- OWASP API Security Top 10 2023 — API3 Broken Object Property Level Authorization
- OWASP Mass Assignment Cheat Sheet
- OWASP Input Validation Cheat Sheet
- MITRE CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes
- Ruby on Rails Guides — Action Controller Overview, Strong Parameters
- Laravel documentation — Eloquent mass assignment
- OpenAPI Specification 3.1 and JSON Schema — additionalProperties
