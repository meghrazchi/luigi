# NoSQL injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [SQL injection](../08-web-application/01-sql-injection.md), [Prototype pollution](../08-web-application/23-prototype-pollution.md), [Mass assignment](../19-api-security/03-mass-assignment.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Serverless injection](../14-cloud-container/07-serverless-injection.md)
> **Standards:** CWE-943 / MITRE ATT&CK T1190 / OWASP Top 10 2021 A03 Injection

## 1. Summary

NoSQL injection happens when untrusted input changes the structure of a query sent to a document, key-value or other non-relational database, most often by smuggling query operators or server-side JavaScript into what should be a plain value. It can bypass authentication, leak records outside the intended filter, or exhaust the database. The control that matters most is enforcing the expected type of every value (a string must be a string, never an object) before it reaches the query, combined with disabling server-side JavaScript evaluation. Least-privilege database users limit the blast radius.

## 2. How the attack works

NoSQL databases rarely parse a query language from a string, so "no SQL means no injection" is a common misconception. Instead, queries are built from structured objects, and the injection point is the structure itself.

In depth:
- **Operator injection.** Web frameworks commonly turn request parameters and JSON bodies into nested objects. If a login handler passes the parsed `password` field straight into a MongoDB filter, a client can send an object containing a comparison operator (such as `$ne` or `$gt`) instead of a string, so the condition matches any value and authentication is bypassed.
- **Regex and pattern operators.** An injected `$regex` operator can match broad ranges of values and, combined with response differences, lets an attacker infer field contents character by character, similar to blind SQL injection.
- **Server-side JavaScript.** Operators such as `$where`, `$function` and `$accumulator`, and legacy `mapReduce`, evaluate JavaScript inside the database. Concatenating input into those expressions allows arbitrary query logic and denial of service.
- **String-built queries.** Some stores and drivers still accept query text: Cassandra CQL, Couchbase N1QL, Elasticsearch query strings and Redis commands built by concatenation are injectable in the same way as SQL.
- **Aggregation and update abuse.** Injected stages or update operators can modify fields the developer never intended to expose, overlapping with mass assignment.

It matters because document databases back many modern APIs, authentication bypass is often a single request, and the pattern hides in idiomatic code that looks safe to reviewers used to SQL.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends object where a string is expected"] --> B["Framework parses body into nested object"]
    B --> C["App passes object into query filter"]
    C --> D["Database interprets operators or JavaScript"]
    D --> E["Auth bypass or broad data match"]
    E --> F["Data exfiltration or DoS"]
    V["Schema validation and strict type checks"] -.blocks.-> B
    S["Filter sanitization such as sanitizeFilter"] -.blocks.-> C
    J["Server-side JavaScript disabled"] -.blocks.-> D
    L["Least-privilege DB user and result limits"] -.blocks.-> F
    B --> D1["Validation rejection logs"]
    D --> D2["Slow query and operator anomaly alerts"]
```

## 4. Threat model

- **Preconditions:** request data is deserialized into objects (JSON bodies, bracket-notation query strings); those objects reach query filters without type enforcement; or query text is built by concatenation; server-side JavaScript enabled for higher impact.
- **Assets at risk / impact:** authentication and authorization checks, confidentiality of collections, integrity of documents through injected update operators, database availability through expensive JavaScript or regex evaluation.
- **Affected environments:** Node.js with MongoDB driver or Mongoose, Python with PyMongo, PHP with MongoDB extension, Java with Spring Data MongoDB using raw JSON queries; CouchDB, Cassandra, Couchbase, Elasticsearch, Redis and DynamoDB where queries or expressions are built from strings.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Schema validation of request bodies with strict primitive types | Prevent | P1 |
| Code | Reject or strip keys starting with `$` or containing `.` in user input | Prevent | P1 |
| Code | Use typed query builders and parameterized CQL/N1QL; no string-built queries | Prevent | P1 |
| Code | Never pass input to `$where`, `$function`, `$accumulator` or `mapReduce` | Prevent | P1 |
| Database | `security.javascriptEnabled: false` | Prevent | P1 |
| Database | Authentication enabled, least-privilege role per app | Prevent | P1 |
| Database | Query timeouts (`maxTimeMS`) and result limits | Prevent | P2 |
| SDLC | SAST rules for NoSQL injection in CI | Prevent | P2 |
| Monitoring | Validation rejections, slow queries, operator use from app users | Detect | P2 |
| Response | Credential rotation and data-access review playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find every place request data reaches a query: `find(`, `findOne(`, `updateOne(`, `aggregate(`, `$where`, `mapReduce`, and Mongoose `Model.find(req.body...)` patterns.
- Check how the framework parses query strings (for example Express `query parser` setting and `qs` nested-object parsing) and JSON bodies.
- Search for string-built queries for Cassandra, Couchbase, Elasticsearch `query_string` and Redis `EVAL`.
- Review `mongod.conf` for `security.authorization` and `security.javascriptEnabled`, and list database users and roles (`db.getUsers()`).
- Run SAST (Semgrep NoSQL rules, CodeQL JavaScript query injection queries which include NoSQL sinks) for a baseline.

### Phase 2 — Implement

1. **Validate request shape and types** at the edge of every handler so that fields expected to be strings cannot arrive as objects.

```javascript
const { z } = require("zod");

const Login = z.object({
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(256),
}).strict();

app.post("/login", async (req, res) => {
  const parsed = Login.safeParse(req.body);
  if (!parsed.success) return res.status(400).end();
  const { username, password } = parsed.data;   // guaranteed strings
  const user = await users.findOne({ username }); // look up by name only
  if (!user || !(await verifyHash(password, user.passwordHash))) {
    return res.status(401).end();
  }
  // issue session ...
});
```

2. **Sanitize filters as a second layer.** In Mongoose 6 and later, enable `sanitizeFilter`, which wraps nested objects that look like operators in `$eq`; or use middleware such as `express-mongo-sanitize` to strip `$` and `.` keys.

```javascript
const mongoose = require("mongoose");
mongoose.set("sanitizeFilter", true);  // treat user objects as literal values
mongoose.set("strictQuery", true);     // ignore fields not in the schema
```

3. **Enforce types in Python.**

```python
def find_user(db, username):
    if not isinstance(username, str) or len(username) > 64:
        raise ValueError("invalid username")
    # Explicit $eq makes the value a literal even if code changes later
    return db.users.find_one({"username": {"$eq": username}})
```

4. **Disable server-side JavaScript** and turn on authentication in `mongod.conf`.

```yaml
security:
  authorization: enabled
  javascriptEnabled: false
```

5. **Least-privilege database users.** Give each application a user with `readWrite` (or `read`) on its own database only; no `dbAdmin`, `userAdmin` or cluster roles at runtime.

```javascript
db.getSiblingDB("app").createUser({
  user: "app_rw",
  pwd: passwordPrompt(),
  roles: [{ role: "readWrite", db: "app" }],
});
```

6. **Bound query cost.** Set `maxTimeMS` on queries and apply `limit()` to user-driven searches; avoid user-controlled `$regex`, or escape input and anchor the pattern.
7. **Use parameterized statements in other stores:** prepared statements with bound values in Cassandra drivers, named parameters in Couchbase N1QL, structured `term`/`match` queries instead of `query_string` in Elasticsearch, and expression attribute values in DynamoDB.
8. **SAST gate in CI** with NoSQL injection rules, failing on new findings.

### Phase 3 — Roll out

- **Pilot:** authentication, password reset and search endpoints first; enable schema validation in log-only mode to measure rejections.
- **Broad:** apply validation and `sanitizeFilter` across services; migrate database users to least-privilege roles.
- **Enforce:** `javascriptEnabled: false` cluster-wide after confirming no features use `$where` or `mapReduce`; SAST blocking.
- **Compatibility risks:** strict schemas break clients sending extra or loosely typed fields; disabling JavaScript breaks legacy `$where` or `mapReduce` code (migrate to the aggregation pipeline). **Rollback:** feature-flag strict validation per route; the `mongod.conf` change is a one-line revert with a rolling restart.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Schema validation on handlers | Application developers | M |
| Filter sanitization and query refactors | Application developers | M |
| `mongod.conf` hardening and roles | DBA / platform team | S |
| SAST rules in CI | AppSec / DevOps | S |
| Detection rules and dashboards | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** call each repository function with objects, arrays and keys starting with `$` where strings are expected; assert a validation error or no match, never a broader match.
- **Integration test for login:** assert that a request with a non-string password field returns 400 and does not authenticate.
- **Configuration check:**

```javascript
db.adminCommand({ getCmdLineOpts: 1 }).parsed.security
// expect: { authorization: "enabled", javascriptEnabled: false }
db.getSiblingDB("app").getUser("app_rw").roles   // only readWrite on app
```

- **SAST:** confirm the CI gate fails a test branch that passes `req.body` directly into a filter.
- **DAST:** authorized, in-scope API scan against staging with NoSQL injection checks enabled.

## 8. Detection and monitoring

**Log sources:** application validation logs, API gateway or WAF logs, MongoDB logs and profiler (slow operations), database audit logs where available (MongoDB Enterprise or Atlas auditing).

**Key signals:**
- Request bodies or query strings containing keys that start with `$` in fields expected to be scalar.
- Bursts of schema-validation rejections from one client.
- Login successes without a matching password verification event in application logs.
- Slow queries or high CPU from `$regex` or JavaScript operators issued by the application user.

```kql
// Placeholder table: AppRequestLogs_CL
AppRequestLogs_CL
| where RequestBody has_any ('"$ne"', '"$gt"', '"$regex"', '"$where"', '"$in"')
    or Url has_any ('[$ne]', '[$gt]', '[$regex]')
| summarize hits = count(), paths = make_set(Url, 10) by ClientIP, bin(TimeGenerated, 10m)
| where hits > 5
```

**Expected false positives:** internal admin tools or search APIs that legitimately accept filter operators, API clients with schema bugs, and authorized security scanners.

## 9. Incident response playbook

1. **Triage:** identify the endpoint and field, confirm whether the injected structure reached the database (application traces, profiler entries) and what it returned.
2. **Contain:** deploy strict validation or a gateway rule rejecting `$` keys on the affected route; disable the feature if needed; block offending clients.
3. **Scope:** review database logs and audit records for collections read and documents modified; for auth bypass, list sessions issued to affected accounts.
4. **Eradicate:** ship type validation and query fixes, add regression tests, and search for the same pattern in other services.
5. **Recover:** revoke sessions and tokens issued through the bypass, reset affected credentials, restore modified documents from backup, and meet notification obligations.
6. **Lessons learned:** add the pattern to SAST custom rules and code review checklists; confirm server-side JavaScript is disabled everywhere.

## 10. Implementation checklist

- [ ] All query call sites inventoried, including string-built queries for non-Mongo stores
- [ ] Schema validation with strict primitive types on every handler
- [ ] `$`-prefixed and dotted keys rejected or stripped from user input
- [ ] Mongoose `sanitizeFilter` and `strictQuery` enabled (or equivalent)
- [ ] No user input reaches `$where`, `$function`, `$accumulator` or `mapReduce`
- [ ] `security.javascriptEnabled: false` and `security.authorization: enabled`
- [ ] Least-privilege database role per application
- [ ] `maxTimeMS` and result limits on user-driven queries
- [ ] Parameterized statements for Cassandra, Couchbase and similar stores
- [ ] SAST NoSQL injection rules blocking in CI
- [ ] Alerts on operator keys in request bodies and validation spikes
- [ ] Incident playbook includes session revocation for auth bypass

## 11. References

- OWASP Web Security Testing Guide — Testing for NoSQL Injection
- OWASP Injection Prevention Cheat Sheet
- OWASP Top 10 2021 — A03 Injection
- MITRE CWE-943: Improper Neutralization of Special Elements in Data Query Logic
- MongoDB Security Checklist and `mongod` configuration file options (`security.javascriptEnabled`)
- Mongoose documentation — `sanitizeFilter` and `strictQuery` options
- NIST SP 800-53 Rev. 5 — SI-10 Information Input Validation
