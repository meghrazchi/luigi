# GraphQL abuse (introspection, batching, depth)

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md), [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [Excessive data exposure](../19-api-security/04-excessive-data-exposure.md), [Password brute force](../09-authentication-session/02-password-brute-force.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** CWE-770 / CWE-400 / CWE-307 / OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption and API8 Security Misconfiguration

## 1. Summary

GraphQL lets clients compose arbitrary queries against a typed schema through a single endpoint. That flexibility enables abuse that REST controls miss: introspection reveals the full schema including unused or internal fields, deeply nested or cyclic queries multiply back-end work, and aliases or batched operations pack thousands of operations (for example login or OTP attempts) into one HTTP request that per-request rate limits count as one. The controls that matter most are query cost and depth limits enforced before execution, operation-level rate limiting, and — for first-party clients — persisted (allowlisted) queries.

## 2. How the attack works

A GraphQL server parses and validates a query document, then calls resolvers for each requested field. Without limits, the client decides how much work the server does.

In depth:
- **Introspection.** The standard `__schema` and `__type` introspection fields return every type, field, argument and mutation. Left on in production, it hands an attacker a complete map, including deprecated, admin or debug fields the UI never uses. "Field suggestions" in error messages can leak field names even when introspection is disabled.
- **Depth and cyclic queries.** Relationships such as `user -> friends -> user -> friends` allow exponentially growing nested queries; a single small query can trigger millions of resolver calls or database lookups.
- **Breadth and pagination.** Requesting large `first:` values on several lists at multiple levels multiplies result size.
- **Alias-based batching.** Aliases allow the same field to be requested many times in one operation with different arguments, so one request can contain hundreds of login, OTP-verify or coupon-check attempts, bypassing rate limits that count HTTP requests.
- **Array batching.** Many servers accept a JSON array of operations per HTTP request, with the same effect.
- **Fragment and directive abuse.** Circular fragments or repeated directives can stress the parser and validator itself.
- **Authorization gaps.** Because one endpoint serves everything, authorization is often applied on top-level queries but not on nested resolvers or the `node(id:)` interface, leading to BOLA and excessive exposure through graph traversal.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends introspection query"] --> B["Full schema mapped incl. hidden fields"]
    B --> C["Crafts deep, wide or aliased operation"]
    C --> D["Server executes without cost checks"]
    D --> E["Resolver explosion or many auth attempts in one request"]
    E --> F["DoS, brute force or data over-exposure"]
    I["Introspection and suggestions disabled in production"] -.blocks.-> B
    Q["Persisted query allowlist"] -.blocks.-> C
    L["Depth, complexity, alias and batch limits"] -.blocks.-> D
    R["Per-operation rate limiting on sensitive mutations"] -.blocks.-> E
    Z["Field-level authorization in resolvers"] -.blocks.-> F
    D --> D1["Rejected cost or depth events"]
    E --> D2["High alias count per request alerts"]
```

## 4. Threat model

- **Preconditions:** a GraphQL endpoint is reachable; introspection or suggestions are enabled, or the schema is otherwise known from client code; no query cost, depth, alias or batch limits are enforced; rate limiting counts HTTP requests rather than operations.
- **Assets at risk / impact:** availability of the GraphQL service and its data sources, credential and OTP brute-force resistance, confidentiality of fields reachable by traversal, and disclosure of internal or deprecated functionality.
- **Affected environments:** Apollo Server, GraphQL Yoga/Envelop, graphql-java, Hot Chocolate (.NET), Graphene/Strawberry (Python), gqlgen (Go), Hasura and PostGraphile, and GraphQL gateways or federation routers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Server | Query depth limit | Prevent | P1 |
| Server | Query cost or complexity analysis with a maximum per operation | Prevent | P1 |
| Server | Limits on aliases, root fields, directives and tokens | Prevent | P1 |
| Server | Disable or cap array batching | Prevent | P1 |
| Server | Persisted queries or operation allowlist for first-party clients | Prevent | P1 |
| Server | Introspection and field suggestions disabled in production | Prevent | P2 |
| Code | Authorization in every resolver, including `node` interfaces | Prevent | P1 |
| Code | Maximum `first`/`last` pagination arguments | Prevent | P2 |
| Gateway | Rate limiting by operation and by cost, not only HTTP requests | Prevent | P2 |
| Monitoring | Logs and alerts on rejected operations and cost outliers | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every GraphQL endpoint (including gateways, subgraphs, staging hosts and GraphiQL/playground IDEs exposed to the internet).
- Check whether introspection, field suggestions and IDEs are enabled in production.
- Determine whether the server accepts array-batched requests and what limits exist on depth, cost, aliases and pagination arguments.
- Identify sensitive mutations (login, OTP verification, password reset, coupon redemption, payment) and how they are rate-limited.
- Review resolvers for authorization: top-level only, or every field and the `node` interface.

### Phase 2 — Implement

1. **Disable introspection and suggestions in production** (Apollo Server: `introspection: false`; most other servers have an equivalent setting or plugin) and remove public IDEs.
2. **Enforce depth and cost limits before execution.** Example with Apollo Server and validation rules:

```javascript
import { ApolloServer } from "@apollo/server";
import depthLimit from "graphql-depth-limit";
import { createComplexityLimitRule } from "graphql-validation-complexity";

const server = new ApolloServer({
  typeDefs, resolvers,
  introspection: process.env.NODE_ENV !== "production",
  allowBatchedHttpRequests: false,          // reject array batching
  validationRules: [
    depthLimit(8),
    createComplexityLimitRule(1500),         // reject costly operations
  ],
});
```

3. **Limit aliases, root fields and directives.** Use plugins such as GraphQL Armor (for Apollo and Yoga/Envelop) to cap alias count, directive count, token count and depth, and to block field suggestions.

```javascript
import { ApolloArmor } from "@escape.tech/graphql-armor";

const armor = new ApolloArmor({
  maxAliases: { n: 15 },
  maxDepth: { n: 8 },
  maxDirectives: { n: 20 },
  maxTokens: { n: 1000 },
  blockFieldSuggestion: { enabled: true },
  costLimit: { maxCost: 5000 },
});
const server = new ApolloServer({ typeDefs, resolvers, ...armor.protect() });
```

4. **Use persisted queries for first-party clients.** Register the client's operations at build time and have the server or router accept only known operation IDs (for example Apollo persisted query manifests or GraphQL Yoga's persisted operations plugin). Arbitrary queries are then rejected outright.
5. **Cap pagination arguments** in the schema and resolvers (`first`/`last` maximum, default page size), and use DataLoader-style batching to avoid N+1 database fan-out.
6. **Authorize in resolvers.** Apply authorization at the field or type level (schema directives, resolver middleware such as graphql-shield, or framework policies), including `node(id:)` and nested lists.
7. **Rate-limit by operation.** Count each aliased or batched occurrence of sensitive mutations (login, verifyOtp) against per-account and per-IP limits inside the resolver, not only at the HTTP layer.
8. **Set execution timeouts** and maximum response sizes.

### Phase 3 — Roll out

- **Pilot:** log computed depth, cost and alias counts for real traffic without rejecting; set limits above the maximum observed for legitimate clients.
- **Broad:** enable rejection for public endpoints; move first-party clients to persisted queries.
- **Enforce:** reject non-persisted operations for first-party APIs; keep cost limits for public or partner APIs.
- **Compatibility risks:** analytics dashboards, partner integrations and internal tools may use large ad-hoc queries; give them separate credentials with higher limits rather than raising global limits. **Rollback:** switch individual rules back to log-only mode by configuration.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Endpoint and IDE inventory | AppSec / API owners | S |
| Depth, cost, alias and batch limits | GraphQL platform developers | M |
| Persisted queries in clients and server | Front-end and API developers | M |
| Resolver-level authorization | Application developers | L |
| Operation-level rate limits on sensitive mutations | Application developers | M |
| Monitoring of rejected and costly operations | SRE / SOC | S |

## 7. Verification and testing

- **Configuration tests:** in CI, send an introspection query to a production-configured build and assert it is rejected; confirm error messages contain no "Did you mean" suggestions.
- **Limit tests:** assert that operations exceeding depth, cost or alias limits are rejected during validation, before any resolver runs.

```javascript
test("rejects operations with too many aliases", async () => {
  const fields = Array.from({ length: 50 }, (_, i) => `a${i}: __typename`).join(" ");
  const res = await server.executeOperation({ query: `query { ${fields} }` });
  expect(res.body.singleResult.errors?.length).toBeGreaterThan(0);
});

test("rejects array batching", async () => {
  const res = await http.post("/graphql").send([{ query: "{__typename}" }, { query: "{__typename}" }]);
  expect(res.status).toBe(400);
});
```

- **Authorization tests:** for each type with sensitive fields, query via `node(id:)` and nested traversal as an unauthorized user and assert null or errors.
- **Authorized scanning:** run an in-scope GraphQL security scanner against staging to confirm introspection, batching and depth findings are closed.

## 8. Detection and monitoring

**Log sources:** GraphQL server logs (operation name, computed depth, cost, alias count, validation errors), gateway logs, authentication logs for login and OTP mutations.

**Key signals:**
- Introspection attempts in production.
- Operations rejected for depth, cost or alias limits, especially repeatedly from one client.
- Single requests containing many occurrences of authentication or OTP mutations.
- Resolver latency and database load outliers tied to specific operations.

```kql
// Placeholder table: GraphQLOperationLogs
GraphQLOperationLogs
| where TimeGenerated > ago(1h)
| extend Introspection = Query has "__schema" or Query has "__type"
| summarize Rejected = countif(ValidationError != ""),
            Introspect = countif(Introspection),
            MaxAliases = max(AliasCount), MaxCost = max(Cost) by ClientIp, ClientName
| where Introspect > 0 or Rejected > 20 or MaxAliases > 15
```

**Expected false positives:** developer tooling against production by mistake, schema-registry or monitoring tools that use introspection, and partner analytics queries; identify them by client name or credentials.

## 9. Incident response playbook

1. **Triage:** identify the abusive operations (introspection, deep queries, aliased mutations), the clients and the impact (latency, errors, auth attempts).
2. **Contain:** enable or tighten depth, cost and alias limits; block the client IPs or tokens; temporarily require persisted queries; lock targeted accounts if brute force is suspected.
3. **Scope:** for alias-based brute force, list accounts targeted and any successful logins or OTP verifications; for traversal, list data returned.
4. **Eradicate:** close authorization gaps in resolvers, disable introspection and suggestions, and add operation-level rate limiting.
5. **Recover:** reset credentials for compromised accounts, restore service capacity, and review data exposure obligations.
6. **Lessons learned:** add the rejected patterns to regression tests and move remaining first-party clients to persisted queries.

## 10. Implementation checklist

- [ ] All GraphQL endpoints and IDEs inventoried
- [ ] Introspection and field suggestions disabled in production
- [ ] Public GraphQL IDEs removed from production
- [ ] Depth limit enforced at validation time
- [ ] Cost or complexity limit enforced at validation time
- [ ] Alias, directive and token limits configured
- [ ] Array batching disabled or capped
- [ ] Persisted queries required for first-party clients
- [ ] Maximum page size on all list fields
- [ ] Authorization in every resolver including `node(id:)`
- [ ] Sensitive mutations rate-limited per occurrence, not per HTTP request
- [ ] Logs include operation name, depth, cost and alias count, with alerts

## 11. References

- OWASP GraphQL Cheat Sheet
- OWASP API Security Top 10 2023 — API4 Unrestricted Resource Consumption; API8 Security Misconfiguration
- GraphQL specification — Introspection
- GraphQL Foundation documentation — Security and query complexity guidance
- Apollo Server documentation — Introspection, batching and persisted queries
- MITRE CWE-770: Allocation of Resources Without Limits or Throttling
- MITRE CWE-307: Improper Restriction of Excessive Authentication Attempts
