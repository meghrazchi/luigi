# API security

[← All categories](../README.md) · Part III — Specialized domains · 17 attacks

API security covers attacks against the machine-facing interfaces (REST, GraphQL, gRPC, webhooks) that now carry most application traffic between front ends, mobile apps, partners and microservices. APIs expose business objects and functions directly, so a single missing authorization check or an over-generous response is reachable by anyone who can read the client code or guess an identifier. The common root cause is that APIs trust the client too much: they assume the caller will only request its own objects, only call the functions its UI shows, only send the fields the form contains, and only call at a human pace. Inventory gaps and implicit trust in upstream and third-party APIs widen the problem further.

```mermaid
flowchart TB
    ROOT["API security"]
    AUTHZ["Authorization flaws"]
    DATA["Data handling flaws"]
    ABUSE["Abuse and consumption"]
    INV["Inventory and trust"]
    ROOT --> AUTHZ
    ROOT --> DATA
    ROOT --> ABUSE
    ROOT --> INV
    AUTHZ --> A1["Broken object level authorization BOLA"]
    AUTHZ --> A2["Broken function level authorization BFLA"]
    AUTHZ --> A3["Broken service-to-service authentication and gateway bypass"]
    AUTHZ --> A4["HTTP method override and verb tampering"]
    AUTHZ --> A5["Real-time and subscription API authorization gaps"]
    DATA --> D1["Mass assignment"]
    DATA --> D2["Excessive data exposure"]
    DATA --> D3["ORM filter injection and query-parameter data leaks"]
    DATA --> D4["Server-side parameter pollution and internal API path traversal"]
    DATA --> D5["JSON parser differentials and schema validation gaps"]
    ABUSE --> B1["Unrestricted resource consumption"]
    ABUSE --> B2["GraphQL abuse - introspection, batching, depth"]
    INV --> I1["Shadow and zombie APIs"]
    INV --> I2["Unsafe consumption of third-party APIs"]
    INV --> I3["Webhook spoofing and abuse"]
    INV --> I4["API key leakage in clients"]
    INV --> I5["gRPC and Protobuf API exposure"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Broken object level authorization (BOLA)](01-broken-object-level-authorization-bola.md) | Critical | Broken object level authorization (BOLA) occurs when an API endpoint accepts an object identifier from the caller and returns or modifies that object without checking that the authenticated caller is allowed to access it. |
| [Broken function level authorization (BFLA)](02-broken-function-level-authorization-bfla.md) | High | Broken function level authorization (BFLA) occurs when an API exposes privileged operations (admin actions, other roles' functions, management endpoints) and checks only that the caller is authenticated, not that the caller's role is allowed to invoke that function. |
| [Mass assignment](03-mass-assignment.md) | High | Mass assignment (also called auto-binding or over-posting) occurs when an API binds every field in a request body directly onto an internal model, so a caller can set properties the client never exposes, such as `role`, `isAdmin`, `balance`, `tenantId` or `emailVerified`. |
| [Excessive data exposure](04-excessive-data-exposure.md) | High | Excessive data exposure happens when an API returns more data than the caller needs or is entitled to see, typically by serializing whole database objects and relying on the client to hide sensitive fields. |
| [Unrestricted resource consumption](05-unrestricted-resource-consumption.md) | High | Unrestricted resource consumption covers APIs that let a caller consume unbounded CPU, memory, storage, bandwidth, downstream calls or paid third-party services, because limits on request rate, payload size, page size, execution time or cost are missing. |
| [GraphQL abuse (introspection, batching, depth)](06-graphql-abuse-introspection-batching-depth.md) | High | GraphQL lets clients compose arbitrary queries against a typed schema through a single endpoint. |
| [Shadow and zombie APIs](07-shadow-and-zombie-apis.md) | High | Shadow APIs are endpoints running in production that the security team does not know about (undocumented routes, test and debug endpoints, services deployed outside the standard gateway). |
| [Unsafe consumption of third-party APIs](08-unsafe-consumption-of-third-party-apis.md) | High | Unsafe consumption of APIs happens when an application trusts data and behavior from third-party or partner APIs more than it trusts user input: it skips validation, follows redirects blindly, disables TLS verification, or passes the responses straight into queries, templates or business decisions. |
| [Webhook spoofing and abuse](09-webhook-spoofing-and-abuse.md) | High | Webhooks are HTTP callbacks that one system sends to a URL another system exposes, for events such as "payment succeeded" or "repository pushed". |
| [API key leakage in clients](10-api-key-leakage-in-clients.md) | High | API key leakage in clients occurs when secrets meant for server-to-server use — cloud provider keys, payment secret keys, LLM API keys, database or messaging credentials — are embedded in code that runs on user devices: browser JavaScript bundles, mobile app binaries, desktop apps or IoT firmware. |
| [gRPC and Protobuf API exposure](11-grpc-and-protobuf-api-exposure.md) | High | gRPC services expose every method declared in their Protobuf service definitions over HTTP/2, and many are deployed on the assumption that they are "internal" and therefore safe. |
| [Broken service-to-service authentication and gateway bypass](12-broken-service-to-service-authentication-and-gateway-bypass.md) | Critical | Many microservice architectures authenticate users once at an API gateway and then forward identity to backends in plain headers such as `X-User-Id`, `X-Tenant` or `X-Roles`. |
| [Server-side parameter pollution and internal API path traversal](13-server-side-parameter-pollution-and-internal-api-path-traversal.md) | High | Public-facing services often forward user input into requests to internal APIs by concatenating it into a URL path, query string or body. |
| [ORM filter injection and query-parameter data leaks](14-orm-filter-injection-and-query-parameter-data-leaks.md) | High | List and search endpoints often let callers choose filters, sort order, related objects to include and fields to return, and many frameworks pass those choices straight into an ORM or query builder. |
| [JSON parser differentials and schema validation gaps](15-json-parser-differentials-and-schema-validation-gaps.md) | Medium | A request often passes through several JSON parsers: a WAF or gateway, a validation layer, the application and a downstream service. |
| [HTTP method override and verb tampering](16-http-method-override-and-verb-tampering.md) | Medium | Access rules are frequently written per HTTP method, for example "GET is allowed for readers, DELETE only for admins", and enforced in a different layer from the one that routes the request. |
| [Real-time and subscription API authorization gaps](17-realtime-and-subscription-api-authorization-gaps.md) | High | Real-time APIs (WebSocket messaging, Socket.IO rooms, GraphQL subscriptions, Server-Sent Events and pub/sub topics exposed to clients) usually authenticate once, when the connection opens, and then route messages and events for as long as the connection lives. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
