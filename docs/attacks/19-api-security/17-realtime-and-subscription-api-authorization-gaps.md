# Real-time and subscription API authorization gaps

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [WebSocket hijacking (CSWSH)](../08-web-application/30-websocket-hijacking-cswsh.md), [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [GraphQL abuse (introspection, batching, depth)](../19-api-security/06-graphql-abuse-introspection-batching-depth.md), [Insufficient session expiration and revocation](../09-authentication-session/24-insufficient-session-expiration-and-revocation.md), [Message queue and pub/sub exposure](../14-cloud-container/29-message-queue-and-pub-sub-exposure.md), [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md)
> **Standards:** CWE-639 / CWE-862 / CWE-613 / CWE-770 / OWASP API Security Top 10 2023 API1 Broken Object Level Authorization and API4 Unrestricted Resource Consumption

## 1. Summary

Real-time APIs (WebSocket messaging, Socket.IO rooms, GraphQL subscriptions, Server-Sent Events and pub/sub topics exposed to clients) usually authenticate once, when the connection opens, and then route messages and events for as long as the connection lives. If the server does not authorize each subscription, channel join and inbound message against the caller and the object, a client can subscribe to another user's or tenant's events, send commands on their behalf, or keep receiving data after its permissions or session were revoked. The control that matters most is per-subscription and per-message authorization with the same object-level rules as the REST or GraphQL query path, plus re-checking or disconnecting when the session changes.

## 2. How the attack works

A persistent connection replaces many separate requests with one long-lived channel. Middleware that runs on every HTTP request in a REST API often runs only on the upgrade or first message here.

In depth:
- **Unauthorized subscriptions.** Clients subscribe by naming a channel, room or topic, often derived from an object ID (for example an order, chat room or tenant). Without a server-side check that the caller may read that object, changing the name gives access to someone else's live events. This is BOLA on a subscription.
- **Unchecked inbound messages.** Message handlers that act on `{ "action": ..., "roomId": ... }` trust the client to only send actions its UI shows, so a member can perform moderator actions or post into rooms they are not in.
- **GraphQL subscription resolvers without field authorization.** Query resolvers enforce permissions but subscription resolvers or event filters do not, so a subscription returns fields a query would hide.
- **Stale authorization.** Tokens expire, users are removed from a project, or an account is disabled, but the open connection keeps streaming because nothing re-evaluates it.
- **Broadcast leakage.** Servers that publish events to a broad channel and rely on clients to filter, sending everyone's data to every browser.
- **Connection-level abuse.** Unlimited connections, subscriptions and message rates per client exhaust server memory and fan-out capacity.
- **Cross-site connection.** Cookie-authenticated WebSocket handshakes without origin checks, covered in the CSWSH plan.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Authenticated client opens connection"] --> B["Subscribes to channel of another user or tenant"]
    B --> C["Server streams live events"]
    A --> D["Sends action message for object it does not own"]
    D --> E["Server performs action"]
    C --> F["Data exposure and unauthorized actions"]
    E --> F
    S["Authorize every subscribe and join against the object"] -.blocks.-> B
    M["Authorize every inbound message"] -.blocks.-> D
    R["Re-check on token expiry and revocation, then disconnect"] -.blocks.-> C
    Q["Connection, subscription and message rate limits"] -.blocks.-> A
    L["Log denied subscriptions and actions"] -.detects.-> F
```

## 4. Threat model

- **Preconditions:** the server authenticates only at connect time; channel names or subscription arguments are client-controlled; message handlers lack authorization; connections outlive token lifetime or permission changes.
- **Assets at risk / impact:** live customer data (orders, chats, locations, trading data, dashboards), cross-tenant event streams, integrity of collaborative documents and chat, and server availability.
- **Affected environments:** WebSocket and Socket.IO servers, GraphQL subscription servers (graphql-ws, Apollo), SignalR hubs, Phoenix Channels, Action Cable, SSE endpoints, managed real-time services (AWS AppSync, API Gateway WebSocket APIs, Firebase Realtime Database, Pusher, Ably) and MQTT brokers exposed to apps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Subscription | Authorize every subscribe, join and topic request against the object and caller | Prevent | P1 |
| Messages | Authorize every inbound message by action and target object | Prevent | P1 |
| Data | Filter events server-side per subscriber; never broadcast and filter on the client | Prevent | P1 |
| Session | Bind connections to token expiry; re-authorize or disconnect on expiry, logout and permission change | Prevent | P1 |
| Handshake | Validate origin for cookie-authenticated connections; prefer token-based auth in the first message | Prevent | P2 |
| Channel naming | Use opaque, unguessable channel IDs in addition to authorization | Prevent | P3 |
| Limits | Caps on connections, subscriptions per connection, message size and rate | Prevent | P2 |
| Monitoring | Log subscription denials, joins and admin actions with caller identity | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all real-time entry points: WebSocket and SSE endpoints, GraphQL subscription servers, SignalR hubs, managed services and client-facing brokers.
- For each, document when authentication happens, how channels or topics are named, and where (if anywhere) per-subscription and per-message authorization is done.
- Check how long connections live versus access-token lifetime, and what happens on logout or role change.
- Review managed-service rules (AppSync resolvers, Firebase rules, broker ACLs) for per-object checks.

### Phase 2 — Implement

1. **Authorize joins and subscriptions** using the same policy functions as the REST or query path.

```typescript
io.use(authenticateSocket);                         // verify token, attach socket.data.user

io.on("connection", (socket) => {
  socket.on("join", async ({ roomId }, ack) => {
    const allowed = await policy.canReadRoom(socket.data.user, roomId);
    if (!allowed) return ack({ error: "forbidden" });
    await socket.join(`room:${roomId}`);
    ack({ ok: true });
  });
  socket.on("deleteMessage", async ({ roomId, messageId }, ack) => {
    if (!(await policy.canModerate(socket.data.user, roomId))) return ack({ error: "forbidden" });
    await messages.delete(roomId, messageId);
    ack({ ok: true });
  });
});
```

2. **GraphQL subscriptions:** authorize in the subscribe step (who may open this subscription for these arguments) and in the resolve step (which fields of each event this subscriber may see), reusing field-level rules from queries.
3. **Filter on the server:** publish events to per-object or per-tenant channels, never to a global channel that clients filter.
4. **Handle expiry and revocation:** record the token expiry on the connection, close the connection or require a refresh message before expiry, and publish revocation events (logout, role change, account disable) that close affected connections.
5. **Handshake security:** check the `Origin` header for cookie-based connections and require a token in the first message or connection params for APIs.
6. **Set limits** on connections per user and IP, subscriptions per connection, inbound message size and rate.
7. **Managed services:** in AWS AppSync use resolver authorization or subscription filters that compare arguments with the caller identity; in Firebase, write rules that check `auth.uid` against the path; for brokers, use per-client topic ACLs.

### Phase 3 — Roll out

- **Pilot:** log authorization decisions for joins and messages without enforcing on one service.
- **Broad:** enforce on services carrying personal or tenant data first; add expiry-based disconnection.
- **Enforce:** CI tests for cross-user subscription and message denial on every channel type.
- **Compatibility risks:** clients that do not handle disconnection or refresh, and high connection churn after enabling expiry. **Rollback:** extend the refresh window rather than disabling expiry checks.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Real-time inventory and channel design review | AppSec / architecture | M |
| Per-subscription and per-message authorization | Backend developers | M |
| Expiry and revocation handling | Backend / identity engineering | M |
| Limits and handshake checks | Backend / platform | S |
| Logging and alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Cross-user tests:** user A attempts to subscribe to user B's channel, join another tenant's room and send actions on objects it does not own; all are denied and no events arrive.
- **Field tests:** a GraphQL subscription returns only fields the subscriber could read through a query.
- **Revocation tests:** after logout, role removal or token expiry, the connection is closed or stops receiving events within the defined window.
- **Limit tests:** exceeding connection, subscription or message-rate limits results in rejection or disconnection.
- **Origin test:** a handshake with a foreign `Origin` and session cookie is refused.

## 8. Detection and monitoring

**Log sources:** real-time server logs (connect, subscribe, join, message actions with caller and target), managed-service logs (for example AppSync and API Gateway WebSocket access logs), and identity provider revocation events.

**Key signals:**
- Bursts of denied subscriptions from one connection across many channel IDs, which suggests enumeration.
- Admin or moderator actions from non-privileged users (denied or, worse, allowed).
- Connections that remain open long after their token expiry.

```spl
index=realtime event IN ("subscribe_denied", "join_denied", "action_denied")
| bin _time span=5m
| stats count dc(target_id) AS targets values(event) AS events BY _time, user_id, connection_id
| where count > 20 OR targets > 10
```

**Expected false positives:** clients retrying after a permission change, front-end bugs that subscribe to stale channels, and load tests.

## 9. Incident response playbook

1. **Triage:** identify which channels or objects the suspicious connections subscribed to or acted on, and what events were delivered.
2. **Contain:** disconnect the affected sessions, revoke their tokens and deploy authorization on the vulnerable subscription or message type.
3. **Eradicate:** apply per-subscription and per-message checks across all handlers, and move broadcasts to scoped channels.
4. **Recover:** reverse unauthorized actions (deleted messages, changed documents) and notify users whose live data was exposed.
5. **Lessons learned:** include real-time channels in API inventory, threat modeling and authorization test suites.

## 10. Implementation checklist

- [ ] All real-time entry points inventoried
- [ ] Every subscribe and join authorized against the object
- [ ] Every inbound message authorized by action and target
- [ ] Events filtered server-side; no global broadcasts of private data
- [ ] Connections closed or re-authorized on expiry, logout and permission change
- [ ] Origin checked for cookie-authenticated handshakes
- [ ] Limits on connections, subscriptions, message size and rate
- [ ] Managed-service rules check caller identity per object
- [ ] Cross-user and revocation tests in CI
- [ ] Alerts on denied subscription bursts and privileged actions

## 11. References

- OWASP API Security Top 10 2023 — API1 and API4
- OWASP WebSocket Security Cheat Sheet
- OWASP GraphQL Cheat Sheet
- IETF RFC 6455 — The WebSocket Protocol (origin considerations)
- AWS AppSync documentation — Authorization and subscription filters
- Firebase documentation — Realtime Database security rules
- MITRE CWE-639: Authorization Bypass Through User-Controlled Key; CWE-862: Missing Authorization; CWE-613: Insufficient Session Expiration
