# WebSocket hijacking (CSWSH)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [CORS misconfiguration](../08-web-application/20-cors-misconfiguration.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md)
> **Standards:** CWE-1385 / CWE-346 / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

Cross-site WebSocket hijacking (CSWSH) is CSRF applied to the WebSocket handshake: a page on another site opens a WebSocket to the victim application, the browser attaches the victim's cookies, and the server accepts the connection as the logged-in user. Unlike classic CSRF, the connection is two-way, so the attacker page can both send actions and read every response. The control that matters most is validating the `Origin` header of the upgrade request against a strict allowlist, backed by a non-cookie authentication token (or CSRF token) for the socket and `SameSite` session cookies.

## 2. How the attack works

The WebSocket handshake is an ordinary HTTP `GET` with `Upgrade: websocket`. Browsers do not apply the Same-Origin Policy or CORS to WebSocket connections: any page can open a socket to any host, and ambient credentials (cookies, HTTP auth, client certificates) are sent with the handshake. The browser does always send an `Origin` header that the page cannot forge, but it is up to the server to check it.

In depth:
- **Cookie-only authentication.** If the server authenticates the socket purely from the session cookie on the handshake and never checks `Origin`, a malicious page the victim visits gets a fully authenticated, bidirectional channel.
- **Read and write.** Classic CSRF is blind; CSWSH lets the attacker page read the server's messages, exposing chat history, account data, tokens pushed over the socket, or live trading/operations data, and issue commands as the user.
- **Weak origin checks.** Substring or prefix matching (accepting any origin that contains the trusted domain), accepting `null` origins, or reflecting whatever origin arrives are as bad as no check.
- **Framework defaults.** Some libraries accept all origins unless configured; others check origin only when a specific option is set. Socket.IO and SockJS fallbacks (long-polling over HTTP) need their own CORS and CSRF settings.
- **Mitigating browser changes.** `SameSite=Lax` default cookies in modern browsers reduce exposure for cross-site handshakes, but same-site subdomains, `SameSite=None` cookies set for other reasons, and older clients still leave gaps.

Real-world cases have appeared in chat platforms, developer tooling (local debug servers exposing WebSocket endpoints), and IoT/admin consoles, where a CSWSH bug turned a single visited page into account takeover or code execution.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Victim logged in to app"] --> B["Victim visits attacker page"]
    B --> C["Page opens WebSocket to app"]
    C --> D["Browser sends session cookie with handshake"]
    D --> E["Server accepts upgrade without Origin check"]
    E --> F["Attacker page reads data and sends commands"]
    S["SameSite Lax or Strict session cookie"] -.blocks.-> D
    O["Strict Origin allowlist on upgrade"] -.blocks.-> E
    T["Per-connection auth or CSRF token"] -.blocks.-> E
    Z["Per-message authorization"] -.blocks.-> F
    E --> D1["Log rejected and unexpected Origin values"]
    F --> D2["Anomalous message volume per session"]
```

## 4. Threat model

- **Preconditions:** the WebSocket endpoint authenticates using ambient browser credentials (cookies, HTTP auth, client certs); the server does not validate `Origin` or validates it loosely; the session cookie is sent on the cross-site handshake; the victim visits attacker-controlled content while logged in.
- **Assets at risk / impact:** confidentiality of anything pushed over the socket (messages, PII, tokens, real-time business data); integrity of actions exposed as socket commands (transfers, admin operations, configuration changes); in developer tooling, possible local code execution.
- **Affected environments:** browser-facing WebSocket APIs in Node (`ws`, Socket.IO), Java (Spring WebSocket/STOMP, Jakarta WebSocket), .NET (ASP.NET Core WebSockets, SignalR), Python (Django Channels, FastAPI/Starlette), Go (`gorilla/websocket`), reverse proxies terminating upgrades, and local dev servers bound to localhost.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Server | Exact-match `Origin` allowlist on every upgrade request | Prevent | P1 |
| Auth | Authenticate the socket with a short-lived token, not cookies alone | Prevent | P1 |
| Session | `SameSite=Lax` or `Strict` plus `Secure` and `HttpOnly` on session cookies | Prevent | P1 |
| Server | Authorize every message/command against the user, not just the handshake | Prevent | P1 |
| Server | Reject `null` and missing `Origin` for browser endpoints | Prevent | P2 |
| Proxy | Origin check at the gateway or reverse proxy as defense in depth | Prevent | P2 |
| SDLC | Code review / lint rule for WebSocket handlers without origin config | Prevent | P2 |
| Monitoring | Log handshake `Origin`, user and result; alert on rejects | Detect | P2 |
| Response | Session revocation and socket termination playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all WebSocket and Socket.IO/SockJS/SignalR endpoints (grep for `new WebSocketServer`, `io(`, `@ServerEndpoint`, `registerStompEndpoints`, `MapHub`, `UseWebSockets`, `websocket.Upgrader`, Channels `routing.py`).
- For each, record how the connection is authenticated (cookie, query token, first-message token) and whether/how `Origin` is checked.
- Search for permissive settings: `setAllowedOrigins("*")`, `setAllowedOriginPatterns("*")`, Gorilla `CheckOrigin` returning `true`, Socket.IO `cors: { origin: "*" }` or `origin: true`.
- Check session cookie attributes (`SameSite`, `Secure`, `HttpOnly`) and which cookies are scoped to parent domains.
- List local developer tools and agents that open WebSocket listeners on localhost.

### Phase 2 — Implement

1. **Validate `Origin` with an exact allowlist** in the upgrade handler. Compare the full scheme+host+port, never substrings.

```javascript
// Node "ws": reject handshakes from untrusted origins
const { WebSocketServer } = require("ws");
const ALLOWED = new Set(["https://app.example.com", "https://admin.example.com"]);

const wss = new WebSocketServer({ noServer: true });
server.on("upgrade", (req, socket, head) => {
  const origin = req.headers.origin;
  if (!origin || !ALLOWED.has(origin)) {
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
});
```

2. **Use framework origin settings** instead of wildcards.

```java
// Spring WebSocket / STOMP
@Override
public void registerStompEndpoints(StompEndpointRegistry registry) {
    registry.addEndpoint("/ws")
            .setAllowedOrigins("https://app.example.com"); // never "*"
}
```

```go
// gorilla/websocket: the default CheckOrigin rejects cross-origin; never override to return true
var upgrader = websocket.Upgrader{
    CheckOrigin: func(r *http.Request) bool {
        return r.Header.Get("Origin") == "https://app.example.com"
    },
}
```

3. **Authenticate with a token, not only the cookie.** Issue a short-lived, single-use ticket from an authenticated same-origin HTTP call (protected by normal CSRF defenses) and require it in the first message or handshake; bind it to the user and expire it within seconds to minutes. Avoid long-lived tokens in the URL query string, which leaks into logs.
4. **Harden session cookies:** `Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax` (or `Strict` where workable).
5. **Authorize every message.** Treat each inbound command like an API call: check the user's permission and object ownership, validate the message schema, and rate-limit per connection.
6. **Django Channels:** wrap the application in `AllowedHostsOriginValidator` (or `OriginValidator` with an explicit list) around `AuthMiddlewareStack`.
7. **Socket.IO:** set `cors.origin` to an explicit list and `allowRequest` to enforce the same origin check for the polling transport.

### Phase 3 — Roll out

- **Pilot:** enable origin checks in log-only mode for a week, recording every `Origin` seen per endpoint to discover legitimate clients (mobile apps, partner embeds, staging domains).
- **Broad:** enforce allowlists endpoint by endpoint; roll out token-based socket auth behind a feature flag.
- **Enforce:** block missing/`null` origins for browser endpoints; add CI checks that fail on wildcard origin configuration.
- **Compatibility risks:** native mobile and desktop clients may send no `Origin` header; serve them from a separate endpoint authenticated by bearer tokens rather than exempting the browser endpoint. **Rollback:** keep the allowlist in config so an origin can be added without redeploying.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Endpoint inventory and config audit | AppSec | S |
| Origin allowlists in handlers/frameworks | Application developers | S |
| Token-based socket authentication | Application developers | M |
| Per-message authorization | Application developers | M |
| Cookie attribute hardening | Platform / identity team | S |
| Handshake logging and alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Integration test:** perform a handshake with a disallowed `Origin` (and with none) and assert a `403` and no `101 Switching Protocols`; repeat with the allowed origin and assert success.

```python
# pytest + websockets: cross-origin handshake must be rejected
import pytest, websockets

@pytest.mark.asyncio
async def test_rejects_foreign_origin():
    with pytest.raises(websockets.exceptions.InvalidStatus):
        async with websockets.connect(
            "wss://staging.example.com/ws",
            origin="https://evil.example.net",
        ):
            pass
```

- **Token test:** a connection with a valid cookie but no/expired ticket must be closed before any data is sent.
- **Config check:** CI grep or Semgrep rule finds no wildcard origin settings or `CheckOrigin` returning `true`.
- **Cookie check:** browser dev tools or an automated header check confirm `SameSite`, `Secure`, `HttpOnly`.
- **Authorized DAST:** an in-scope scan (for example OWASP ZAP or Burp Suite with WebSocket support) against staging confirms cross-origin handshakes fail.

## 8. Detection and monitoring

**Log sources:** application handshake logs (origin, user, result), reverse proxy access logs for `Upgrade: websocket` requests, WAF logs, per-connection message metrics.

**Key signals:**
- Handshakes rejected for disallowed origins, especially many users hitting the same foreign origin (a malicious page in circulation).
- Successful handshakes whose `Origin` is not in the expected set (indicates a misconfigured endpoint).
- One session holding sockets from different origins or user agents; unusual command volume per connection.

```kql
// Placeholder table: AppWebSocketLogs (custom app log ingested to Sentinel)
AppWebSocketLogs
| where EventType == "ws_handshake"
| where Origin !in ("https://app.example.com", "https://admin.example.com")
| summarize Attempts = count(), Users = dcount(UserId), Accepted = countif(Result == "accepted")
    by Origin, bin(TimeGenerated, 1h)
| where Accepted > 0 or Users > 5
```

**Expected false positives:** new legitimate front-end domains not yet allowlisted, browser extensions, staging/preview hosts, and authorized security testing.

## 9. Incident response playbook

1. **Triage:** identify the foreign origin(s), the endpoint, affected users and whether handshakes were accepted; review what data the socket pushes and what commands it accepts.
2. **Contain:** deploy or tighten the origin allowlist, terminate active sockets from foreign origins, and revoke sessions of affected users; block the malicious domain at the web proxy.
3. **Scope:** review message logs for commands issued and data streamed during accepted cross-origin sessions.
4. **Eradicate:** fix the handler, add token-based socket authentication and per-message authorization; add a regression test.
5. **Recover:** reverse unauthorized actions, notify affected users, and rotate any secrets pushed over the socket.
6. **Lessons learned:** add a CI rule for WebSocket origin configuration and include WebSocket endpoints in threat models and pentest scope.

## 10. Implementation checklist

- [ ] All WebSocket/Socket.IO/SignalR endpoints inventoried with their auth method
- [ ] Exact-match `Origin` allowlist enforced on every browser-facing upgrade
- [ ] No wildcard origin settings or `CheckOrigin` returning `true`
- [ ] Missing and `null` origins rejected for browser endpoints
- [ ] Short-lived socket ticket required in addition to the session cookie
- [ ] Session cookies set `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`
- [ ] Every inbound message authorized and schema-validated
- [ ] Polling fallbacks covered by the same origin and CSRF checks
- [ ] Integration tests assert cross-origin handshakes fail
- [ ] Handshake logs include origin, user and result; alerts on foreign origins
- [ ] IR playbook covers socket termination and session revocation

## 11. References

- OWASP WebSocket Security Cheat Sheet
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet
- RFC 6455 — The WebSocket Protocol (Section 10.2 Origin Considerations)
- MITRE CWE-1385: Missing Origin Validation in WebSockets
- MITRE CWE-346: Origin Validation Error
- OWASP Web Security Testing Guide — Testing WebSockets (WSTG-CLNT-10)
- Spring Framework reference — WebSocket allowed origins
- Django Channels documentation — Security (`AllowedHostsOriginValidator`)
