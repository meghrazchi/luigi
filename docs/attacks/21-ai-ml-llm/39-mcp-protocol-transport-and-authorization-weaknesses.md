# MCP protocol, transport and authorization weaknesses

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Tool and MCP server poisoning](../21-ai-ml-llm/15-tool-and-mcp-server-poisoning.md), [Tool misuse and tool-argument injection](../21-ai-ml-llm/32-tool-misuse-and-tool-argument-injection.md), [AI agent identity and privilege abuse](../21-ai-ml-llm/33-ai-agent-identity-and-privilege-abuse.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md)
> **Standards:** CWE-346 / CWE-352 / CWE-306 / CWE-441 / MITRE ATLAS AML.T0010.005 / OWASP Top 10 for Agentic Applications 2026 ASI04 Agentic Supply Chain Vulnerabilities / OWASP Top 10 for LLM Applications 2025 LLM03 Supply Chain

## 1. Summary

MCP protocol, transport and authorization weaknesses are flaws in how Model Context Protocol clients, servers, proxies and their authorization flows are built and deployed (unauthenticated local servers, missing origin checks, token passthrough, confused-deputy OAuth proxies, session hijacking and unsafe handling of server-supplied metadata) that let an attacker reach or impersonate an MCP endpoint even when every tool on it is honest. They differ from [Tool and MCP server poisoning](../21-ai-ml-llm/15-tool-and-mcp-server-poisoning.md), which covers malicious or tampered servers; here the server and client may be legitimate but the plumbing between them is exploitable. The control that matters most is to authenticate and origin-check every MCP transport, including on localhost, and to issue each server its own audience-restricted tokens rather than passing user tokens through.

## 2. How the attack works

MCP connects agent hosts (IDEs, desktop assistants, agent platforms) to servers that expose tools, resources and prompts. Local servers usually talk over standard input/output or an HTTP port on the workstation; remote servers use streamable HTTP with OAuth-based authorization. The specification's own Security Best Practices document lists the main pitfalls, and 2025 brought several real CVEs in widely used MCP tooling.

In depth:
- **Unauthenticated local endpoints reachable from the browser.** A local MCP proxy or developer tool that listens on an HTTP port without authentication or Origin validation can be driven by any web page the developer visits, through cross-site requests or DNS rebinding. CVE-2025-49596 in MCP Inspector (versions below 0.14.1) allowed unauthenticated requests to launch MCP commands; the fix added a session token and Origin header validation. This is [CSRF](../08-web-application/06-cross-site-request-forgery-csrf.md) against a process that can start programs.
- **Unsafe handling of server-supplied metadata.** Clients and bridges that pass values from a server's responses, such as authorization endpoint URLs, into shell commands or URL handlers trust the remote server too much. CVE-2025-6514 in mcp-remote allowed OS command injection from a crafted authorization endpoint when connecting to an untrusted server.
- **Token passthrough.** A server that accepts a token issued for another audience, or forwards the user's token to downstream APIs, breaks audience restriction and accountability. The specification explicitly forbids it.
- **Confused-deputy OAuth proxies.** An MCP server acting as an OAuth client to a third-party API with a single static client ID can be tricked, with dynamic client registration and cached consent, into issuing an authorization code to an attacker-registered client ([OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md)).
- **Session hijacking.** Session identifiers used as authentication, predictable session IDs, or shared queues between server instances let an attacker inject events or responses into another user's session.
- **Server-side request forgery.** Remote servers that fetch URLs supplied in tool arguments or discovered metadata can be pointed at internal services ([SSRF](../08-web-application/07-server-side-request-forgery-ssrf.md)).
- **Over-broad scopes and discovery.** Servers requesting every scope at first connection, and clients that accept whatever scopes are requested, enlarge the blast radius of any compromise ([AI agent identity and privilege abuse](../21-ai-ml-llm/33-ai-agent-identity-and-privilege-abuse.md)).

Why it matters: MCP is young, implementations vary widely in quality, and many developer setups run several local servers with filesystem and shell access. A protocol-level weakness in one popular client or bridge exposes every user of it, regardless of which tools they trust.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Malicious page, server or network attacker"] --> B["Reaches MCP endpoint or auth flow"]
    B --> C["No auth, no origin check or token accepted for wrong audience"]
    C --> D["Commands launched or session hijacked"]
    D --> E["Code execution, data access or token theft"]
    T["Session token and Origin validation on local transports"] -.blocks.-> C
    S["Prefer stdio, bind to loopback only"] -.blocks.-> B
    AU["Audience-restricted tokens, no passthrough"] -.blocks.-> C
    CN["Per-client consent in OAuth proxies"] -.blocks.-> D
    V["Validate and never execute server metadata"] -.blocks.-> D
    D --> L["MCP gateway and auth logs"]
    L --> AL["Alerts on origin failures and audience mismatches"]
```

## 4. Threat model

- **Preconditions:** MCP clients, proxies or developer tools listen on network ports without authentication; servers accept tokens without audience checks or forward them; OAuth proxies use static client IDs with cached consent; clients treat server metadata as trusted input; session IDs carry authority.
- **Assets at risk / impact:** developer workstations (command execution), OAuth tokens for connected SaaS, data reachable through server tools, other users' sessions on shared remote servers, internal services reachable from remote servers.
- **Affected environments:** AI-enabled IDEs and desktop assistants with local servers, MCP Inspector and similar developer tools, bridges that connect local clients to remote servers, hosted remote MCP servers, and enterprise MCP gateways.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Transport | Prefer stdio for local servers; HTTP listeners bound to loopback only | Prevent | P1 |
| Transport | Session token and Origin/Host validation on every local HTTP endpoint | Prevent | P1 |
| Authorization | Tokens audience-restricted to the specific server; reject others; no passthrough | Prevent | P1 |
| Authorization | OAuth proxies obtain per-client user consent before forwarding to third-party auth | Prevent | P1 |
| Authorization | Minimal initial scopes with incremental elevation | Prevent | P2 |
| Sessions | Random session IDs bound to the authenticated user; never used as authentication | Prevent | P1 |
| Client | Validate server metadata (URLs, schemes) and never pass it to a shell | Prevent | P1 |
| Server | Egress allowlist and SSRF protections for server-side fetches | Prevent | P2 |
| Patching | Track and patch MCP clients, bridges and SDKs as critical dependencies | Prevent | P1 |
| Monitoring | Log auth decisions, origin failures and audience mismatches at an MCP gateway | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory MCP clients, bridges, developer tools and servers in use, with versions, transports and listening ports.
- Scan workstations for processes listening on HTTP ports associated with agent tooling and check whether they require authentication.
- For remote servers, review token validation (issuer, audience, expiry), whether tokens are forwarded, and how sessions are identified.
- For servers that proxy to third-party OAuth, check client registration and consent handling.
- Compare versions against published advisories for MCP tooling, including CVE-2025-49596 and CVE-2025-6514.

### Phase 2 — Implement

1. **Lock down local transports.** Use stdio where the client supports it; otherwise bind to loopback and require a per-launch random token plus a strict Origin and Host check.

```python
import hmac

ALLOWED_ORIGINS = {"http://127.0.0.1", "http://localhost"}

def authorize_local_request(headers: dict, launch_token: str) -> bool:
    origin = headers.get("Origin")
    host = headers.get("Host", "").split(":")[0]
    if host not in {"127.0.0.1", "localhost"}:
        return False                      # blocks DNS-rebinding host names
    if origin is not None and origin.rsplit(":", 1)[0] not in ALLOWED_ORIGINS:
        return False
    return hmac.compare_digest(headers.get("Authorization", ""), f"Bearer {launch_token}")
```

2. **Validate audience, never pass through.** Each server validates that tokens were issued for its own resource identifier and obtains separate tokens for any downstream API.

```python
import time

def validate_mcp_token(claims: dict, server_resource: str, issuer: str) -> None:
    if claims.get("iss") != issuer:
        raise PermissionError("wrong issuer")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if server_resource not in audiences:
        raise PermissionError("token not issued for this MCP server")
    if claims.get("exp", 0) < time.time():
        raise PermissionError("expired")
```

3. **Fix OAuth proxies.** Show a consent screen per client registration before redirecting to the third-party authorization server; validate redirect URIs exactly; do not reuse cached consent across dynamically registered clients.
4. **Harden sessions.** Generate session IDs with a cryptographic random source, bind them to the authenticated user server-side, and re-check authorization on every request.
5. **Treat server metadata as untrusted.** Parse URLs with a strict parser, allow only `https` schemes for remote endpoints, and open them through safe APIs, never shell commands.
6. **Restrict server egress.** Apply an allowlist and block link-local and private ranges for server-side fetches.
7. **Patch as critical.** Add MCP clients, bridges and SDKs to vulnerability management with short patch windows; pin versions in managed configuration.

### Phase 3 — Roll out

- **Pilot:** deploy hardened local transport settings and an MCP gateway in front of remote servers for one team; log auth failures without blocking.
- **Broad:** enforce audience checks and Origin validation; migrate local servers to stdio where possible.
- **Enforce:** block unpatched client versions via device management; reject passthrough tokens at the gateway.
- **Compatibility risks:** some community servers only support HTTP without authentication; older clients may not support the authorization flow. **Rollback:** allow a specific server through the gateway with an exception record rather than disabling checks.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| MCP inventory and listening-port scan | Endpoint / IT engineering | S |
| Local transport hardening | AI platform team | M |
| Token audience validation and no passthrough | Identity / IAM team | M |
| OAuth proxy consent fixes | Server developers | M |
| Version pinning and patch SLAs | Vulnerability management | S |
| Gateway logging and detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** requests with a foreign Host, a foreign Origin or a missing token are rejected; tokens for another audience fail validation.

```python
def test_rebinding_host_rejected():
    assert not authorize_local_request({"Host": "attacker.example:6277"}, "t0k")

def test_wrong_audience_rejected():
    claims = {"iss": ISS, "aud": "https://other-server.example", "exp": time.time() + 60}
    with pytest.raises(PermissionError):
        validate_mcp_token(claims, "https://mcp.internal.example", ISS)
```

- **Workstation scan:** confirm no agent-tooling process listens on a non-loopback interface and that loopback listeners refuse unauthenticated requests.
- **Authorized browser test:** from a test page on another origin, attempt requests to local MCP endpoints in a lab machine and confirm they are rejected.
- **OAuth proxy test:** register a new client and confirm a consent screen appears before any third-party redirect.
- **Version audit:** confirm fleet versions are at or above fixed releases for published MCP advisories.

## 8. Detection and monitoring

**Log sources:** MCP gateway and server logs (token issuer and audience, session events, origin checks), identity provider logs for MCP OAuth clients, endpoint telemetry (listening ports, child processes of agent tooling), egress proxy logs.

**Key signals:**
- Requests to local MCP endpoints with foreign Origin or Host headers.
- Tokens presented with an audience other than the receiving server.
- New OAuth client registrations followed immediately by authorization codes without a consent event.
- Agent tooling spawning shells or unexpected binaries.

```kql
// Placeholder table: McpGateway_CL emitted by the MCP gateway for each request
McpGateway_CL
| where Decision_s == "deny"
| where Reason_s in ("origin_mismatch", "audience_mismatch", "missing_token", "session_user_mismatch")
| summarize denies = count(), reasons = make_set(Reason_s) by ClientIp_s, ServerId_s, bin(TimeGenerated, 15m)
| where denies > 5
```

**Expected false positives:** misconfigured new clients, developers testing local servers from a browser tool, and token audience changes during migrations.

## 9. Incident response playbook

1. **Triage:** identify the vulnerable component, its version and exposure (local port, remote endpoint, OAuth proxy) and which users run it.
2. **Contain:** stop the affected service or block it at the gateway; push an updated version or configuration; revoke tokens issued to the affected server or client registrations.
3. **Scope:** review process creation on affected workstations, tool calls and data accessed in hijacked sessions, and authorization codes issued without consent.
4. **Eradicate:** patch, enable authentication and Origin checks, remove passthrough logic, and clean up any persistence created by executed commands.
5. **Recover:** reissue tokens with correct audiences; notify affected SaaS owners if tokens were stolen.
6. **Lessons learned:** add the component to the MCP inventory with an owner and patch SLA; extend workstation scans and gateway rules.

## 10. Implementation checklist

- [ ] Inventory of MCP clients, bridges, tools and servers with versions and transports
- [ ] Local servers use stdio or loopback-only HTTP
- [ ] Session token and Origin/Host validation on all local HTTP endpoints
- [ ] Remote servers validate issuer, audience and expiry on every token
- [ ] No token passthrough to downstream APIs
- [ ] OAuth proxies require per-client consent and exact redirect URIs
- [ ] Session IDs random, user-bound and never used as authentication
- [ ] Server metadata validated and never passed to a shell
- [ ] Egress allowlist for server-side fetches
- [ ] MCP components under vulnerability management with pinned versions
- [ ] Gateway alerts on origin, audience and session mismatches

## 11. References

- Model Context Protocol specification — Authorization, and Security Best Practices (confused deputy, token passthrough, session hijacking, local server compromise)
- OWASP Top 10 for Agentic Applications 2026 — ASI04 Agentic Supply Chain Vulnerabilities
- OWASP Top 10 for LLM Applications 2025 — LLM03 Supply Chain
- MITRE ATLAS — AML.T0010.005 Supply Chain Compromise: AI Agent Tool
- MITRE CWE-346 Origin Validation Error; CWE-352 Cross-Site Request Forgery; CWE-306 Missing Authentication for Critical Functionality; CWE-441 Unintended Proxy or Intermediary
- NVD entries CVE-2025-49596 (MCP Inspector) and CVE-2025-6514 (mcp-remote)
- OAuth 2.0 Security Best Current Practice (RFC 9700) and Resource Indicators for OAuth 2.0 (RFC 8707)
