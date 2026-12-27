# Broken service-to-service authentication and gateway bypass

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Shadow and zombie APIs](../19-api-security/07-shadow-and-zombie-apis.md), [gRPC and Protobuf API exposure](../19-api-security/11-grpc-and-protobuf-api-exposure.md), [Server-side parameter pollution and internal API path traversal](../19-api-security/13-server-side-parameter-pollution-and-internal-api-path-traversal.md), [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md)
> **Standards:** CWE-290 / CWE-306 / CWE-345 / CWE-863 / OWASP API Security Top 10 2023 API2 Broken Authentication and API8 Security Misconfiguration

## 1. Summary

Many microservice architectures authenticate users once at an API gateway and then forward identity to backends in plain headers such as `X-User-Id`, `X-Tenant` or `X-Roles`. Backends that trust those headers without verifying where the request came from can be reached directly (from inside the network, through SSRF, through a misrouted ingress) or tricked by a client that sets the headers itself. The result is complete impersonation of any user or tenant. The control that matters most is that every backend verifies a cryptographically protected identity, such as a signed short-lived token or an mTLS peer identity, instead of trusting unauthenticated headers or network location.

## 2. How the attack works

The pattern is "edge authentication, interior trust". The gateway validates the session or token and adds headers describing the caller; backends read those headers as fact.

In depth:
- **Header spoofing through the gateway.** If the gateway does not strip client-supplied identity headers before adding its own, a client can send `X-User-Id` and the backend may see two values or only the client's. Proxies differ in whether they append, replace or pass duplicates.
- **Direct backend access.** Backend services listen on ports reachable from other pods, VMs, VPN users or partner networks. A caller who reaches them skips the gateway completely and sets any identity header.
- **SSRF as a bridge.** An SSRF bug in any internet-facing component lets an outsider send requests to internal services that trust the network.
- **Unauthenticated internal endpoints.** Admin, metrics, debug and actuator endpoints assume only operators can reach them.
- **Weak internal tokens.** Shared static API keys between services, tokens without audience restriction that every service accepts, or forwarding the end user's full-scope token to every downstream service so any compromised service can replay it elsewhere.
- **Confused deputy.** A service with broad permissions acts on behalf of a caller without passing the caller's identity downstream, so the downstream service authorizes the deputy rather than the user.

Zero trust guidance (NIST SP 800-207) and service mesh designs address this by giving each workload a verifiable identity and authenticating every hop.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Client sets identity headers"] --> G["API gateway"]
    G --> B["Backend trusts X-User-Id"]
    S["SSRF or internal network position"] --> B
    B --> I["Acts as any user or tenant"]
    H["Gateway strips inbound identity headers"] -.blocks.-> A
    T["Backend verifies signed internal token with audience"] -.blocks.-> B
    M["mTLS and mesh authorization by workload identity"] -.blocks.-> S
    N["Network policy - backend reachable only from gateway"] -.blocks.-> S
    D["Alert on direct backend access and header anomalies"] -.detects.-> I
```

## 4. Threat model

- **Preconditions:** backends derive identity from headers or network location; the gateway passes client-supplied identity headers or backends are reachable without the gateway; internal tokens are not audience-bound.
- **Assets at risk / impact:** impersonation of any user, tenant or service; cross-tenant data access; administrative actions; lateral movement across the service graph.
- **Affected environments:** microservices behind API gateways or ingress controllers, service meshes in permissive mode, serverless functions behind gateways, legacy internal APIs that rely on network trust, and BFF (backend-for-frontend) patterns.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Gateway | Strip all inbound identity and internal headers before routing | Prevent | P1 |
| Backend | Verify a signed, short-lived internal token (issuer, audience, expiry) on every request | Prevent | P1 |
| Transport | mTLS with workload identities between all services | Prevent | P1 |
| Network | Backends accept traffic only from the gateway or mesh identities | Prevent | P1 |
| Token design | Token exchange to downscoped, audience-specific tokens per hop | Prevent | P2 |
| Endpoints | Authentication required on admin, metrics and debug endpoints, or bound to localhost | Prevent | P2 |
| Egress | SSRF protections on outbound calls from internet-facing services | Prevent | P2 |
| Monitoring | Alerts on requests reaching backends without passing the gateway | Detect | P2 |
| Monitoring | Alerts on requests carrying client-supplied identity headers at the edge | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Map the request path for each API: gateway, ingress, mesh sidecars, backends, and every place identity is derived.
- Search backend code for reads of identity headers (`X-User`, `X-Forwarded-User`, `X-Auth-*`, `X-Tenant`, `X-Roles`) and note whether anything verifies them.
- Test in a non-production environment whether the gateway forwards a client-supplied identity header.
- List backend listeners and check from other subnets or namespaces whether they are reachable without the gateway.
- Check mesh peer authentication mode (permissive vs strict) and whether authorization policies exist.

### Phase 2 — Implement

1. **Strip identity headers at the edge.** Configure the gateway to remove any client-supplied header in the internal namespace before adding its own.

```yaml
# Envoy route configuration fragment
request_headers_to_remove:
  - x-user-id
  - x-tenant-id
  - x-roles
  - x-internal-auth
```

2. **Replace plain headers with a signed internal token.** The gateway (or an internal security token service) issues a short-lived JWT with the user, tenant and an audience naming the target service. Backends verify signature, issuer, audience and expiry.

```python
claims = jwt.decode(
    token,
    key=jwks_client.get_signing_key_from_jwt(token).key,
    algorithms=["ES256"],
    audience="svc://orders",
    issuer="https://sts.internal.example",
    options={"require": ["exp", "iat", "aud", "iss", "sub"]},
)
tenant_id = claims["tenant"]   # never from a plain request header
```

3. **Use token exchange for downstream calls** (OAuth 2.0 Token Exchange, RFC 8693) so each hop gets a token restricted to the next service and the minimum scope.
4. **Enforce mTLS in strict mode** and add mesh authorization policies listing which workload identities may call each service.
5. **Close direct paths:** Kubernetes NetworkPolicy or security groups so backends accept connections only from the gateway and approved services.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: orders-ingress, namespace: orders }
spec:
  podSelector: { matchLabels: { app: orders } }
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - namespaceSelector: { matchLabels: { name: gateway } }
          podSelector: { matchLabels: { app: api-gateway } }
      ports: [{ port: 8443, protocol: TCP }]
```

6. **Protect operational endpoints:** require authentication on admin, actuator and metrics endpoints, or bind them to localhost or a separate port not exposed by the Service.
7. **Fix SSRF exposure** in internet-facing services with outbound allowlists and an egress proxy.

### Phase 3 — Roll out

- **Pilot:** issue internal tokens in parallel with existing headers and log verification results in one backend.
- **Broad:** migrate backends to token verification; switch the mesh from permissive to strict mode namespace by namespace.
- **Enforce:** backends reject requests without a valid internal token; network policies default to deny.
- **Compatibility risks:** batch jobs and cron tasks that call backends directly, health checks, and third-party sidecars. **Rollback:** keep permissive mode per namespace behind a change flag; give jobs their own workload identity rather than re-opening network trust.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Request path and identity mapping | Architecture / AppSec | M |
| Gateway header stripping | Platform engineering | S |
| Internal token issuance and verification | Platform and backend developers | L |
| mTLS strict mode and authorization policies | Platform engineering | M |
| Network policies | Platform / network engineering | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Edge test:** send a request with a client-supplied identity header through the gateway in staging and confirm the backend never sees it.
- **Direct access test:** from a pod in an unrelated namespace, confirm connections to backend ports are refused.
- **Token tests:** backends reject missing, expired, wrong-audience and wrongly signed internal tokens.
- **Mesh check:** confirm peer authentication is strict in every application namespace and that authorization policies exist for each service.
- **Operational endpoints:** confirm admin and metrics endpoints return 401 or are unreachable from outside the pod.

## 8. Detection and monitoring

**Log sources:** gateway access logs, mesh telemetry with source and destination workload identity, backend authentication logs, and network flow logs.

**Key signals:**
- Backend requests whose source is not the gateway or an approved workload identity.
- Edge requests that arrive with internal identity headers already set.
- Internal token verification failures, particularly wrong-audience failures that suggest token replay across services.

```spl
index=mesh sourcetype=envoy_access destination_service="orders.orders.svc"
| where NOT match(source_principal, "^spiffe://cluster.local/ns/(gateway|billing)/")
| stats count values(path) AS paths BY source_principal, source_ip
| where count > 0
```

**Expected false positives:** health probes from the kubelet, newly deployed services not yet added to the allowlist, and operators using port-forward during incidents.

## 9. Incident response playbook

1. **Triage:** confirm whether requests reached backends without the gateway or with spoofed headers, and which identities were asserted.
2. **Contain:** apply deny-by-default network policies to the affected service, rotate any shared internal keys, and block the source.
3. **Eradicate:** add header stripping, internal token verification and strict mTLS; fix the SSRF or exposure that gave access.
4. **Recover:** review actions performed under impersonated identities, restore modified data and notify affected tenants.
5. **Lessons learned:** add the edge and direct-access tests to CI and treat network location as insufficient for authentication.

## 10. Implementation checklist

- [ ] Every place identity is derived is documented
- [ ] Gateway strips client-supplied identity headers
- [ ] Backends verify signed internal tokens with audience and expiry
- [ ] Token exchange used for downstream calls
- [ ] Mesh mTLS in strict mode with per-service authorization policies
- [ ] Network policies restrict backends to gateway and approved callers
- [ ] Admin, metrics and debug endpoints authenticated or localhost-only
- [ ] SSRF protections on internet-facing services
- [ ] Alerts on direct backend access and edge identity headers

## 11. References

- OWASP API Security Top 10 2023 — API2 Broken Authentication; API8 Security Misconfiguration
- OWASP Microservices Security Cheat Sheet
- NIST SP 800-207 — Zero Trust Architecture
- NIST SP 800-204 — Security Strategies for Microservices-based Application Systems
- IETF RFC 8693 — OAuth 2.0 Token Exchange
- Istio documentation — Peer authentication and authorization policy
- Kubernetes documentation — Network policies
