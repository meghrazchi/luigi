# gRPC and Protobuf API exposure

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Shadow and zombie APIs](../19-api-security/07-shadow-and-zombie-apis.md), [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md), [Broken service-to-service authentication and gateway bypass](../19-api-security/12-broken-service-to-service-authentication-and-gateway-bypass.md), [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md)
> **Standards:** CWE-285 / CWE-306 / CWE-770 / CWE-200 / OWASP API Security Top 10 2023 API5 Broken Function Level Authorization, API4 Unrestricted Resource Consumption and API9 Improper Inventory Management

## 1. Summary

gRPC services expose every method declared in their Protobuf service definitions over HTTP/2, and many are deployed on the assumption that they are "internal" and therefore safe. When server reflection is enabled in production, when authentication and authorization are applied per service instead of per method, or when message size and stream limits are left at permissive values, any caller that reaches the port can enumerate methods and call administrative or data-heavy ones. The control that matters most is a default-deny authorization interceptor that checks every fully qualified method name against an explicit policy, combined with mTLS between services.

## 2. How the attack works

gRPC uses Protobuf schemas compiled into client and server stubs. Calls are HTTP/2 POST requests to a path of the form `/package.Service/Method`, so every method is effectively its own endpoint. The security model depends on what the server adds around the generated code.

In depth:
- **Reflection and schema discovery.** The gRPC server reflection service lets generic clients list services and download descriptors. Left enabled in production, it hands an outsider the full API surface, including methods no client uses. Even without reflection, descriptors leak through published client libraries, mobile apps and `.proto` files in public repositories.
- **Per-service instead of per-method authorization.** Teams often add one interceptor that checks "is there a valid token" and put user-facing and administrative methods (for example `ListUsers`, `DeleteTenant`, `ReindexAll`) in the same service. Any authenticated caller can then invoke the admin methods, which is BFLA in a different transport.
- **Object-level checks missing in handlers.** Request messages carry identifiers (`account_id`, `tenant_id`) in fields that handlers trust without comparing them with the caller identity, which is BOLA.
- **Plaintext and unauthenticated internal ports.** Services listen with insecure credentials on a pod or VM port that is reachable from the wider network, from other tenants, or from the internet through a misconfigured load balancer.
- **gRPC-Web and transcoding gateways.** Envoy, gRPC-Gateway or cloud API gateways translate REST or gRPC-Web into gRPC. A gateway that enforces authentication while the backend port stays directly reachable creates a bypass, and transcoding rules can expose methods that were never meant to be public.
- **Resource exhaustion.** Large maximum message sizes, unbounded streaming, many concurrent streams per connection and missing deadlines let one caller tie up memory and worker threads. HTTP/2-level issues (rapid reset) affect gRPC servers too.
- **Error detail leakage.** Rich error details and stack traces returned in status messages reveal internals.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Caller reaches gRPC port"] --> B["Lists methods via reflection or leaked proto files"]
    B --> C["Calls admin or other-tenant methods"]
    C --> D["Data exposure or destructive action"]
    A --> E["Opens unbounded streams or huge messages"]
    E --> F["Service exhaustion"]
    R["Reflection disabled in production"] -.blocks.-> B
    M["mTLS and network policy on gRPC ports"] -.blocks.-> A
    Z["Default-deny per-method authorization interceptor"] -.blocks.-> C
    L["Message size, stream and deadline limits"] -.blocks.-> E
    G["Access logs with method, peer identity and status"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** network reachability to a gRPC listener (directly or through a gateway); reflection enabled or descriptors otherwise known; authorization coarser than per method, or handlers trusting identifiers in request messages; permissive limits.
- **Assets at risk / impact:** customer and tenant data returned by internal methods, administrative operations, service availability, and lateral movement between microservices.
- **Affected environments:** microservice platforms on Kubernetes and service meshes, mobile back ends using gRPC, gRPC-Web front ends, cloud API gateways with gRPC transcoding, and internal platform APIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Transport | mTLS for all service-to-service gRPC; no insecure listeners outside localhost | Prevent | P1 |
| Authorization | Default-deny interceptor mapping each full method name to required roles or scopes | Prevent | P1 |
| Handlers | Object-level checks comparing request identifiers with the caller identity | Prevent | P1 |
| Discovery | Server reflection disabled in production or restricted to an admin listener | Prevent | P2 |
| Design | Administrative methods in separate services, ports or listeners | Prevent | P2 |
| Limits | Max receive message size, max concurrent streams, keepalive policy and mandatory deadlines | Prevent | P2 |
| Network | NetworkPolicy or security groups restricting gRPC ports to known callers | Prevent | P2 |
| Gateway | Backend ports reachable only from the gateway or mesh; transcoding rules reviewed | Prevent | P2 |
| Inventory | Proto descriptors registered in the API inventory and diffed on release | Detect | P2 |
| Monitoring | Logs of method, peer identity, status code and message size; alerts on denied methods | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory gRPC services: listeners, ports, credentials type (TLS, mTLS, insecure), whether reflection is registered, and which gateways front them.
- Extract every fully qualified method from the `.proto` files and classify it (public, internal, admin).
- Review interceptors: is authorization applied per method, and is there a default for methods not listed?
- Check configured limits: maximum receive and send sizes, concurrent streams, keepalive enforcement and whether clients must set deadlines.
- From a non-privileged network position in a test environment, confirm which gRPC ports are reachable.

### Phase 2 — Implement

1. **Enforce per-method authorization with default deny.** Keep the policy in one table so new methods fail closed until someone adds them.

```go
var methodRoles = map[string][]string{
    "/billing.v1.Invoices/GetInvoice":     {"customer", "support"},
    "/billing.v1.Invoices/ListInvoices":   {"customer", "support"},
    "/billing.v1.Admin/RebuildLedger":     {"billing-admin"},
}

func AuthzUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo,
    handler grpc.UnaryHandler) (any, error) {
    roles, ok := methodRoles[info.FullMethod]
    if !ok {
        return nil, status.Error(codes.PermissionDenied, "method not allowed")
    }
    caller, err := callerFromContext(ctx) // from verified token or mTLS peer
    if err != nil || !caller.HasAnyRole(roles) {
        return nil, status.Error(codes.PermissionDenied, "forbidden")
    }
    return handler(ctx, req)
}
```

2. **Add the equivalent stream interceptor** so server-streaming and bidirectional methods are covered as well.
3. **Check object ownership in handlers** using the caller's tenant from the verified identity, never from the request message alone.
4. **Turn off reflection in production builds** (register the reflection service only when a debug flag is set) or expose it on a separate admin listener bound to localhost.
5. **Set limits explicitly:** a maximum receive message size matched to the largest legitimate message, a cap on concurrent streams, a keepalive enforcement policy and server-side deadlines for every handler.
6. **Use mTLS.** In a service mesh, set peer authentication to strict mode and add authorization policies that list the allowed caller identities per gRPC path.

```yaml
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: billing-admin-only, namespace: billing }
spec:
  selector: { matchLabels: { app: billing } }
  action: ALLOW
  rules:
    - from: [{ source: { principals: ["cluster.local/ns/ops/sa/ledger-job"] } }]
      to: [{ operation: { paths: ["/billing.v1.Admin/*"] } }]
    - from: [{ source: { namespaces: ["frontend"] } }]
      to: [{ operation: { paths: ["/billing.v1.Invoices/*"] } }]
```

7. **Lock down gateways:** backends accept traffic only from the gateway or mesh identity, and transcoding configurations list only public methods.
8. **Return generic status messages** to external callers and keep detailed errors in server logs.

### Phase 3 — Roll out

- **Pilot:** run the authorization interceptor in log-only mode on one service and compare decisions with expected roles.
- **Broad:** switch to enforce per service, starting with services that hold customer data or admin methods; disable reflection in production images.
- **Enforce:** a CI check fails the build if a method in the `.proto` files has no entry in the policy table.
- **Compatibility risks:** debugging tools that rely on reflection, batch jobs calling admin methods without the right identity, and clients that send large messages. **Rollback:** feature-flag enforcement per service; restore reflection on an admin-only listener rather than globally.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| gRPC inventory and method classification | AppSec / service owners | M |
| Authorization interceptors and policy table | Backend developers | M |
| mTLS and mesh authorization policies | Platform engineering | M |
| Limits, deadlines and reflection changes | Backend developers | S |
| Logging and detection | SOC / detection engineering | S |

## 7. Verification and testing

- **Policy completeness test:** parse the compiled descriptors in CI and assert every full method name has a policy entry.
- **Negative integration tests:** a caller with a customer token receives `PERMISSION_DENIED` for admin methods and for another tenant's objects.
- **Reflection check:** in a staging environment, confirm the production build does not serve the reflection service.
- **Limits check:** confirm oversized messages are rejected with `RESOURCE_EXHAUSTED` and that handlers enforce deadlines.
- **Network check:** confirm backend gRPC ports are unreachable from outside the mesh or gateway subnet.

## 8. Detection and monitoring

**Log sources:** gRPC server access logs (method, peer identity, status code, sizes, latency), service mesh telemetry, gateway logs, and network flow logs for gRPC ports.

**Key signals:**
- Calls to the reflection service in production.
- Bursts of `PERMISSION_DENIED` or `UNIMPLEMENTED` from one identity across many methods, which suggests enumeration.
- Admin methods called by identities outside the expected list.
- Direct connections to backend ports that bypass the gateway.

```kql
GrpcAccessLogs
| where TimeGenerated > ago(1h)
| summarize methods = dcount(GrpcMethod),
            denied = countif(GrpcStatus in ("PERMISSION_DENIED", "UNIMPLEMENTED")),
            reflection = countif(GrpcMethod startswith "/grpc.reflection.")
    by PeerIdentity, SourceIp, bin(TimeGenerated, 10m)
| where reflection > 0 or (denied > 20 and methods > 10)
```

`GrpcAccessLogs` is a placeholder table name for your gRPC access log source.

**Expected false positives:** developers using reflection-based tools in non-production environments, new client releases calling newly added methods before the policy is updated, and health checks.

## 9. Incident response playbook

1. **Triage:** identify which methods were called by the suspicious identity, with what status codes and payload sizes; determine whether data was returned.
2. **Contain:** block the source at the network or mesh layer, revoke the caller's credentials or certificate, and disable reflection if it was exposed.
3. **Eradicate:** add missing per-method and object-level checks, move admin methods behind a separate listener, and close direct backend exposure.
4. **Recover:** restore any data changed by administrative calls, and notify affected tenants if their data was exposed.
5. **Lessons learned:** add the policy-completeness check to CI and include gRPC services in the API inventory and security testing scope.

## 10. Implementation checklist

- [ ] All gRPC services and methods inventoried and classified
- [ ] mTLS enforced; no insecure listeners beyond localhost
- [ ] Default-deny per-method authorization for unary and streaming calls
- [ ] Object-level checks use the verified caller identity
- [ ] Reflection disabled in production or limited to an admin listener
- [ ] Admin methods separated from user-facing services
- [ ] Message size, concurrent stream, keepalive and deadline limits set
- [ ] Backend ports reachable only from the gateway or mesh
- [ ] CI check that every method has a policy entry
- [ ] Alerts on reflection use, enumeration patterns and unexpected admin calls

## 11. References

- OWASP API Security Top 10 2023 — API1, API4, API5 and API9
- gRPC documentation — Authentication guide, server reflection, and performance and keepalive guidance
- Istio documentation — Authorization policy and peer authentication
- Envoy documentation — gRPC-JSON transcoder and gRPC-Web filters
- OWASP REST Security Cheat Sheet and OWASP Microservices Security Cheat Sheet
- MITRE CWE-285: Improper Authorization; CWE-306: Missing Authentication for Critical Function; CWE-770: Allocation of Resources Without Limits or Throttling
