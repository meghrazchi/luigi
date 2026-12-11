# Shadow and zombie APIs

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md), [Use of components with known vulnerabilities](../17-other/09-use-of-components-with-known-vulnerabilities.md), [Dangling DNS records](../25-dns-domain/04-dangling-dns-records.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md)
> **Standards:** MITRE ATT&CK T1190 / OWASP API Security Top 10 2023 API9 Improper Inventory Management

## 1. Summary

Shadow APIs are endpoints running in production that the security team does not know about (undocumented routes, test and debug endpoints, services deployed outside the standard gateway). Zombie APIs are deprecated versions or retired services that were never actually switched off and no longer receive fixes. Both sit outside the controls applied to the "real" API, so attackers who find them meet older authentication, missing rate limits and unpatched bugs. The control that matters most is a continuously reconciled API inventory — built from gateway, traffic and code sources — combined with a lifecycle policy that forces every API to be registered, routed through a managed gateway and decommissioned on schedule.

## 2. How the attack works

Organizations publish `/api/v3`, harden it and test it, while `/api/v1` and `/api/v2` still run on the same back end with weaker checks; a mobile app from three years ago still talks to an old host; a developer exposed a debug endpoint for a migration and forgot it; a team stood up a microservice with a public load balancer that bypasses the gateway.

In depth:
- **Old versions.** Earlier API versions often lack fixes applied later (authorization checks, rate limits, field filtering), and attackers routinely try decrementing the version segment of a path or hostname.
- **Non-production exposure.** Staging, QA and dev environments reachable from the internet, often with real data copies, verbose errors and test credentials.
- **Undocumented routes.** Debug, health, metrics, admin or internal routes (for example framework actuator or profiler endpoints) shipped in production builds.
- **Gateway bypass.** Services reachable directly by IP, load-balancer hostname or alternate port, skipping the authentication and rate limiting configured at the gateway.
- **Discovery.** Attackers find these through certificate transparency logs, DNS enumeration, old mobile app versions, JavaScript bundles, public code repositories and archived documentation — all passive or low-noise techniques.
- **Why it matters.** You cannot protect, monitor or patch what you do not know exists; several large API breaches (for example at telecom and retail companies) involved test or legacy endpoints that lacked the protections of the main API.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker searches CT logs, DNS, old apps and code"] --> B["Finds undocumented or old API endpoint"]
    B --> C["Endpoint bypasses gateway or lacks current controls"]
    C --> D["Exploits weaker auth, missing limits or old bugs"]
    D --> E["Data access or service compromise"]
    I["Continuous API discovery and inventory"] -.blocks.-> B
    G["All traffic forced through managed gateway"] -.blocks.-> C
    N["Network policy blocks direct origin access"] -.blocks.-> C
    L["Version sunset and decommission process"] -.blocks.-> D
    B --> D1["Traffic to unregistered routes alert"]
    D --> D2["Calls to deprecated versions monitored"]
```

## 4. Threat model

- **Preconditions:** endpoints exist in production that are not in the inventory, not behind the gateway, or not maintained; they are reachable from the attacker's position; they lack current security controls.
- **Assets at risk / impact:** data reachable through legacy or test endpoints, credentials and configuration exposed by debug routes, and the integrity of production through unpatched services.
- **Affected environments:** organizations with many teams and microservices, multiple API versions, mobile apps with long-lived old versions, multi-cloud deployments, acquisitions and partner integrations.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | API registration required before production exposure | Prevent | P1 |
| Discovery | Continuous discovery from gateway logs, traffic, cloud assets and code | Detect | P1 |
| Architecture | All external API traffic through a managed gateway | Prevent | P1 |
| Network | Origins accept traffic only from the gateway or CDN | Prevent | P1 |
| Lifecycle | Versioning policy with deprecation headers and hard sunset dates | Prevent | P2 |
| Build | Debug, profiler and admin routes disabled in production builds | Prevent | P1 |
| Environment | Non-production environments not publicly reachable, no production data | Prevent | P2 |
| Monitoring | Alerts on traffic to unregistered routes and hosts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an initial inventory by reconciling sources: gateway route exports, OpenAPI specs in repositories, service mesh and ingress definitions, cloud load balancers and API gateways in every account and subscription, DNS zones and certificate transparency records for your domains.
- Analyze gateway and load-balancer logs for paths and hosts not present in any spec.
- List every API version still receiving traffic, with request volume and client identifiers (app version, partner ID).
- Identify internet-reachable non-production hosts and any route patterns like `/debug`, `/actuator`, `/swagger`, `/internal`, `/test` in production.

### Phase 2 — Implement

1. **Define the inventory record** for each API: owner, environment, version, data classification, authentication method, gateway, spec location, lifecycle status and sunset date. Store it in an API catalog (for example Backstage, an API management portal or the gateway's own catalog).
2. **Make registration a deployment gate.** CI/CD refuses to expose a service publicly unless it has a catalog entry and a spec.
3. **Force traffic through the gateway** and lock origins so they accept requests only from it. Example Kubernetes NetworkPolicy allowing ingress only from the gateway namespace:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: orders-api-only-from-gateway
  namespace: orders
spec:
  podSelector:
    matchLabels: { app: orders-api }
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: api-gateway }
      ports:
        - { protocol: TCP, port: 8080 }
```

4. **Detect unregistered cloud exposure** with policy as code, for example flagging public load balancers or API gateways without an inventory tag.

```rego
package api.inventory

deny[msg] {
  r := input.resource_changes[_]
  r.type == "aws_lb"
  r.change.after.internal == false
  not r.change.after.tags["api-catalog-id"]
  msg := sprintf("%s is public but has no api-catalog-id tag", [r.address])
}
```

5. **Run a deprecation lifecycle.** Announce deprecation with the `Deprecation` and `Sunset` HTTP response headers (RFC 9745 and RFC 8594), track remaining callers, then return 410 Gone and remove the route and back-end code on the sunset date.
6. **Strip debug surfaces in production.** Disable framework debug and management endpoints or bind them to an internal port (for example Spring Boot `management.server.port` on an internal interface with `management.endpoints.web.exposure.include=health`).
7. **Isolate non-production.** Put staging and dev behind VPN or zero-trust access, use synthetic data, and never reuse production credentials.
8. **Discover continuously.** Feed gateway logs and traffic mirroring into an API discovery tool or a scheduled job that diffs observed routes against specs and opens tickets for differences.

### Phase 3 — Roll out

- **Pilot:** reconcile the inventory for one business unit; fix gateway bypasses and close exposed non-production hosts.
- **Broad:** extend discovery to all cloud accounts and domains; set sunset dates for every old version.
- **Enforce:** turn on the CI/CD registration gate and the cloud policy checks in blocking mode.
- **Compatibility risks:** old mobile app versions and partners may still depend on deprecated versions; use forced-upgrade prompts and partner communication before sunset. **Rollback:** keep a deprecated version routable behind the gateway with current controls for a short, dated extension rather than leaving it unmanaged.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Initial multi-source inventory | AppSec / platform team | L |
| API catalog and registration gate | Platform engineering | M |
| Gateway-only origin access | Network / platform team | M |
| Deprecation and sunset program | API product owners | M |
| Debug-route removal and non-production isolation | Developers / DevOps | M |
| Continuous discovery and alerting | AppSec / SOC | M |

## 7. Verification and testing

- **Inventory reconciliation:** a scheduled job reports zero observed hosts or route templates that are missing from the catalog; any difference opens a ticket.
- **Origin lock:** from outside the gateway path, confirm that direct requests to origin IPs, load-balancer hostnames and alternate ports are refused.

```bash
# Expect connection refused or 403 when bypassing the gateway (authorized check)
curl -s -o /dev/null -w "%{http_code}\n" --max-time 5 https://orders-origin.internal.example.com/healthz
curl -s -o /dev/null -w "%{http_code}\n" https://api.example.com/v1/orders   # expect 410 after sunset
```

- **Debug endpoints:** CI tests against a production-configured build assert `/actuator/env`, `/debug` and similar routes return 404.
- **External attack-surface review:** an authorized, in-scope external scan of your registered domains confirms no unknown API hosts or exposed non-production environments.
- **Policy checks:** confirm the policy-as-code rule fails a test plan that adds an untagged public load balancer.

## 8. Detection and monitoring

**Log sources:** API gateway and load-balancer logs, CDN logs, DNS and certificate transparency monitoring, cloud configuration change logs (for example AWS CloudTrail, Azure Activity Log), API discovery tool alerts.

**Key signals:**
- Requests to route templates or hosts not in the catalog.
- Traffic to deprecated versions after their sunset date, or rising traffic to an old version.
- New public load balancers, API gateways or DNS records created outside the standard pipeline.
- New certificates issued for unexpected subdomains.

```spl
index=api_gateway
| lookup api_catalog route_template OUTPUT catalog_id lifecycle_status
| where isnull(catalog_id) OR lifecycle_status="retired"
| stats count dc(src_ip) AS sources values(host) AS hosts BY route_template, lifecycle_status
| sort - count
```

**Expected false positives:** routes added in a release before the catalog sync runs, health checks, and scanners hitting random paths (which should return 404 and can be filtered by status).

## 9. Incident response playbook

1. **Triage:** confirm the endpoint, its owner, what it exposes, and whether there is evidence of access by unknown clients.
2. **Contain:** block the endpoint at the gateway, CDN or security group; take down exposed non-production hosts; rotate credentials found in debug output.
3. **Scope:** review all logs for the endpoint over its lifetime to identify accessed data and callers.
4. **Eradicate:** decommission the zombie version or bring the shadow API under the gateway with current controls; remove debug routes from the build.
5. **Recover:** restore affected data, notify affected users or partners if data was exposed, and migrate remaining legitimate clients to the supported version.
6. **Lessons learned:** add the discovery source that would have found it earlier and tighten the registration gate.

## 10. Implementation checklist

- [ ] API catalog with owner, version, data class and lifecycle for every API
- [ ] Inventory reconciled from gateway, cloud, DNS, CT logs and code
- [ ] CI/CD blocks public exposure without a catalog entry and spec
- [ ] All external API traffic forced through a managed gateway
- [ ] Origins accept traffic only from the gateway or CDN
- [ ] Deprecated versions announce `Deprecation` and `Sunset` headers and have hard sunset dates
- [ ] Retired versions return 410 and their code is removed
- [ ] Debug, profiler and management routes disabled or internal-only in production
- [ ] Non-production environments not internet-reachable and use synthetic data
- [ ] Alerts on traffic to unregistered or retired routes
- [ ] Alerts on new public endpoints, DNS records and certificates outside the pipeline

## 11. References

- OWASP API Security Top 10 2023 — API9 Improper Inventory Management
- OWASP REST Security Cheat Sheet
- IETF RFC 8594 — The Sunset HTTP Header Field
- IETF RFC 9745 — The Deprecation HTTP Response Header Field
- CIS Critical Security Controls v8 — Control 1 and 2 (inventory of enterprise and software assets)
- NIST SP 800-228 — Guidelines for API Protection for Cloud-Native Systems
- Kubernetes documentation — Network Policies
