# DNS rebinding

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [Dangling DNS records](../25-dns-domain/04-dangling-dns-records.md)
> **Standards:** CWE-346 / CWE-350 / CAPEC-275

## 1. Summary

DNS rebinding abuses the gap between the name a client trusts and the IP address it actually connects to. An attacker-controlled domain first resolves to a public server, then "rebinds" to an internal or loopback address, so a browser's same-origin policy, or a server-side URL check, treats requests to an internal service as if they were to the attacker's own origin. It turns any browser on the internal network (or any URL-fetching backend) into a proxy toward routers, IoT devices, developer tools, local AI or admin APIs and cloud metadata endpoints. The control that matters most is making internal services refuse requests whose `Host` header is not one of their own names, backed by authentication on every local service; resolver-level filtering of private answers and browser Private Network Access checks add defense in depth.

## 2. How the attack works

The browser's same-origin policy is keyed on scheme, host name and port, not on the IP address the name resolves to. If the IP behind a name changes while a page is open, scripts on that page can keep talking to "their own origin" even though packets now go somewhere else.

In depth:
- **Classic browser rebinding.** A victim visits a page on an attacker domain with a very short TTL. Later lookups of the same name return a private address (RFC 1918, loopback, link-local). Script on the page then reads responses from the internal service because, to the browser, it is still same-origin.
- **Multiple-answer and fast-flux variants.** The authoritative server returns both a public and a private address, or alternates them, and relies on the client falling back to the second address when the first stops answering.
- **Server-side (TOCTOU) rebinding.** An application validates a user-supplied URL by resolving the host and checking that the IP is public, then resolves again when it actually connects. The second resolution returns an internal address, bypassing SSRF allowlists. This is a common bypass of naive SSRF filters.
- **Targets.** Home and branch routers, printers, smart-home hubs, IoT cameras, local development servers (webpack/Vite dev servers, Jupyter, debuggers), desktop apps that expose a localhost HTTP API, Kubernetes dashboards, and cloud instance metadata services.

Why it matters: many internal and localhost services assume "only trusted machines can reach me" and skip authentication. Rebinding breaks that assumption without any network-level foothold. Public research has repeatedly shown real products (consumer routers, media players, cryptocurrency wallets, developer tooling) vulnerable for exactly this reason, and several frameworks added host-header checks to their dev servers after such reports.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Victim loads page on attacker domain"] --> B["Name first resolves to public IP with short TTL"]
    B --> C["Name re-resolves to private or loopback IP"]
    C --> D["Browser or backend sends request to internal service"]
    D --> E["Internal service accepts request without auth"]
    E --> F["Data read or device reconfigured"]
    R["Resolver drops private answers for public names"] -.blocks.-> C
    P["Private Network Access and Local Network Access checks"] -.blocks.-> D
    S["Resolve once and pin validated IP"] -.blocks.-> D
    H["Host header allowlist on internal services"] -.blocks.-> E
    U["Authentication on every local service"] -.blocks.-> F
    C --> D1["DNS log alert public name answered with private IP"]
    E --> D2["Access log alert unknown Host header"]
```

## 4. Threat model

- **Preconditions:** a client (browser, or a backend that fetches URLs) can be made to resolve an attacker-controlled name; the resolver passes private-range answers for public names through; the target service is reachable from that client and accepts arbitrary `Host` headers and unauthenticated requests.
- **Assets at risk / impact:** internal web consoles and APIs, device configuration (DNS settings on routers, firmware), developer machines (local dev servers, debuggers, local model or agent APIs), cloud metadata credentials via SSRF, and lateral movement into the internal network.
- **Affected environments:** corporate and home networks with browser users; IoT and OT devices; developer workstations; any server-side feature that fetches user-supplied URLs (webhooks, link previews, importers, PDF renderers); Kubernetes and cloud workloads with metadata endpoints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Service | Validate `Host` header against an allowlist of the service's own names | Prevent | P1 |
| Service | Require authentication on all internal and localhost HTTP services | Prevent | P1 |
| Application | Resolve once, validate IP, connect to that pinned IP for URL fetches | Prevent | P1 |
| Resolver | Rebind protection: dnsmasq `stop-dns-rebind`, Unbound `private-address`, BIND `deny-answer-addresses` | Prevent | P1 |
| Browser | Keep Chrome/Edge Private Network Access and Local Network Access protections enabled via policy | Prevent | P2 |
| Service | Bind local tools to loopback only, use HTTPS with a real name where possible | Prevent | P2 |
| Cloud | Enforce IMDSv2 / metadata header requirements | Prevent | P2 |
| Monitoring | Alert on public names resolving to private addresses | Detect | P2 |
| Monitoring | Alert on unexpected `Host` values in internal access logs | Detect | P3 |
| Response | Device credential reset and config review playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory internal and localhost HTTP services: admin consoles, IoT, printers, dev tools, desktop agents with local APIs. Record whether each checks `Host` and requires authentication.
- Review resolver configuration (dnsmasq, Unbound, BIND, Windows DNS, cloud resolvers, Pi-hole) for rebind protection and for internal zones that legitimately return private addresses.
- Find server-side URL fetchers (webhooks, image proxies, importers) and check whether validation and connection use the same resolved IP.
- Check browser policy baselines for any setting that relaxes Private Network Access or Local Network Access checks.

### Phase 2 — Implement

1. **Host header allowlist on every internal service.** Reject requests whose `Host` is not an expected name. In nginx, a catch-all `default_server` drops unknown hosts:

```nginx
server {
    listen 443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;   # no cert offered for unknown SNI
    return 444;                # close without response
}
server {
    listen 443 ssl;
    server_name admin.corp.example.com;
    # ... real application config
}
```

Frameworks have equivalents: Django `ALLOWED_HOSTS`, Rails `config.hosts` (HostAuthorization middleware), ASP.NET Core `AllowedHosts`, webpack-dev-server `allowedHosts`, Vite `server.allowedHosts`. Never set these to a wildcard in production.

```python
# settings.py (Django)
ALLOWED_HOSTS = ["admin.corp.example.com"]
```

2. **Authenticate local services.** Localhost APIs in desktop apps and dev tools need a per-install secret token or OS-level IPC instead of an open HTTP port; "listening only on 127.0.0.1" is not authentication.
3. **Resolver rebind protection.** Drop private-range answers for external names, with explicit exceptions for internal zones.

```ini
# dnsmasq.conf
stop-dns-rebind
rebind-localhost-ok
rebind-domain-ok=/corp.example.com/
```

```yaml
# unbound.conf (server: section)
server:
  private-address: 10.0.0.0/8
  private-address: 172.16.0.0/12
  private-address: 192.168.0.0/16
  private-address: 169.254.0.0/16
  private-address: 127.0.0.0/8
  private-address: fd00::/8
  private-address: fe80::/10
  private-address: ::ffff:0:0/96
  private-domain: "corp.example.com"
```

For BIND, use `deny-answer-addresses { 10.0.0.0/8; 172.16.0.0/12; 192.168.0.0/16; 127.0.0.0/8; } except-from { "corp.example.com"; };` in `options`.

4. **Pin resolved IPs in URL fetchers.** Resolve, validate every returned address, then connect to the validated address while sending the original `Host`/SNI.

```python
import ipaddress, socket

def resolve_public(host: str, port: int) -> str:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    addrs = {info[4][0] for info in infos}
    for a in addrs:
        ip = ipaddress.ip_address(a)
        if not ip.is_global or ip.is_multicast:
            raise ValueError(f"blocked non-public address {ip}")
    return sorted(addrs)[0]  # connect to THIS address, do not re-resolve
```

Disable redirects or re-run the same check on every redirect hop, and route fetches through an egress proxy that enforces the same policy.

5. **Browser protections.** Chrome's Private Network Access (formerly CORS-RFC1918) requires a preflight carrying `Access-Control-Request-Private-Network` before a public site can reach a private address, and Chrome's newer Local Network Access model gates such requests behind a user permission. Keep these defaults; do not deploy enterprise policies that exempt broad origins, and only allow-list specific internal origins that need it.
6. **Cloud metadata.** Require IMDSv2 (`HttpTokens=required`) on AWS and keep metadata header requirements on other clouds, so a rebound request without the token header fails.

### Phase 3 — Roll out

- **Pilot:** enable resolver rebind protection on one site in log-only fashion (review what would be blocked), and apply `Host` allowlists to the highest-value internal consoles first.
- **Broad:** push resolver config fleet-wide with `rebind-domain-ok` / `private-domain` exceptions for internal zones; update framework settings in all internal apps.
- **Enforce:** CI check that rejects wildcard `ALLOWED_HOSTS` / `allowedHosts: "all"`; vendor requirement that devices validate `Host` and require auth.
- **Compatibility risks:** split-horizon or VPN designs where public names legitimately resolve to private IPs will break until exceptions are added; some IoT apps rely on cloud names resolving to LAN devices. **Rollback:** remove the resolver directive or add a scoped exception rather than disabling protection globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Host allowlists and auth on internal services | Application / platform teams | M |
| Resolver rebind protection | Network / DNS team | S |
| IP pinning in URL fetchers | Application developers | M |
| Browser policy baseline | Endpoint engineering | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Resolver:** from a client, query a test name you control that is configured to return a private address; protected resolvers return no answer (dnsmasq logs "possible DNS-rebind attack detected"). Internal zones on the exception list still resolve.
- **Host header:** send a request to an internal service with an unexpected `Host` value and assert a 400/444 response.

```bash
curl -sk -o /dev/null -w "%{http_code}\n" \
  -H "Host: unexpected.example.net" https://10.0.5.20/   # expect 400 or connection closed
```

- **URL fetcher unit tests:** mock the resolver to return a loopback, RFC 1918, link-local and IPv4-mapped IPv6 address and assert the fetch is refused; assert that the connection uses the validated IP (no second lookup).
- **Browser:** confirm with `chrome://policy` that no policy weakens Private/Local Network Access protections.
- **Authorized testing:** an in-scope assessment using a controlled rebinding test domain against a lab network confirms the layered controls.

## 8. Detection and monitoring

**Log sources:** resolver query logs (dnsmasq, Unbound, BIND query log, Windows DNS analytical log), Zeek `dns.log`, internal web server access logs, proxy logs.

**Key signals:**
- A public (non-internal) name whose answer is a private, loopback or link-local address.
- The same name answering with both public and private addresses within a short window, or TTLs of a few seconds.
- Internal services receiving requests with external `Host` values.

```kql
// Placeholder table: DnsEvents-style schema with QueryName, IPAddresses, ClientIP
DnsEvents
| where QueryName !endswith ".corp.example.com"
| mv-expand ip = split(IPAddresses, ",")
| where ipv4_is_private(tostring(ip)) or tostring(ip) startswith "127."
| summarize count(), ips = make_set(ip) by QueryName, ClientIP, bin(TimeGenerated, 1h)
```

**Expected false positives:** public wildcard DNS services that map names to embedded IPs for development, VPN or split-horizon names, SaaS products that deliberately resolve to on-premises appliances.

## 9. Incident response playbook

1. **Triage:** identify the rebinding domain, the clients that resolved it and which internal addresses it pointed to; check access logs on those internal hosts.
2. **Contain:** block the domain on resolvers and proxies; isolate affected devices if configuration changes are suspected.
3. **Eradicate:** review and restore configuration of targeted devices (especially router DNS settings and admin accounts); reset device credentials and API tokens; apply `Host` validation and auth to the exploited service.
4. **Recover:** confirm resolver protection is active everywhere; rotate any cloud credentials if metadata endpoints were reachable.
5. **Lessons learned:** add the service type to the inventory baseline; require vendors to fix missing host validation; extend unit tests in URL fetchers.

## 10. Implementation checklist

- [ ] Inventory of internal and localhost HTTP services with auth and `Host` check status
- [ ] `Host` allowlist enforced (nginx default server, `ALLOWED_HOSTS`, `config.hosts`, `allowedHosts`)
- [ ] Authentication required on all internal and localhost services
- [ ] dnsmasq `stop-dns-rebind`, Unbound `private-address`, or BIND `deny-answer-addresses` deployed
- [ ] Internal zones listed as rebind exceptions
- [ ] URL fetchers resolve once, validate, and connect to the pinned IP
- [ ] Redirects disabled or re-validated per hop
- [ ] No browser policy weakening Private/Local Network Access
- [ ] IMDSv2 / metadata header requirement enforced
- [ ] DNS alert on public names returning private addresses
- [ ] Unit tests for private, loopback, link-local and mapped IPv6 addresses
- [ ] IR playbook covers device config review and credential reset

## 11. References

- OWASP Server-Side Request Forgery Prevention Cheat Sheet
- WICG Private Network Access specification and Chrome Local Network Access documentation
- dnsmasq manual (`stop-dns-rebind`, `rebind-domain-ok`)
- Unbound `unbound.conf` manual (`private-address`, `private-domain`)
- BIND 9 Administrator Reference Manual (`deny-answer-addresses`)
- Django, Rails and ASP.NET Core documentation on host header validation
- MITRE CAPEC-275: DNS Rebinding; CWE-346: Origin Validation Error
- RFC 1918 Address Allocation for Private Internets
