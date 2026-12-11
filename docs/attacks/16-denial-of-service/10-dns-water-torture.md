# DNS water torture

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** High · **Related:** [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [DNS tunneling](../10-network/04-dns-tunneling.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [HTTP application-layer flood](../16-denial-of-service/05-http-application-layer-flood.md)
> **Standards:** CWE-400 / MITRE ATT&CK T1499.002 Service Exhaustion Flood

## 1. Summary

DNS water torture (also called a random or pseudo-random subdomain attack, PRSD) floods resolvers with queries for unique, non-existent names under a victim domain, such as random labels prepended to the zone. Because every name is new, caches never answer, so each query is forwarded to the victim's authoritative servers, exhausting them and also the recursive resolvers in between. The controls that matter most are resolver-side limits on outstanding fetches per zone and per server combined with aggressive use of DNSSEC-validated negative caching, plus authoritative capacity behind an anycast DDoS provider.

## 2. How the attack works

A botnet (often compromised home routers or IoT devices) sends queries such as `<random>.victim.example` to the open or ISP resolvers it normally uses. The queries look like ordinary lookups from legitimate clients, so source-based blocking at the resolver is hard.

In depth:
- **Cache bypass.** Each random label produces a cache miss, so the resolver must perform a fresh recursion to the authoritative servers. Negative caching (RFC 2308) only caches the exact name that returned NXDOMAIN, which does not help when every name is new.
- **Two victims.** The authoritative servers receive the full query volume and may stop answering legitimate names. Recursive resolvers accumulate outstanding queries waiting on the slow authoritative side, filling their client and fetch tables, and begin to fail lookups for all domains — collateral damage for every ISP customer.
- **Retry amplification.** When authoritative servers slow down, resolvers time out and retry against other nameservers, increasing load further.
- **Real-world context.** Random-subdomain floods have been reported against ISPs and DNS providers since around 2014, and the 2016 Mirai-driven attacks on a large managed DNS provider were widely reported to include this pattern.
- **Related variants.** NXNSAttack (2020) abused referral handling to multiply resolver work; it is fixed by resolver updates that limit referral fan-out, a reminder to keep resolver software current.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Botnet sends queries for random subdomains"] --> B["Recursive resolver cache miss on every name"]
    B --> C["Resolver recurses to victim authoritative servers"]
    C --> D["Authoritative servers overloaded"]
    D --> E["Timeouts and retries fill resolver fetch tables"]
    E --> F["Legitimate lookups fail for victim and other domains"]
    ACL["Resolver ACLs, no open recursion"] -.blocks.-> A
    NSEC["Aggressive NSEC caching RFC 8198"] -.blocks.-> B
    FPZ["fetches-per-zone and fetches-per-server limits"] -.blocks.-> E
    ANY["Anycast authoritative with DDoS provider"] -.blocks.-> D
    RRL["Authoritative response rate limiting"] -.blocks.-> D
    B --> M1["Detect: NXDOMAIN ratio and unique labels per zone"]
    E --> M2["Detect: recursive-clients and SERVFAIL spikes"]
```

## 4. Threat model

- **Preconditions:** attacker controls many query sources (botnet, open resolvers); target zone has authoritative capacity that can be exceeded; resolvers lack per-zone fetch limits; zone not DNSSEC-signed or resolvers not using aggressive NSEC.
- **Assets at risk / impact:** availability of the victim's domain (web, mail, APIs, SSO), recursive resolver service for all users of an ISP or enterprise, and DNS provider costs.
- **Affected environments:** ISP and enterprise recursive resolvers (BIND, Unbound, PowerDNS Recursor, Windows DNS), self-hosted authoritative servers, cloud DNS zones with per-query billing.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Resolver | Restrict recursion to own clients (`allow-recursion`, `access-control`) | Prevent | P1 |
| Resolver | Per-zone and per-server outstanding fetch limits | Prevent | P1 |
| Resolver | Aggressive NSEC/NSEC3 caching (RFC 8198) | Prevent | P1 |
| Resolver | Client and query-table sizing, current software versions | Prevent | P2 |
| Authoritative | Anycast, multiple providers, DDoS-protected managed DNS | Prevent | P1 |
| Authoritative | DNSSEC signing so resolvers can synthesize NXDOMAIN | Prevent | P2 |
| Authoritative | Response rate limiting (RRL) | Prevent | P2 |
| Network | Block outbound DNS from clients except to approved resolvers | Prevent | P2 |
| Monitoring | NXDOMAIN ratio, unique-subdomain cardinality per zone, SERVFAIL rate | Detect | P1 |
| Response | Per-zone rate limit or temporary filtering playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all recursive resolvers and their software versions; confirm none answer recursive queries from the internet.
- Record current values of fetch limits, client limits, and whether aggressive NSEC is enabled.
- List authoritative zones, their hosting (self-hosted vs managed), anycast coverage, and whether they are DNSSEC-signed.
- Baseline normal NXDOMAIN ratio and per-zone query rates from resolver logs or `dnstap`.

### Phase 2 — Implement

1. **Close recursion.** Allow recursion only from internal or customer prefixes.
2. **BIND resolver limits.** `fetches-per-zone` caps simultaneous outstanding fetches per domain; `fetches-per-server` adapts per authoritative server based on its responsiveness; `recursive-clients` bounds concurrent recursive clients. `synth-from-dnssec` enables aggressive use of validated NSEC records.

```text
// named.conf (resolver)
acl clients { 10.0.0.0/8; 192.168.0.0/16; };
options {
    recursion yes;
    allow-recursion { clients; };
    allow-query-cache { clients; };
    dnssec-validation auto;
    synth-from-dnssec yes;
    recursive-clients 10000;
    fetches-per-zone 200 drop;
    fetches-per-server 400 drop;
};
```

3. **Unbound resolver limits.** `aggressive-nsec` uses NSEC/NSEC3 to answer for non-existent names; `ratelimit` limits queries per second sent to any one zone's authoritative servers; `ip-ratelimit` limits per client IP.

```text
# unbound.conf (server: section)
server:
    access-control: 0.0.0.0/0 refuse
    access-control: 10.0.0.0/8 allow
    aggressive-nsec: yes
    harden-dnssec-stripped: yes
    ratelimit: 1000
    ip-ratelimit: 200
    num-queries-per-thread: 4096
    serve-expired: yes
```

4. **Sign authoritative zones with DNSSEC** so validating resolvers with aggressive NSEC can answer random names locally. NSEC3 with opt-out or "white lies" online signing may limit this benefit; check your provider's behaviour.
5. **Authoritative capacity.** Host zones on at least two anycast DNS providers or a DDoS-protected managed service; keep self-hosted primaries hidden.
6. **Authoritative RRL** (BIND) slows abusive response patterns; note it primarily targets reflection, so tune it conservatively.

```text
options {
    rate-limit {
        responses-per-second 20;
        nxdomains-per-second 10;
        window 5;
    };
};
```

7. **Egress control.** Firewall outbound UDP/TCP 53 (and DoT 853) from client networks to approved resolvers only, which limits compromised internal devices.
8. **Windows DNS Server** (2016+) supports response rate limiting via `Set-DnsServerResponseRateLimiting`; enable recursion only on internal-facing servers.

### Phase 3 — Roll out

- **Pilot:** enable limits on one resolver pair in log-only or high-threshold mode; compare dropped fetches against baseline.
- **Broad:** apply tuned limits to all resolvers; enable aggressive NSEC everywhere DNSSEC validation is on.
- **Enforce:** monitor and tighten thresholds; move critical zones to multi-provider anycast.
- **Compatibility risks:** low `fetches-per-zone` values can throttle legitimately popular zones such as CDN or SaaS domains; RRL can drop responses for large NAT pools. **Rollback:** raise limits or exempt specific zones; keep prior `named.conf`/`unbound.conf` under version control.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Resolver hardening and limits | DNS / network operations | M |
| DNSSEC signing of zones | DNS operations | M |
| Multi-provider anycast DNS | Network architecture | M |
| Egress DNS firewall rules | Network security | S |
| Detection and dashboards | SOC / detection engineering | S |

## 7. Verification and testing

- **Config checks:** `named-checkconf -p | grep -E "fetches-per|synth-from-dnssec"` and `unbound-checkconf`; `unbound-control get_option aggressive-nsec`.
- **Open recursion:** from an external host, confirm a recursive query for an unrelated domain is refused.
- **Runtime stats:** `rndc stats` and `unbound-control stats_noreset` expose counters for dropped or rate-limited fetches; confirm they increment only under test load.
- **Load test:** in an authorized, in-scope lab with a test zone you own, generate random-subdomain queries at a controlled rate and confirm per-zone limits engage while lookups for other zones keep succeeding.
- **DNSSEC:** `delv` or `dig +dnssec` confirms zones validate.

## 8. Detection and monitoring

**Log sources:** resolver query logs or `dnstap`, Zeek `dns.log`, BIND/Unbound statistics, authoritative provider analytics, NetFlow for UDP 53.

**Key signals:** sudden rise in NXDOMAIN responses concentrated on one parent zone; high count of unique leftmost labels per zone; growing recursive-client counts; SERVFAIL spikes; authoritative query rate far above baseline.

```spl
index=dns sourcetype=zeek:dns rcode_name=NXDOMAIN
| rex field=query "^[^.]+\.(?<parent_zone>.+)$"
| bin _time span=5m
| stats count dc(query) AS unique_names dc(id.orig_h) AS clients BY _time parent_zone
| where unique_names > 5000
| sort - unique_names
```

**Expected false positives:** CDN and anti-spam services that use unique per-lookup names (DNSBL, telemetry beacons), security products that generate random labels, and misconfigured search domains.

## 9. Incident response playbook

1. **Triage:** identify the targeted parent zone and whether your resolvers, your authoritative servers, or both are affected.
2. **Contain:** apply a tighter per-zone fetch limit or a temporary response-policy rule for the attacked zone at resolvers; at the authoritative side, engage the DNS/DDoS provider for filtering and capacity.
3. **Scope:** use resolver logs to identify internal clients generating the queries (possible compromised devices) and notify or quarantine them.
4. **Eradicate:** clean infected internal devices; close any open recursion found.
5. **Recover:** remove temporary filters gradually; flush stale SERVFAIL cache entries if needed.
6. **Lessons learned:** tune thresholds, sign zones with DNSSEC, and add a second authoritative provider if a single one failed.

## 10. Implementation checklist

- [ ] No resolver offers open recursion to the internet
- [ ] BIND `fetches-per-zone` and `fetches-per-server` set, or Unbound `ratelimit` set
- [ ] `synth-from-dnssec` (BIND) or `aggressive-nsec` (Unbound) enabled with validation
- [ ] Resolver software on a current supported version
- [ ] Critical zones DNSSEC-signed
- [ ] Authoritative DNS on anycast with at least two providers
- [ ] Authoritative RRL tuned
- [ ] Client egress DNS restricted to approved resolvers
- [ ] NXDOMAIN and unique-label-per-zone alerts in SIEM
- [ ] Runbook for per-zone filtering and provider escalation

## 11. References

- RFC 8198 — Aggressive Use of DNSSEC-Validated Cache
- RFC 2308 — Negative Caching of DNS Queries
- ISC BIND 9 Administrator Reference Manual (`fetches-per-zone`, `fetches-per-server`, `rate-limit`)
- NLnet Labs Unbound `unbound.conf` documentation (`aggressive-nsec`, `ratelimit`)
- NIST SP 800-81-2 — Secure Domain Name System Deployment Guide
- CIS Benchmark for BIND DNS Server
- MITRE ATT&CK T1499.002 Service Exhaustion Flood
