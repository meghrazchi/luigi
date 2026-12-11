# DNS cache poisoning

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [DNS cache poisoning / spoofing (protocol)](../06-protocol-link-layer/06-dns-cache-poisoning-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [DNS tunneling](../10-network/04-dns-tunneling.md), [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [BGP hijacking](../10-network/12-bgp-hijacking.md)
> **Standards:** CWE-345 / CAPEC-142

## 1. Summary

DNS cache poisoning tricks a recursive resolver into accepting and caching a forged answer, so every client of that resolver is sent to an attacker-chosen IP until the record expires. It scales a single successful injection to an entire user population and enables credential theft, malware delivery and interception. The most important control is DNSSEC validation on all recursive resolvers (and signing your own zones), combined with modern resolver software that maximizes query entropy.

## 2. How the attack works

A forged DNS response is accepted and cached by a resolver, sending users to attacker IPs.

By guessing the transaction ID and source port (or racing the real reply), the attacker injects a bogus record. The Kaminsky technique poisoned whole domains by triggering queries for random non-existent names and injecting forged referrals for the parent domain, and fragmentation and side-channel variants (for example forcing IP fragmentation of the real answer, or inferring the source port through ICMP rate-limit side channels) revived the attack despite port randomization. A resolver that validates DNSSEC rejects records whose signatures do not chain to a trust anchor, which defeats injection regardless of how the forged packet was delivered. Off-path attackers need the resolver to accept recursion from them or to be triggered by a client, so open recursion and weak entropy make poisoning much easier.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker triggers resolver lookup"] --> A2["Floods forged responses guessing TXID and port"]
    A2 --> A3["Forged record accepted before real answer"]
    A3 --> A4["Record cached and served to all clients"]
    A4 --> A5["Users routed to attacker IP"]
    C1["Recursion restricted to internal clients"] -.blocks.-> A1
    C2["Source port and 0x20 randomization, DNS cookies"] -.blocks.-> A2
    C3["DNSSEC validation, harden-glue"] -.blocks.-> A3
    C4["DoT or DoH to trusted upstream"] -.blocks.-> A2
    C5["TLS with cert validation at application"] -.blocks.-> A5
    D1["Detect: unwanted reply counters, validation failure logs"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Target resolver does not validate DNSSEC or the targeted zone is unsigned; resolver is reachable or can be triggered by the attacker; insufficient entropy (fixed source port, old software) or a usable side channel; or the attacker is on-path between resolver and authoritative servers.
- **Assets at risk / impact:** All users of the poisoned resolver; web logins, email routing (MX), software update and API endpoints; certificate issuance flows that rely on DNS-based validation.
- **Affected environments:** Enterprise recursive resolvers (BIND, Unbound, Windows DNS Server), ISP resolvers, home routers with embedded forwarders, cloud VPC resolvers when forwarding to third parties, your public authoritative zones (if unsigned).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Resolver | DNSSEC validation enabled | Prevent | P1 |
| Zone | Sign own zones and publish DS at registrar | Prevent | P1 |
| Resolver | Current software with source-port randomization and DNS cookies | Prevent | P1 |
| Resolver | Recursion restricted to internal ACLs | Prevent | P1 |
| Resolver | 0x20 randomization, `harden-glue`, `harden-dnssec-stripped` | Prevent | P2 |
| Windows DNS | Socket pool and cache locking at 100% | Prevent | P2 |
| Transport | Forward to trusted upstreams over DoT/DoH | Prevent | P2 |
| Monitoring | Unwanted-reply and validation-failure alerts | Detect | P2 |
| Process | Cache flush and zone integrity runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all recursive resolvers and forwarders (including branch routers and domain controllers running DNS); record software and version.
- Check whether each validates DNSSEC: `dig +dnssec isc.org @resolver` should show the `ad` flag.
- Check whether each is reachable from outside the intended client range (authorized external query test).
- Check whether your public zones are signed: `dig DS yourdomain.example +short`.

### Phase 2 — Implement

1. Turn on DNSSEC validation in resolvers. BIND:

```conf
options {
    dnssec-validation auto;
    recursion yes;
    allow-recursion { internal; };
    allow-query-cache { internal; };
};
```

2. Unbound: trust anchor, hardening, recursion ACL, and DoT forwarding:

```conf
server:
  auto-trust-anchor-file: "/var/lib/unbound/root.key"
  harden-glue: yes
  harden-dnssec-stripped: yes
  use-caps-for-id: yes
  unwanted-reply-threshold: 10000
  access-control: 10.0.0.0/8 allow
forward-zone:
  name: "."
  forward-tls-upstream: yes
  forward-addr: 9.9.9.9@853#dns.quad9.net
```

3. Windows DNS Server: enable DNSSEC validation (server properties, Advanced, "Enable DNSSEC validation for remote responses"), keep socket pool and cache locking at maximum:

```powershell
Set-DnsServerCache -LockingPercent 100
dnscmd /Config /SocketPoolSize 10000
Restart-Service DNS
Get-DnsServerCache | Select-Object LockingPercent
```

4. Keep resolver software current (source-port randomization and DNS cookies per RFC 7873 are on by default in modern BIND/Unbound).
5. Sign your own zones and publish the DS record at the registrar (Route 53 DNSSEC signing with a KMS key, Azure/Cloudflare DNSSEC). Route 53 example:

```bash
aws route53 create-key-signing-key --hosted-zone-id Z123EXAMPLE \
  --key-management-service-arn arn:aws:kms:us-east-1:111122223333:key/EXAMPLE \
  --name ksk1 --status ACTIVE --caller-reference ksk1-$(date +%s)
aws route53 enable-hosted-zone-dnssec --hosted-zone-id Z123EXAMPLE
aws route53 get-dnssec --hosted-zone-id Z123EXAMPLE   # copy DS to registrar
```

6. Enable Route 53 Resolver DNSSEC validation in AWS VPCs (`aws route53resolver update-resolver-dnssec-config --resource-id vpc-... --validation ENABLE`).
7. Forward to trusted upstreams over DoT/DoH rather than plaintext to arbitrary ISP resolvers.

### Phase 3 — Roll out

- **Pilot:** Enable validation on one resolver pair serving IT staff; monitor SERVFAIL rates for a week.
- **Broad:** Roll out to all resolvers; for zone signing, sign in the DNS provider first, verify with DNSViz, then publish DS at the registrar.
- **Enforce:** Add configuration checks to config management; block outbound UDP/TCP 53 from anything but the resolvers.
- **Compatibility risks:** Mis-signed third-party zones return SERVFAIL (use negative trust anchors, e.g. `rndc nta`, temporarily); internal split-horizon zones under a signed public parent need care; publishing a wrong DS makes your zone unresolvable for validators. **Rollback:** disable validation on the resolver; for zone signing, remove the DS at the registrar first and wait for the DS TTL before unsigning.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Resolver inventory and upgrade | Infrastructure / DNS team | M |
| Enable DNSSEC validation | DNS team | S |
| Sign public zones and publish DS | DNS team with registrar owner | M |
| Restrict recursion and egress | Network security | S |
| Monitoring and alerting | SOC / detection engineering | S |

## 7. Verification and testing

- `dig +dnssec example.com @resolver` shows the `ad` flag.
- A deliberately broken-DNSSEC test domain (for example a public "dnssec-failed" test zone) returns SERVFAIL.
- `dig DS yourdomain.example +short` confirms your zone's DS is published; DNSViz shows a complete chain of trust.
- From an external vantage point (authorized), a recursive query to your resolvers returns REFUSED.
- `unbound-control get_option use-caps-for-id` returns `yes`; `named-checkconf -p | grep dnssec-validation` shows `auto`.
- CI/config tests: a Molecule/Ansible test asserting the resolver config contains the hardening options.

## 8. Detection and monitoring

- **Log sources:** `unbound-control stats` counters, BIND `dnssec` and `lame-servers` log categories, Windows DNS Server analytic/audit logs, Zeek `dns.log`, registrar/DNS-provider change logs.
- **Key signals:** Rising `unwanted.replies` (unsolicited answers), DNSSEC validation failures for your own zones, sudden changes in the answer for high-value names (login, mail, update hosts), many responses with mismatched TXIDs.
- **Example detection (Zeek dns.log, SPL, high-value name answer drift):**

```text
index=zeek sourcetype=zeek_dns query IN ("login.example.com","mail.example.com","updates.example.com")
| mvexpand answers
| lookup approved_dns_answers query answers OUTPUT approved
| where isnull(approved)
| stats count values(id.orig_h) as resolvers by query answers
```

- **Expected false positives:** CDN or cloud load balancers rotating IPs (maintain approved ranges by ASN or CIDR), legitimate DNS migrations.

## 9. Incident response playbook

1. **Triage:** Confirm a bad cached answer: compare `dig name @resolver` to `dig name @authoritative`; record TTL and time first seen.
2. **Contain:** Flush the affected name on all resolvers (`rndc flushname name`, `unbound-control flush name`, `Clear-DnsServerCache`), temporarily block the malicious IPs at proxies and firewalls.
3. **Eradicate:** Patch or upgrade the resolver, enable validation and close open recursion; if the authoritative zone or registrar account was altered, restore records and secure the account with MFA and registrar lock.
4. **Recover:** Identify users who resolved the poisoned name in the window (resolver/proxy logs), reset their credentials and sessions, and scan endpoints that may have downloaded content.
5. **Lessons learned:** Close the gap (unsigned zone, non-validating resolver), add answer-drift monitoring for critical names.

## 10. Implementation checklist

- [ ] All recursive resolvers inventoried and on supported versions
- [ ] DNSSEC validation enabled on every resolver (BIND, Unbound, Windows, Route 53 Resolver)
- [ ] Recursion and cache access restricted to internal ACLs
- [ ] `use-caps-for-id`, `harden-glue`, `harden-dnssec-stripped` set on Unbound
- [ ] Windows DNS cache locking 100% and socket pool sized
- [ ] Public zones signed and DS published, verified with DNSViz
- [ ] Upstream forwarding over DoT/DoH to trusted providers
- [ ] Outbound DNS restricted to resolvers
- [ ] Alerts on unwanted replies and validation failures for own zones
- [ ] Cache-flush and registrar-compromise runbook documented

## 11. References

- NIST SP 800-81-2, Secure Domain Name System (DNS) Deployment Guide
- ISC BIND 9 Administrator Reference Manual (DNSSEC validation, Response Rate Limiting)
- NLnet Labs Unbound documentation (unbound.conf)
- Microsoft documentation: DNSSEC in Windows Server; DNS socket pool and cache locking
- AWS documentation: Configuring DNSSEC signing in Amazon Route 53; Route 53 Resolver DNSSEC validation
- RFC 4033-4035 (DNSSEC), RFC 7873 (DNS Cookies), RFC 5452 (Measures for Making DNS More Resilient against Forged Answers)
- CAPEC-142 DNS Cache Poisoning
