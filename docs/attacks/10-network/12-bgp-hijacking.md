# BGP hijacking

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md)
> **Standards:** RFC 6811 (BGP Prefix Origin Validation), RFC 6480 (RPKI), BCP 194 (RFC 7454) — no well-established CWE/ATT&CK/CAPEC mapping

## 1. Summary

BGP hijacking occurs when an autonomous system (AS) announces IP prefixes it does not own, maliciously or by mistake, attracting traffic destined for those addresses. It can blackhole services, enable interception, or support fraud such as stealing cryptocurrency or issuing certificates via hijacked DNS. The most important controls are publishing ROAs for your prefixes and running RPKI Route Origin Validation that drops invalid routes, together with strict prefix filtering and continuous route monitoring.

## 2. How the attack works

A malicious or mistaken BGP route announcement reroutes traffic for a prefix through the attacker.

By announcing a more specific or shorter path for someone else's IP space, an AS attracts their traffic for interception or blackholing; incidents have redirected large services and crypto exchanges. BGP routers prefer the most specific prefix and, among equals, generally the shorter AS path, and by default trust what neighbours announce. Variants include origin hijacks (announcing someone else's prefix as originated by you), more-specific hijacks, forged-origin hijacks (prepending the legitimate origin AS to defeat simple origin checks), and route leaks (re-announcing routes learned from one provider to another). RPKI origin validation stops plain origin hijacks and more-specifics beyond the ROA's `maxLength`; path-level protection (ASPA, BGPsec) is still emerging.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Rogue or misconfigured AS"] --> A2["Announces victim prefix or more-specific"]
    A2 --> A3["Neighbours accept and propagate route"]
    A3 --> A4["Traffic for victim prefix attracted to rogue AS"]
    A4 --> A5["Blackholing, interception or impersonation"]
    C1["ROAs with maxLength equal to announced length"] -.blocks.-> A2
    C2["RPKI ROV drops invalid routes"] -.blocks.-> A3
    C3["IRR prefix lists and maximum-prefix limits"] -.blocks.-> A3
    C4["End-to-end TLS and DNSSEC limit interception value"] -.blocks.-> A5
    D1["Detect: BGPalerter hijack, RPKI invalid, visibility loss"] -.detects.-> A4
```

## 4. Threat model

- **Preconditions:** Attacker controls or compromises a BGP-speaking network, or a misconfiguration occurs; upstreams/peers do not filter by IRR or RPKI; victim prefixes lack ROAs or have permissive `maxLength`.
- **Assets at risk / impact:** Reachability of all services on the prefix; confidentiality of unencrypted traffic; DNS and certificate issuance integrity (domain-validated certificates can be obtained by an attacker who receives traffic for the victim's IPs); reputation.
- **Affected environments:** Organizations with their own ASN and provider-independent space, cloud customers bringing their own IP (BYOIP), ISPs and IXP participants, and indirectly anyone relying on hijacked services.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RPKI | ROAs for every announced prefix, exact `maxLength` | Prevent | P1 |
| Routers | Route Origin Validation, drop RPKI-invalid | Prevent | P1 |
| Routers | IRR-based prefix filters (`bgpq4`) on customers/peers | Prevent | P1 |
| Routers | `maximum-prefix` on every session | Prevent | P1 |
| Routers | Session protection: TCP-AO or MD5, GTSM | Prevent | P2 |
| Community | MANRS actions, accurate IRR objects | Prevent | P2 |
| Monitoring | BGPalerter, RIPE RIS, Cloudflare Radar | Detect | P1 |
| Process | Upstream escalation contacts, more-specific counter-announcement plan | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all prefixes you announce (including BYOIP in cloud providers) and their origin ASNs.
- Check ROA status for each with RIPEstat's RPKI validation widget or your RIR portal.
- Check IRR `route`/`route6` objects and `as-set` accuracy.
- Review router configurations for missing `maximum-prefix`, inbound filters, and ROV support.

### Phase 2 — Implement

1. Create ROAs in your RIR's hosted RPKI (ARIN, RIPE NCC, APNIC, etc.) for every announced prefix, with `maxLength` equal to the announced length; include ROAs for cloud BYOIP origin ASNs as required by the provider.
2. Run Route Origin Validation: a validator (Routinator, rpki-client, FORT) feeding routers over RTR, and drop RPKI-invalid routes from peers and transit. Routinator as RTR server:

```bash
routinator init --accept-arin-rpa
routinator server --rtr 0.0.0.0:3323 --http 127.0.0.1:8323
# deploy at least two validators on separate hosts for redundancy
```

3. Router configuration (Cisco IOS-XE style):

```text
router bgp 64500
 bgp rpki server tcp 192.0.2.10 port 3323 refresh 600
 address-family ipv4 unicast
  neighbor 198.51.100.1 route-map PEER-IN in
  neighbor 198.51.100.1 maximum-prefix 1000 90 restart 15
!
route-map PEER-IN deny 10
 match rpki invalid
route-map PEER-IN permit 20
```

4. Juniper Junos equivalent policy:

```text
set routing-options validation group RPKI session 192.0.2.10 port 3323
set policy-options policy-statement RPKI-IN term invalid from validation-database invalid
set policy-options policy-statement RPKI-IN term invalid then reject
set protocols bgp group TRANSIT import RPKI-IN
set protocols bgp group TRANSIT family inet unicast prefix-limit maximum 1000000
```

5. Filter customers/peers with IRR-generated prefix lists and regenerate them automatically:

```bash
bgpq4 -4 -A -l CUST-AS64511-IN AS-CUSTOMER > /etc/netconfig/cust-64511.txt
```

6. Set `maximum-prefix` on every session, protect sessions with TCP-AO or MD5 and GTSM (`ttl-security hops 1`), and follow MANRS actions (filtering, anti-spoofing, coordination, global validation).
7. Monitor your prefixes with BGPalerter, RIPE RIS/BGPlay, Cloudflare Radar route-leak alerts, or a commercial service.

### Phase 3 — Roll out

- **Pilot:** Run the validator and tag routes with validation state but do not drop; review how many invalids you receive and whether any of your own prefixes are invalid.
- **Broad:** Create/fix all ROAs first, then enable "drop invalid" on transit and peer sessions.
- **Enforce:** Automate IRR filter regeneration and ROA checks in change pipelines.
- **Compatibility risks:** A wrong ROA makes your own prefix invalid and unreachable at validating networks; validator outage should fail open (routes revert to NotFound, not invalid). **Rollback:** remove the `match rpki invalid` deny term; correct or delete the bad ROA (propagation takes minutes to an hour).

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| ROA creation and IRR cleanup | Network engineering (RIR account holder) | S |
| Validator deployment | Network engineering | S |
| ROV and filter policies on routers | Network engineering | M |
| Prefix monitoring | NOC / security engineering | S |
| Upstream escalation agreements | Network management | S |

## 7. Verification and testing

- `show ip bgp rpki servers` / `show bgp ipv4 unicast rpki table` on routers; Junos `show validation session` and `show validation database`.
- Check your prefixes' ROA status with RIPEstat's RPKI validation widget; all should be "valid".
- Confirm a known RPKI-invalid test prefix (published by RPKI testing services) is not in your routing table.
- `show bgp neighbors <ip> | include Maximum prefixes` on every session.
- Change-pipeline test: a proposed announcement without a matching ROA fails pre-deployment checks.

## 8. Detection and monitoring

- **Log sources:** BGPalerter, RIPE RIS live feed, BGPStream, router syslog, validator logs, Cloudflare Radar alerts.
- **Key signals:** BGPalerter events (hijack, more-specific, RPKI-invalid, visibility loss) for your prefixes; router syslog `%BGP-3-MAXPFX` / max-prefix exceeded notifications; sudden traffic drop to your prefixes; RTR session loss on validators.
- **Example detection (BGPalerter configuration excerpt):**

```yaml
monitors:
  - file: monitorHijack
    channel: hijack
    name: basic-hijack-detection
  - file: monitorNewPrefix
    channel: newprefix
    name: prefix-detection
  - file: monitorRPKI
    channel: rpki
    name: rpki-monitor
  - file: monitorVisibility
    channel: visibility
    name: withdrawal-detection
    params: { thresholdMinPeers: 10 }
reports:
  - file: reportSyslog
    channels: [hijack, newprefix, rpki, visibility]
```

- **Expected false positives:** Legitimate announcements by DDoS scrubbing providers during mitigation, planned migrations, upstream traffic-engineering more-specifics (document them in `prefixes.yml`).

## 9. Incident response playbook

1. **Triage:** Confirm with multiple looking glasses / RIS which AS originates the route, scope (more-specific or exact), and affected services.
2. **Contain:** Contact the offending AS and its upstreams via NOC contacts (PeeringDB) and mailing lists; announce more-specific prefixes (down to /24 for IPv4, /48 for IPv6) if covered by your ROAs to win back traffic.
3. **Eradicate:** Ask upstreams to filter the bogus announcement; fix your own ROA or filter errors if the incident was self-inflicted.
4. **Recover:** Withdraw temporary more-specifics once the hijack ends; check for certificates issued for your domains during the window (CT logs) and for credential misuse.
5. **Lessons learned:** Tighten ROA `maxLength`, add monitoring coverage, and push peers/upstreams to deploy ROV.

## 10. Implementation checklist

- [ ] All announced prefixes and origin ASNs documented
- [ ] ROAs created for every prefix with exact `maxLength`
- [ ] IRR route objects accurate
- [ ] At least two RPKI validators running with RTR to routers
- [ ] RPKI-invalid routes dropped on transit and peer sessions
- [ ] IRR-based prefix lists generated with `bgpq4` and auto-updated
- [ ] `maximum-prefix` configured on every BGP session
- [ ] Session protection (TCP-AO/MD5, GTSM) enabled
- [ ] BGPalerter or commercial monitoring alerting NOC and security
- [ ] Hijack response runbook with upstream contacts
- [ ] MANRS actions reviewed and adopted

## 11. References

- MANRS (Mutually Agreed Norms for Routing Security) Implementation Guide
- NIST SP 800-189, Resilient Interdomain Traffic Exchange: BGP Security and DDoS Mitigation
- RFC 6480 (RPKI), RFC 6811 (Origin Validation), RFC 8210 (RPKI-to-Router Protocol v1), RFC 7454 / BCP 194 (BGP Operations and Security)
- RIR documentation: ARIN, RIPE NCC and APNIC hosted RPKI guides
- NLnet Labs Routinator documentation; OpenBSD rpki-client documentation
- BGPalerter documentation; RIPEstat documentation
