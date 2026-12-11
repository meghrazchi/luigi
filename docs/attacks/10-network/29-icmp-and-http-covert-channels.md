# ICMP and HTTP covert channels

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [DNS tunneling](../10-network/04-dns-tunneling.md), [Overlay network and tunnel injection (GRE, VXLAN)](../10-network/28-overlay-network-and-tunnel-injection-gre-vxlan.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md), [Packet sniffing](../10-network/07-packet-sniffing.md), [Fileless malware](../11-malware-endpoint/08-fileless-malware.md)
> **Standards:** MITRE ATT&CK T1572 (Protocol Tunneling), T1095 (Non-Application Layer Protocol), T1071.001 (Web Protocols), T1048 (Exfiltration Over Alternative Protocol) / CAPEC-383 (Harvesting Usernames via Covert Channel) / CWE-200

## 1. Summary

Covert channels hide command-and-control (C2) and data exfiltration inside protocols that firewalls almost always allow out: ICMP echo payloads, and ordinary-looking HTTP/HTTPS requests and responses. Because ICMP ping and web browsing are rarely blocked outbound, malware can smuggle data in ping payloads or in HTTP headers, URIs, cookies and bodies — often to a domain-fronted or reputable-looking host — bypassing simple egress rules. The control that matters most is a default-deny egress posture that forces all web traffic through an authenticated, TLS-inspecting proxy and blocks or tightly rate-limits outbound ICMP, so that every channel is logged, inspected and anomaly-scored.

## 2. How the attack works

A covert channel reuses a legitimate protocol as a transport for attacker data. The two most common network carriers after DNS are ICMP and HTTP(S):

- **ICMP tunneling.** ICMP echo request/reply (ping) carries an arbitrary payload field. Malware encodes chunks of data (and receives commands) in that payload, so a stream of pings to an attacker host becomes a bidirectional channel. Variants use other ICMP types or the identifier/sequence fields. It works wherever outbound ICMP is permitted and uninspected.
- **HTTP(S) C2.** Beacons issue regular HTTP/HTTPS requests to an attacker server; data rides in the URI path/query, custom or standard headers (Cookie, User-Agent), or the body, and commands come back in responses. Modern frameworks shape traffic to mimic normal browsing ("malleable" profiles), use valid TLS certificates, and may use domain fronting or compromised/reputable hosts and CDNs so the destination looks benign.
- **Why it evades controls.** ICMP and web egress are usually allowed for operations and user productivity; without payload inspection, proxy enforcement or TLS inspection, the content is invisible and only metadata (timing, volume, destinations) remains. Low-and-slow beaconing keeps volume under thresholds.

Detection leans on behaviour rather than signatures: ICMP with unusually large or high-entropy payloads, asymmetric request/reply sizes, and sustained ping volume to one host; HTTP beaconing with regular intervals and jitter, rare/benign-looking user agents, long or high-entropy URIs or cookies, requests that bypass the proxy, and connections to newly registered or low-reputation domains.

Why it matters: covert channels are the backbone of real intrusions — they provide persistent C2 and a quiet exfiltration path that survives perimeter firewalls. Like [DNS tunneling](../10-network/04-dns-tunneling.md), they exploit a "known-good" protocol, so blocking the protocol outright is rarely acceptable; the defense is to force it through inspection points and detect the behavioural tells.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Malware runs on an internal host"] --> A2["Encodes data in ICMP payloads or HTTP headers, URIs and bodies"]
    A2 --> A3["Traffic leaves via allowed ICMP or web egress"]
    A3 --> A4["Reaches attacker C2, often reputable-looking or fronted"]
    A4 --> A5["Commands returned, data exfiltrated low and slow"]
    C1["Default-deny egress, outbound ICMP blocked or rate-limited"] -.blocks.-> A3
    C2["Force web through authenticated TLS-inspecting proxy"] -.blocks.-> A3
    C3["EDR blocks malware execution and non-browser web beacons"] -.blocks.-> A1
    C4["Block newly registered and low-reputation domains"] -.blocks.-> A4
    D1["Detect: ICMP payload size and entropy, beacon periodicity, rare user agents"] -.detects.-> A2
    D2["Detect: proxy-bypass egress, high-entropy URIs and cookies"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** Code execution on an internal host; outbound ICMP permitted and uninspected, and/or web egress not forced through an inspecting proxy; no payload/TLS inspection or behavioural analytics.
- **Assets at risk / impact:** Confidential data exfiltrated slowly over long periods; persistent C2 enabling further compromise and hands-on-keyboard activity; evasion of DLP and perimeter firewalls.
- **Affected environments:** Corporate endpoints and servers, segmented server networks that still have Internet egress, cloud workloads with broad egress, OT/IoT with Internet reachability, and any environment where ICMP or direct web egress is allowed without inspection.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Egress firewall | Default-deny outbound; block/rate-limit outbound ICMP echo | Prevent | P1 |
| Proxy | Force web egress through authenticated, TLS-inspecting proxy | Prevent | P1 |
| Proxy/DNS | Block newly registered, uncategorized and low-reputation domains | Prevent | P2 |
| Egress | Deny direct outbound 80/443 that bypasses the proxy | Prevent | P1 |
| Endpoint | EDR to block malware and flag non-browser processes beaconing | Prevent/Detect | P1 |
| Network | NDR/IDS analytics for beaconing and ICMP payload anomalies | Detect | P1 |
| Logging | Full proxy, firewall and ICMP flow logging with retention | Detect | P1 |
| Process | Domain sinkhole and host-isolation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Review egress rules: is outbound ICMP allowed broadly? Can hosts reach the Internet on 80/443 directly, bypassing the proxy?
- Confirm proxy coverage: which subnets/devices are forced through the proxy, and is TLS inspection enabled (with documented exclusions)?
- Baseline normal ICMP (who pings out, typical payload sizes) and normal web egress volume/destinations per host class.
- Inventory appliances/IoT/OT that make direct outbound connections and would break under default-deny.

### Phase 2 — Implement

1. **Egress firewall: default-deny plus ICMP control.** Permit only required destinations; block outbound echo, or rate-limit it so it cannot carry a channel. Linux/nftables example at an egress gateway:

```bash
# Rate-limit outbound ICMP echo to the Internet and log drops
nft add rule inet filter forward ip daddr != 10.0.0.0/8 \
  icmp type echo-request limit rate 5/second accept
nft add rule inet filter forward ip daddr != 10.0.0.0/8 \
  icmp type echo-request log prefix "ICMP-EGRESS-DROP " drop
```

2. **Force web through the proxy and deny direct egress.** Only the proxy may reach the Internet on 80/443:

```bash
iptables -A FORWARD -s 10.0.0.0/8 -d 10.20.0.10 -p tcp -m multiport --dports 80,443,3128 -j ACCEPT
iptables -A FORWARD -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -j LOG --log-prefix "WEB-BYPASS-DROP "
iptables -A FORWARD -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -j DROP
```

3. **Enable TLS inspection and content controls on the proxy** (Zscaler, Palo Alto, Squid with SSL-bump, Cisco Umbrella SWG) with a policy that blocks uncategorized/newly-registered domains and inspects headers; exclude only documented sensitive categories (banking, health) for privacy.
4. **Deny proxy auto-discovery abuse.** Push proxy settings via GPO/MDM and block [WPAD](../10-network/04-dns-tunneling.md)-style auto-config where not used, so malware cannot route around the proxy by failing discovery.
5. **Endpoint controls.** Deploy EDR and enable network telemetry; alert when non-browser processes make outbound web connections or generate ICMP streams; restrict `ping`/raw-socket use by servers that have no need.
6. **Cloud egress.** For cloud workloads, route egress through a NAT/egress firewall or secure web gateway with FQDN allow-lists; block instance ICMP egress except to the VPC; enable VPC flow logs and DNS/web firewall.

### Phase 3 — Roll out

- **Pilot:** Put egress-deny and ICMP rules in log-only mode for two weeks to find appliances and automation that rely on direct egress or ping; enable proxy TLS inspection for a pilot group.
- **Broad:** Re-point exceptions through the proxy or explicit allow-lists; expand TLS inspection; enable reputation/NRD blocking in alert mode then enforce.
- **Enforce:** Switch firewall rules to DROP; alert on `WEB-BYPASS-DROP` and `ICMP-EGRESS-DROP`; make reputation blocking enforcing.
- **Compatibility risks:** TLS inspection breaks certificate-pinned apps and some automation (allow-list those); blocking ICMP can affect path-MTU discovery (permit ICMP "fragmentation needed"/"packet too big" and "time exceeded") and monitoring that relies on ping. **Rollback:** move rules back to log-only; add proxy/firewall exceptions for validated false positives.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Egress and ICMP firewall policy | Network security | M |
| Proxy TLS inspection and content policy | Web security / proxy team | M |
| Proxy enforcement via GPO/MDM | Endpoint engineering | S |
| EDR beaconing detections | SOC / detection engineering | M |
| NDR analytics tuning | Detection engineering | M |
| Cloud egress controls | Cloud platform | M |

## 7. Verification and testing

- From a test host, confirm direct outbound 80/443 (bypassing the proxy) and outbound ICMP echo to an external address are blocked/logged, while proxied web browsing works.
- Confirm the proxy applies TLS inspection and blocks a known test category / newly-registered-domain test entry, with a log record.
- Verify `ping` to the Internet from a server either fails or is rate-limited per policy; path-MTU-related ICMP types still pass.
- In an authorized, in-scope exercise, run a benign beacon simulation (fixed-interval requests to a domain you own, and ICMP with large payloads) and confirm NDR/EDR detections fire within the expected window.
- CI/config check asserts egress firewall default-deny and proxy-only web rules exist and are in enforce mode.

## 8. Detection and monitoring

- **Log sources:** Proxy logs (full URL, headers, bytes, user agent), egress firewall logs, ICMP flow records (NetFlow/IPFIX), NDR/IDS (Zeek `conn.log`, `http.log`, `icmp`), EDR network telemetry, VPC flow logs.
- **Key signals:** ICMP echo with large or high-entropy payloads and asymmetric request/reply sizes, sustained ping volume to one external host; HTTP beaconing at regular intervals with jitter; rare or spoofed user agents; long/high-entropy URIs, cookies or headers; connections to newly registered/low-reputation domains; any `WEB-BYPASS-DROP`/`ICMP-EGRESS-DROP` hits; non-browser process making web/ICMP egress.
- **Example detection (SPL over proxy/firewall logs; HTTP beaconing by periodicity):**

```text
index=proxy sourcetype=web_proxy
| bin _time span=1m
| stats count by src_ip dest_host _time
| streamstats current=f last(_time) as prev by src_ip dest_host
| eval delta=_time-prev
| stats count avg(delta) as mean_interval stdev(delta) as jitter dc(_time) as beacons by src_ip dest_host
| where beacons > 20 AND jitter < 5 AND mean_interval > 10
```

- **Expected false positives:** Software update checks, telemetry/heartbeat services, monitoring that pings external targets, and SaaS apps with periodic sync. Baseline and allow-list known beacon-like legitimate services by destination.

## 9. Incident response playbook

1. **Triage:** Identify the host and process (EDR) generating the channel, the external destination(s), the carrier (ICMP vs HTTP/S), and an estimate of data volume and duration.
2. **Contain:** Sinkhole/block the destination domain and IP at proxy/DNS/firewall; isolate the host via EDR; block the carrier (ICMP egress) for that host/segment.
3. **Eradicate:** Remove the malware and persistence; search other hosts for the same destinations, user agents or beacon pattern (pivot on IOCs); confirm no additional egress paths exist.
4. **Recover:** Reimage if needed; assess and notify on exfiltrated data from logged volume/content; rotate credentials from the affected host and anything it could reach.
5. **Lessons learned:** Close egress gaps (direct 80/443, open ICMP, proxy bypass), add the destinations/patterns to blocklists and detections, and tune beaconing thresholds.

## 10. Implementation checklist

- [ ] Default-deny outbound egress in enforce mode
- [ ] Direct outbound 80/443 that bypasses the proxy blocked and logged
- [ ] Outbound ICMP echo blocked or tightly rate-limited (PMTU ICMP preserved)
- [ ] All web egress forced through an authenticated proxy
- [ ] Proxy TLS inspection enabled with documented privacy exclusions
- [ ] Newly-registered / uncategorized / low-reputation domains blocked
- [ ] Proxy settings pushed via GPO/MDM; WPAD abuse blocked
- [ ] EDR alerts on non-browser web/ICMP egress and beaconing
- [ ] NDR/IDS analytics for ICMP payload anomalies and HTTP beaconing
- [ ] Full proxy/firewall/ICMP flow logging with retention
- [ ] Sinkhole and host-isolation runbook documented

## 11. References

- MITRE ATT&CK T1572 Protocol Tunneling; T1095 Non-Application Layer Protocol; T1071.001 Web Protocols; T1048 Exfiltration Over Alternative Protocol
- NIST SP 800-41 Rev. 1 (Guidelines on Firewalls and Firewall Policy); NIST SP 800-53 SC-7 Boundary Protection
- CISA guidance on detecting command-and-control and protective DNS
- Zeek documentation (conn.log, http.log, icmp); vendor secure-web-gateway TLS-inspection guides (Palo Alto, Zscaler, Cisco Umbrella)
- RFC 792 (ICMP); RFC 7231 (HTTP/1.1 Semantics)
- SANS reading-room papers on ICMP tunneling and HTTP(S) beacon detection (name-only)
