# TCP sequence prediction / session hijacking

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Session hijacking (application view)](../09-authentication-session/04-session-hijacking.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Packet injection and fragmentation attacks](05-packet-injection-and-fragmentation-attacks.md), [BGP hijacking](../10-network/12-bgp-hijacking.md), [ARP spoofing / poisoning](01-arp-spoofing-poisoning.md)
> **Standards:** CWE-330 (Use of Insufficiently Random Values) / MITRE ATT&CK T1557 (Adversary-in-the-Middle)

## 1. Summary

TCP accepts any segment whose addresses, ports and sequence number fall inside the receiver's window. If sequence numbers are predictable, observable on-path, or inferable through side channels, an attacker can inject data or reset connections that the endpoints accept as genuine. Modern stacks randomize ISNs and implement challenge ACKs, so the control that matters most is **authenticated, encrypted transport (TLS, SSH, IPsec, TCP-AO)**, which makes injected segments fail integrity checks regardless of sequence-number knowledge, plus current kernels.

## 2. How the attack works

TCP uses sequence numbers to order packets. If those numbers are predictable, or if an attacker can observe them, they can inject packets that the endpoints accept as part of an established session — taking it over or injecting data.

To inject into a TCP session an attacker must produce a segment with the right source/destination, ports, and a sequence number inside the receiver's window. On old stacks with predictable initial sequence numbers this was possible blind; on-path attackers simply read the numbers. A classic use is a spoofed RST to tear a connection down, or injected data (famously used to tamper with unencrypted sessions). Off-path variants have exploited side channels (for example global rate limits such as the challenge-ACK counter behind CVE-2016-5696) to infer sequence numbers without seeing traffic.

Long-lived sessions with known endpoints — BGP and LDP between routers — are the most attractive reset targets, because tearing them down disrupts routing.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker learns 4-tuple of a session"] --> A2["Obtains sequence number - predict, observe or infer"]
  A2 --> A3["Crafts spoofed in-window segment"]
  A3 --> A4["Endpoint accepts injected data or RST"]
  A4 --> A5["Session reset, data tampering or takeover"]

  C1["Ingress filtering BCP 38 limits spoofing"] -.blocks.-> A3
  C2["RFC 6528 random ISNs, patched kernels"] -.blocks.-> A2
  C3["RFC 5961 challenge ACKs"] -.blocks.-> A4
  C4["TLS, SSH, IPsec - integrity check fails"] -.blocks.-> A5
  C5["TCP-AO or MD5 plus GTSM on BGP and LDP"] -.blocks.-> A4
  C6["Firewall TCP normalization, pf modulate state"] -.blocks.-> A3

  D1["Detect: TcpExtTCPChallengeACK spikes"] -.observes.-> A3
  D2["Detect: TCP BADAUTH, BGP ADJCHANGE flaps"] -.observes.-> A4
```

## 4. Threat model

- **Preconditions:** Knowledge of the connection 4-tuple; ability to spoof source addresses toward the target (lack of ingress filtering) or on-path visibility; an unencrypted/unauthenticated protocol for data injection; a legacy or unpatched stack for blind/off-path variants.
- **Assets at risk / impact:** Integrity of cleartext sessions (Telnet, FTP, HTTP, unauthenticated syslog), availability of long-lived sessions (BGP, LDP, database replication), command injection into legacy administrative sessions.
- **Affected environments:** Legacy hosts and embedded devices with weak ISN generation, unpatched Linux kernels (pre-4.7 without backports for CVE-2016-5696), router control planes, flat networks lacking anti-spoofing.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Transport | Replace cleartext protocols with SSH, TLS or IPsec | Prevent | P1 |
| Host stack | Current kernels with RFC 6528 ISNs and RFC 5961 challenge ACKs | Prevent | P1 |
| Host stack | Legacy workaround: large `net.ipv4.tcp_challenge_ack_limit` on unpatched kernels | Prevent | P3 |
| Routing | TCP-AO (RFC 5925) or TCP MD5 plus GTSM on BGP/LDP | Prevent | P1 |
| Firewall | TCP sequence checking/normalization; pf `modulate state` for weak hosts | Prevent | P2 |
| Edge | Anti-spoofing ingress filtering (BCP 38/84, uRPF) | Prevent | P2 |
| Monitoring | nstat counters, routing auth failures, IDS out-of-window/RST anomalies | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory cleartext TCP protocols in use (NetFlow/Zeek `conn.log` by port: 23, 21, 80, 513, 514, 389) and the systems behind them.
- Check kernel versions against vendor advisories for CVE-2016-5696 and related TCP issues; list embedded/legacy devices with unknown ISN quality.
- Audit routing sessions: which BGP/LDP neighbors lack authentication and TTL security (`show ip bgp neighbors | include password|TCP-AO|ttl`).
- Confirm firewalls have TCP normalization enabled and edges enforce uRPF/ACL anti-spoofing.

### Phase 2 — Implement

1. **Keep kernels current.** Linux uses RFC 6528 keyed-hash ISNs and RFC 5961 challenge ACKs; the CVE-2016-5696 (global challenge-ACK counter) fix landed in 4.7 and was backported. On unpatched legacy kernels, the published workaround is raising the limit to a very large value:

```ini
# /etc/sysctl.d/60-tcp-legacy.conf  (only on kernels lacking the CVE-2016-5696 fix)
net.ipv4.tcp_challenge_ack_limit = 999999999
```

2. **Move cleartext protocols** (Telnet, rlogin, FTP, plain HTTP, unauthenticated syslog/TCP) to SSH, TLS or IPsec so injected segments fail integrity checks. For syslog, use TLS transport (RFC 5425) — for example rsyslog with the `gtls` network stream driver.
3. **Protect router-to-router TCP sessions** with TCP-AO where supported, otherwise TCP MD5, plus GTSM:

```text
router bgp 65001
 neighbor 192.0.2.1 remote-as 65002
 neighbor 192.0.2.1 password <shared-secret-from-vault>
 neighbor 192.0.2.1 ttl-security hops 1
```

   Prefer TCP-AO key chains on platforms that support them (key rollover without session reset).
4. **Stateful firewalls:** keep TCP sequence checking/normalization enabled (for example Cisco ASA TCP normalizer defaults); use pf `modulate state` to re-randomize ISNs of weak hosts behind it:

```text
# pf.conf
pass in on $ext_if proto tcp to $legacy_host port 443 modulate state
```

5. **Anti-spoofing** at network edges reduces blind injection: see [Packet injection and fragmentation attacks](05-packet-injection-and-fragmentation-attacks.md) for uRPF and BCP 38 configuration.
6. **Isolate legacy devices** that cannot be fixed behind a normalizing firewall or VPN gateway.

### Phase 3 — Roll out

- **Pilot:** enable TCP-AO/MD5 on one BGP peering in a maintenance window (both sides must change simultaneously — session resets).
- **Broad:** migrate cleartext protocols application by application; enable normalization policy on firewalls per zone.
- **Enforce:** block Telnet/FTP/rlogin at internal firewalls once migrated; routing config compliance requires authentication on all external and internal peerings.
- **Compatibility risks:** MD5/AO mismatches drop routing sessions; strict normalizers can break asymmetric routing paths; `modulate state` interacts badly with some SYN-proxy setups.
- **Rollback:** remove neighbor password in coordination with the peer; revert firewall normalization per policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Kernel patching | SRE / OS engineering | S |
| Cleartext protocol migration | Application and infrastructure owners | L |
| BGP/LDP authentication and GTSM | Network engineering | M |
| Firewall normalization | Network security | S |
| Monitoring | Detection engineering / NOC | S |

## 7. Verification and testing

- `uname -r` checked against vendor advisories; `sysctl net.ipv4.tcp_challenge_ack_limit` on legacy kernels shows the workaround value.
- An authorized `nmap -O` scan of your own hosts reports TCP sequence prediction difficulty; flag any device rated as easily predictable.
- `show ip bgp neighbors | include password|TCP-AO|ttl` confirms session protection on all peers.
- Zeek/NetFlow shows no remaining cleartext protocol traffic in migrated zones.
- Firewall policy review confirms normalization is enabled (not bypassed with `tcp-state-bypass` or equivalents except where documented).

## 8. Detection and monitoring

**Log sources:** host `nstat` counters (via node exporter or agent), router syslog, IDS (Zeek/Suricata), firewall logs.

**Key signals:** spikes in `TcpExtTCPChallengeACK` / `TcpExtTCPSYNChallenge`, `%TCP-6-BADAUTH` (bad MD5/AO on routing sessions), `%BGP-5-ADJCHANGE` flaps, bursts of out-of-window segments or spurious RSTs flagged by IDS.

```text
# Prometheus alert (node_exporter netstat collector exposes TcpExt counters)
- alert: TcpChallengeAckSpike
  expr: rate(node_netstat_TcpExt_TCPChallengeACK[5m]) > 50
  for: 10m
  labels: {severity: warning}
  annotations:
    summary: "Unusual TCP challenge ACK rate on {{ $labels.instance }} - possible injection attempts"
```

**Expected false positives:** NAT devices and load balancers reusing ports, lossy mobile networks, middleboxes that rewrite sequence numbers; BADAUTH during planned key rollovers.

## 9. Incident response playbook

1. **Triage:** identify affected sessions (endpoints, ports), source of spoofed segments (IDS, NetFlow), and whether data injection or only resets occurred.
2. **Contain:** for routing sessions, verify authentication is enabled and rotate keys; block offending sources at the edge; force affected cleartext sessions to terminate.
3. **Eradicate:** migrate the targeted protocol to an authenticated transport; patch vulnerable kernels.
4. **Recover:** re-establish sessions; validate integrity of data transferred over affected cleartext sessions (configuration pushed via Telnet, files via FTP).
5. **Lessons learned:** prioritize remaining cleartext protocols; extend anti-spoofing filtering where spoofed traffic entered.

## 10. Implementation checklist

- [ ] Inventory of cleartext TCP protocols and owners
- [ ] Kernels patched for CVE-2016-5696 and successors
- [ ] Legacy kernels have the challenge-ACK workaround
- [ ] Telnet/rlogin/FTP/HTTP admin migrated to SSH/TLS
- [ ] Syslog over TLS where TCP syslog is used
- [ ] TCP-AO or MD5 on all BGP/LDP sessions
- [ ] GTSM (`ttl-security`) on directly connected peers
- [ ] Firewall TCP normalization enabled
- [ ] Weak legacy hosts behind `modulate state` or VPN
- [ ] Anti-spoofing ingress filtering at edges
- [ ] Challenge-ACK and routing auth-failure alerts
- [ ] IDS rules for spurious RST and out-of-window bursts

## 11. References

- RFC 6528 (Defending against Sequence Number Attacks)
- RFC 5961 (Improving TCP's Robustness to Blind In-Window Attacks)
- RFC 5925 (The TCP Authentication Option) and RFC 5082 (GTSM)
- RFC 2827 / BCP 38 (Network Ingress Filtering)
- RFC 5425 (TLS Transport Mapping for Syslog)
- MANRS (Mutually Agreed Norms for Routing Security) guidance
- CVE-2016-5696 vendor advisories
