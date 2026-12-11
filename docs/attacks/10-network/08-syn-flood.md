# SYN flood

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [Slowloris / slow DoS](../16-denial-of-service/01-slowloris-slow-dos.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [TCP sequence prediction / session hijacking](../06-protocol-link-layer/04-tcp-sequence-prediction-session-hijacking.md)
> **Standards:** CWE-400 / MITRE ATT&CK T1499.001 / CAPEC-482

## 1. Summary

A SYN flood sends a high rate of TCP SYN packets, usually from spoofed sources, and never completes the handshake, filling the server's queue of half-open connections so legitimate clients cannot connect. A modest packet rate can take down an unprotected host. The most important control is SYN cookies (on by default in Linux) so the server holds no state for half-open connections, combined with upstream DDoS protection that terminates or validates TCP before it reaches the origin.

## 2. How the attack works

A flood of half-open TCP connections exhausts the server's connection table so legitimate clients cannot connect.

The attacker sends SYNs with spoofed sources and never completes the handshake, filling the backlog; a relatively small rate can deny service to an unprotected host. For each SYN the server allocates a request entry and retransmits SYN-ACKs to the (spoofed, non-responding) source until a timeout, so entries linger. When the SYN backlog is full, new connection attempts are dropped. SYN cookies encode the connection parameters into the SYN-ACK sequence number so no state is stored until the client's ACK returns, and SYNPROXY or load balancers complete the handshake on the server's behalf. Spoofed sources also make blocking by IP ineffective, which is why stateless validation and upstream capacity matter more than blocklists.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker or botnet sends SYNs with spoofed sources"] --> A2["Packets reach edge and server"]
    A2 --> A3["Server allocates half-open entries and retransmits SYN-ACK"]
    A3 --> A4["SYN backlog full"]
    A4 --> A5["Legitimate connections dropped"]
    C1["Upstream DDoS protection, CDN or LB terminates TCP"] -.blocks.-> A2
    C2["SYNPROXY validates handshake at edge"] -.blocks.-> A3
    C3["SYN cookies, larger backlog, fewer SYN-ACK retries"] -.blocks.-> A4
    C4["Per-source SYN rate limits with hashlimit or nft meters"] -.blocks.-> A2
    D1["Detect: Possible SYN flooding kernel log, ListenDrops, SyncookiesSent, Shield DDoSDetected"] -.detects.-> A4
```

## 4. Threat model

- **Preconditions:** TCP service reachable from attacker-controlled sources; host without SYN cookies or with small backlogs; no upstream scrubbing; attacker able to spoof source addresses (networks lacking BCP 38) or controlling a botnet.
- **Assets at risk / impact:** Availability of TCP services (web, APIs, mail, VPN gateways); stateful firewalls and load balancers whose own connection tables can be exhausted.
- **Affected environments:** Internet-facing Linux/Windows servers, on-premises firewalls and load balancers, VPN concentrators, cloud instances with public IPs that are not behind a managed load balancer.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Kernel | `tcp_syncookies=1`, larger `tcp_max_syn_backlog` and `somaxconn`, lower `tcp_synack_retries` | Prevent | P1 |
| Application | Larger listen backlog (nginx `backlog=`) | Prevent | P2 |
| Edge | netfilter SYNPROXY | Prevent | P2 |
| Architecture | LB/CDN that terminates TCP with DDoS protection | Prevent | P1 |
| Edge | Per-source SYN rate limits where clients are known | Prevent | P3 |
| Firewall | Stateful firewall SYN-flood protection / connection limits | Prevent | P2 |
| Monitoring | Kernel and `nstat` counters, provider DDoS metrics | Detect | P1 |
| Process | DDoS runbook with provider escalation | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify every Internet-reachable TCP listener and whether it sits behind a load balancer/CDN or directly on a public IP.
- Collect current kernel values: `sysctl net.ipv4.tcp_syncookies net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_synack_retries net.core.somaxconn`.
- Check application backlogs (`ss -ltn` Send-Q column) and firewall connection-table sizes.
- Confirm DDoS service coverage and contacts.

### Phase 2 — Implement

1. Linux kernel: keep `net.ipv4.tcp_syncookies=1`, raise `tcp_max_syn_backlog` and `net.core.somaxconn`, and lower `tcp_synack_retries`:

```bash
# /etc/sysctl.d/60-synflood.conf (apply with: sysctl --system)
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_synack_retries = 2
net.core.somaxconn = 4096
```

2. Raise the application listen backlog too (it is capped by `somaxconn`):

```nginx
server {
    listen 443 ssl backlog=4096;
}
```

3. On Linux edge/firewall hosts, use netfilter `SYNPROXY` (iptables target or nftables `synproxy` statement) to validate handshakes before they reach the service:

```conf
table ip filter {
  chain prerouting_raw {
    type filter hook prerouting priority raw; policy accept;
    tcp dport 443 tcp flags syn notrack
  }
  chain input {
    type filter hook input priority filter; policy accept;
    tcp dport 443 ct state invalid,untracked synproxy mss 1460 wscale 7 timestamp sack-perm
    ct state invalid drop
  }
}
```

SYNPROXY also requires `net.netfilter.nf_conntrack_tcp_loose = 0` so unmatched ACKs are treated as invalid.

4. Front Internet services with load balancers/CDNs that terminate TCP (AWS ALB/NLB/CloudFront with Shield Standard, Azure Front Door, Cloud Armor), and restrict the origin to accept traffic only from them.
5. Per-source SYN rate limits with `hashlimit` or nftables meters where clients are known (for example partner APIs):

```bash
iptables -A INPUT -p tcp --syn --dport 443 -m hashlimit \
  --hashlimit-name syn443 --hashlimit-mode srcip \
  --hashlimit-above 50/second --hashlimit-burst 100 -j DROP
```

6. On stateful firewalls, enable the vendor's SYN-flood protection (SYN cookie / proxy mode) with thresholds sized to normal peak.
7. Windows Server: SYN attack protection is built into the TCP/IP stack and enabled by default in modern versions; verify no legacy registry overrides remain.

### Phase 3 — Roll out

- **Pilot:** Apply sysctl changes on one node pool behind the LB and observe connection metrics.
- **Broad:** Roll via configuration management (Ansible, cloud-init, image baking).
- **Enforce:** Image baseline and compliance check for the sysctl values; ban public IPs on instances that should sit behind an LB (policy as code).
- **Compatibility risks:** SYN cookies drop some TCP options on older kernels; SYNPROXY needs correct MSS/wscale values matching the backend; aggressive per-source limits hurt clients behind large NATs. **Rollback:** remove the sysctl drop-in and `sysctl --system`; flush the SYNPROXY rules.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Kernel and app backlog tuning | SRE / system administrators | S |
| SYNPROXY on edge hosts | Network engineering | M |
| LB/CDN fronting of public services | Platform engineering | M |
| Firewall SYN protection | Network security | S |
| Monitoring and runbook | SRE / SOC | S |

## 7. Verification and testing

- `sysctl net.ipv4.tcp_syncookies net.ipv4.tcp_max_syn_backlog` shows the values, and `ss -ltn` shows the expected listen backlog (Send-Q).
- `nft list ruleset | grep synproxy` confirms SYNPROXY rules are loaded.
- Infrastructure tests (e.g. InSpec/Goss) assert sysctl values on every image:

```yaml
# goss.yaml
kernel-param:
  net.ipv4.tcp_syncookies:
    value: "1"
  net.ipv4.tcp_synack_retries:
    value: "2"
```

- Load testing in an isolated, authorized environment (or through the DDoS provider's approved testing programme) confirms connection success rates stay acceptable under SYN load.

## 8. Detection and monitoring

- **Log sources:** Kernel log (`journalctl -k`), `nstat`/`netstat -s` counters exported to metrics (node_exporter `node_netstat_TcpExt_*`), firewall logs, CloudWatch `AWS/DDoSProtection`, LB metrics.
- **Key signals:** Kernel log "TCP: request_sock_TCP: Possible SYN flooding on port … Sending cookies", rising `TcpExtListenDrops`/`TcpExtSyncookiesSent`, a high `ss -n state syn-recv` count, and Shield `DDoSDetected` CloudWatch metrics.
- **Example detection (Prometheus alert rule):**

```yaml
groups:
- name: synflood
  rules:
  - alert: TcpSynFloodSuspected
    expr: rate(node_netstat_TcpExt_SyncookiesSent[5m]) > 100
      or rate(node_netstat_TcpExt_ListenDrops[5m]) > 50
    for: 2m
    labels: { severity: page }
    annotations:
      summary: "SYN cookies or listen drops rising on {{ $labels.instance }}"
```

- **Expected false positives:** Flash crowds after a launch, slow applications that do not `accept()` fast enough (also cause ListenDrops), health-check storms.

## 9. Incident response playbook

1. **Triage:** Confirm SYN-dominant traffic (`ss -n state syn-recv | wc -l`, NetFlow SYN ratio) versus application overload; identify targeted IPs/ports.
2. **Contain:** Engage upstream protection (enable always-on mitigation, contact the provider's response team), apply SYNPROXY or firewall SYN protection, move the service behind a CDN/LB if exposed directly.
3. **Eradicate:** Since sources are usually spoofed, focus on absorbing rather than blocking; work with ISPs on filtering if the attack is concentrated.
4. **Recover:** Verify connection success and latency return to baseline; scale backends if needed; keep mitigation on for a cooling-off period.
5. **Lessons learned:** Remove direct public exposure, tune thresholds, update the runbook and contacts.

## 10. Implementation checklist

- [ ] All public TCP listeners inventoried
- [ ] `tcp_syncookies=1` on every host
- [ ] `tcp_max_syn_backlog`, `somaxconn`, `tcp_synack_retries` tuned and baked into images
- [ ] Application listen backlogs raised (nginx `backlog=`)
- [ ] Public services behind LB/CDN with DDoS protection
- [ ] Origins accept traffic only from the LB/CDN
- [ ] SYNPROXY or firewall SYN protection on edge hosts
- [ ] Per-source SYN rate limits where clients are known
- [ ] Alerts on SyncookiesSent/ListenDrops and provider DDoS metrics
- [ ] DDoS runbook with provider contacts tested

## 11. References

- RFC 4987, TCP SYN Flooding Attacks and Common Mitigations
- Linux kernel documentation: ip-sysctl (tcp_syncookies, tcp_max_syn_backlog, tcp_synack_retries)
- netfilter/nftables wiki: Synproxy
- AWS Best Practices for DDoS Resiliency (whitepaper)
- Azure DDoS Protection documentation; Google Cloud Armor documentation
- NIST SP 800-189, Resilient Interdomain Traffic Exchange: BGP Security and DDoS Mitigation
- MITRE ATT&CK T1499.001 Endpoint Denial of Service: OS Exhaustion Flood
