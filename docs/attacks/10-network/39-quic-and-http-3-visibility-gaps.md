# QUIC and HTTP-3 visibility gaps

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Encrypted DNS (DoH) bypass of DNS security controls](../10-network/38-encrypted-dns-doh-bypass-of-dns-security-controls.md), [ICMP and HTTP covert channels](../10-network/29-icmp-and-http-covert-channels.md), [Network visibility and east-west monitoring gaps](../10-network/46-network-visibility-and-east-west-monitoring-gaps.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md)
> **Standards:** MITRE ATT&CK T1071.001, T1572, T1573, T1048 / CWE-693

## 1. Summary

QUIC (RFC 9000) is a UDP-based transport with TLS 1.3 built in, and HTTP/3 (RFC 9114) runs on top of it; most large web platforms and browsers now use it by default. Many secure web gateways, NGFW decryption policies, DLP and IDS sensors were built for TCP and TLS, so QUIC traffic on UDP 443 is often passed uninspected, logged only as "UDP", or not logged at all. Attackers benefit directly through C2 frameworks and tunnels that speak QUIC, and indirectly because users and malware bypass URL filtering and DLP. The control that matters most is a deliberate QUIC policy: block QUIC at the egress (forcing fallback to inspected TCP/TLS) and disable it by browser policy, until each inspection point can genuinely parse and enforce on QUIC, with narrow exceptions for approved services.

## 2. How the attack works

QUIC differs from TCP plus TLS in ways that defeat legacy inspection:
- **Encrypted transport.** Almost the entire QUIC header and all payload are encrypted. Middleboxes can read only a few invariant fields; packet numbers, acknowledgements and stream data are hidden.
- **Different handshake.** The TLS 1.3 handshake travels inside QUIC CRYPTO frames. The first (Initial) packets are protected with keys any observer can derive, so a capable sensor can read the server name (SNI), but devices that do not implement this see nothing. With Encrypted Client Hello (ECH), even the SNI is hidden.
- **UDP 443.** Egress rules written as "allow TCP 443 through the proxy" often include a separate permissive UDP rule for voice, video or DNS that also lets QUIC out directly, bypassing the explicit proxy.
- **Connection migration.** A QUIC connection is identified by connection IDs rather than the IP and port tuple, so it can survive address changes; flow-based tools may record it as several unrelated flows.
- **Discovery.** Servers advertise HTTP/3 through the `Alt-Svc` header or the DNS `HTTPS` record (RFC 9460); clients then switch to QUIC automatically on later requests.
- **Tunneling over QUIC.** MASQUE (CONNECT-UDP, RFC 9298) and similar techniques tunnel arbitrary traffic over QUIC; relay services and some VPN products use them, as can attackers.

Abuse patterns:
- **C2 and exfiltration.** Several open-source and commercial C2 frameworks support HTTP/3 or raw QUIC listeners; their traffic looks like ordinary HTTP/3 to a CDN-hosted domain.
- **Policy bypass.** Users and software reach categories that the web gateway blocks for TCP, because QUIC is not routed through or understood by the gateway; DLP never sees uploads.
- **Sensor blind spots.** IDS signatures and TLS fingerprinting written for TCP never fire on QUIC flows.

Not every QUIC flow is a problem: SMB over QUIC on Windows Server and some collaboration tools use it intentionally. The risk is the unmanaged default.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Client or implant negotiates HTTP-3 via Alt-Svc or HTTPS record"] --> B["QUIC on UDP 443 leaves network"]
    B --> C["Gateway, DLP or IDS cannot parse QUIC"]
    C --> D["URL filtering and DLP skipped"]
    D --> E["C2, tunnel or upload completes unseen"]
    P1["Browser policy disables QUIC"] -.blocks.-> A
    P2["Egress firewall blocks UDP 443 and UDP 80 except approved"] -.blocks.-> B
    P3["Gateway with native QUIC inspection or block-to-fallback"] -.blocks.-> C
    P4["Approved QUIC exceptions by destination and app"] -.blocks.-> D
    D1["Detect: UDP 443 volume and non-browser QUIC processes"] -.detects.-> B
    D2["Detect: QUIC flow logs and SNI from sensor"] -.detects.-> E
```

## 4. Threat model

- **Preconditions:** outbound UDP 443 permitted directly or through a stateful UDP rule; browsers and applications free to negotiate HTTP/3; security tools that only inspect TCP/TLS.
- **Assets at risk / impact:** effectiveness of URL filtering, malware scanning, DLP and IDS; C2 and exfiltration channels that go undetected; inconsistent policy between TCP and QUIC paths.
- **Affected environments:** Chromium browsers and Firefox, Windows (MsQuic, SMB over QUIC), macOS/iOS (Network.framework), mobile apps, CDNs and SaaS that prefer HTTP/3, and any network relying on proxy-based inspection.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Egress firewall | Block outbound UDP 443/80 except approved destinations | Prevent | P1 |
| Endpoint | Browser policy disables QUIC (`QuicAllowed` false; Firefox HTTP/3 pref off) | Prevent | P1 |
| Web gateway | Native QUIC/HTTP-3 inspection where supported, else block to force TCP fallback | Prevent | P1 |
| Egress | Explicit exceptions for approved QUIC uses (SMB over QUIC, media, specific SaaS) | Prevent | P2 |
| Server egress | Default-deny UDP from servers | Prevent | P2 |
| Monitoring | QUIC-aware sensor (QUIC analyzer, NGFW application ID) logging SNI and volumes | Detect | P1 |
| Endpoint telemetry | EDR attribution of UDP 443 connections to processes | Detect | P2 |
| Governance | Track ECH and HTTP/3 support in each inspection product roadmap | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- From firewall and NetFlow/IPFIX data, measure outbound UDP 443 volume by source segment and destination; compare with TCP 443.
- Confirm, for each inspection point (SWG, NGFW decryption, DLP, IDS, CASB), whether it parses QUIC, logs SNI from QUIC Initial packets, enforces URL categories on HTTP/3, or ignores the traffic.
- Inventory legitimate QUIC dependencies: SMB over QUIC, real-time media, specific SaaS, and remote-access products.
- Check browser policy state for `QuicAllowed` across managed devices.

### Phase 2 — Implement

1. **Disable QUIC in browsers** on managed devices. Chrome and Edge both support the `QuicAllowed` policy (Windows registry example):

```text
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome]
"QuicAllowed"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"QuicAllowed"=dword:00000000
```

For Firefox, set the `network.http.http3.enable` preference to `false` through the enterprise `Preferences` policy:

```json
{
  "policies": {
    "Preferences": {
      "network.http.http3.enable": { "Value": false, "Status": "locked" }
    }
  }
}
```

2. **Block QUIC at the egress firewall.** Blocking UDP 443 makes clients fall back to TCP/TLS, which the gateway inspects. Place approved exceptions above the block (nftables example):

```text
table inet egress {
  set quic_allowed { type ipv4_addr; flags interval; elements = { 203.0.113.0/24 } }
  chain forward {
    type filter hook forward priority 0; policy accept;
    ip daddr @quic_allowed udp dport 443 accept
    udp dport { 80, 443 } counter log prefix "QUIC-BLOCK " drop
  }
}
```

On NGFWs, prefer an application-based rule that blocks the QUIC application (most vendors provide a "quic" application or signature) in addition to the port rule.
3. **Use native QUIC inspection only when proven.** If the gateway supports HTTP/3 inspection, verify that URL categories, malware scanning and DLP apply equally to HTTP/3 before allowing it.
4. **Restrict servers.** Servers should not originate UDP 443 except to documented destinations; apply default-deny UDP egress in server zones.
5. **Manage approved internal QUIC.** For SMB over QUIC, restrict it to the designated file servers and client groups, and require certificate-based client access control where available.
6. **Enable QUIC-aware monitoring.** Turn on the QUIC analyzer in Zeek (recent releases produce a `quic.log` with version and SNI where visible) or the NGFW's QUIC application logging, and keep flow records for UDP 443.

### Phase 3 — Roll out

- **Pilot:** apply the browser policy to a pilot group and block UDP 443 for one site; measure page load times and user-visible issues.
- **Broad:** expand policy to all managed browsers; block UDP 443 at all egress points with logging.
- **Enforce:** keep exceptions under change control; review quarterly whether inspection products now support QUIC so the block can become inspection.
- **Compatibility risks:** some video, conferencing and gaming services degrade or fail without QUIC; SMB over QUIC clients break if blocked; mobile apps on corporate Wi-Fi may be slower. **Rollback:** move the firewall rule to log-only and remove the browser policy for affected groups; add destination-specific exceptions.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inspection capability review | Security architecture | S |
| Browser QUIC policies | Endpoint engineering | S |
| Egress UDP 443 block and exceptions | Network security | S |
| Server UDP egress restrictions | Network security / platform teams | M |
| QUIC-aware sensors and flow logging | SOC / network monitoring | M |
| Exception governance | Network security / GRC | S |

## 7. Verification and testing

- **Browser policy:** `chrome://policy` and `edge://policy` show `QuicAllowed` = false; Firefox `about:policies` shows the HTTP/3 preference locked; browser developer tools show `h2` or `http/1.1` for major HTTP/3-capable sites.
- **Egress:** from an authorized test host, an HTTP/3 request to a public HTTP/3 test endpoint fails over UDP and succeeds over TCP through the gateway; the firewall logs the `QUIC-BLOCK` hit.
- **Inspection parity:** a test URL in a blocked category is blocked whether requested by a QUIC-capable client or not.
- **Exceptions:** approved services (for example SMB over QUIC to the designated file server) still work and only from the intended groups.

## 8. Detection and monitoring

**Log sources:** firewall and NGFW application logs, NetFlow/IPFIX, Zeek `conn.log` and `quic.log`, EDR network events (Defender `DeviceNetworkEvents`, Sysmon Event ID 3 with protocol `udp`).

**Key signals:**
- Successful outbound UDP 443 sessions from segments where QUIC is blocked (rule gap) or to non-approved destinations.
- Non-browser processes initiating UDP 443 connections, especially from user-writable paths.
- Long-lived, regular-interval QUIC flows to a single destination (beaconing) or large outbound byte counts.
- Spikes in `QUIC-BLOCK` hits from a single host after policy rollout (unmanaged software or implant retrying).

```kusto
let Browsers = dynamic(["chrome.exe","msedge.exe","firefox.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where Protocol =~ "Udp" and RemotePort == 443
| where InitiatingProcessFileName !in~ (Browsers)
| summarize conns = count(), dests = dcount(RemoteIP), first = min(Timestamp), last = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
| where conns > 20
| order by conns desc
```

**Expected false positives:** collaboration and media clients, update agents, cloud storage sync clients, SMB over QUIC on approved hosts, and VPN or ZTNA clients that use QUIC-based tunnels. Allowlist by signed binary and destination.

## 9. Incident response playbook

1. **Triage:** identify the host, process and destination of the unexpected QUIC traffic; check process signature, parent, and whether the destination is a known service or a newly registered or CDN-fronted domain.
2. **Contain:** block the destination and UDP 443 for the host or segment; isolate the host through EDR if the process is unknown.
3. **Scope:** search flow and EDR data for other hosts contacting the same destination or running the same binary; estimate data volume from flow byte counts.
4. **Eradicate:** remove the implant or unapproved software and its persistence; close the firewall gap that allowed QUIC from that segment.
5. **Recover:** confirm traffic from the host now falls back to inspected TCP/TLS; restore approved services.
6. **Lessons learned:** add the pattern to detection, review exception lists, and track inspection vendor support for QUIC and ECH.

## 10. Implementation checklist

- [ ] Inspection points assessed for QUIC/HTTP-3 support and documented
- [ ] Chrome and Edge `QuicAllowed` = false on managed devices
- [ ] Firefox `network.http.http3.enable` locked to false
- [ ] Outbound UDP 443 and UDP 80 blocked at all egress points with logging
- [ ] NGFW QUIC application blocked where port rules are insufficient
- [ ] Approved QUIC exceptions documented and change-controlled
- [ ] Server zones restricted from originating UDP 443
- [ ] QUIC-aware sensor or application logging enabled
- [ ] EDR detection for non-browser UDP 443 connections
- [ ] Quarterly review of QUIC/ECH support in security products

## 11. References

- IETF RFC 9000 (QUIC transport), RFC 9001 (Using TLS to Secure QUIC), RFC 9114 (HTTP/3), RFC 9298 (Proxying UDP in HTTP), RFC 9460 (SVCB and HTTPS DNS records)
- IETF RFC 9312, Manageability of the QUIC Transport Protocol
- Chrome Enterprise policy list (QuicAllowed); Microsoft Edge browser policy documentation (QuicAllowed); Mozilla Firefox enterprise policies (Preferences)
- Microsoft documentation: SMB over QUIC
- Zeek documentation: QUIC analyzer
- NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy
- MITRE ATT&CK T1071.001 Web Protocols; T1572 Protocol Tunneling; T1573 Encrypted Channel
