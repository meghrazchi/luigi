# TLS downgrade

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [SSL stripping](../10-network/11-ssl-stripping.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [Padding oracle](../15-cryptography-data/03-padding-oracle.md), [ARP spoofing](../10-network/02-arp-spoofing.md), [Evil twin AP](../13-wireless/01-evil-twin-ap.md)
> **Standards:** CWE-757 / CWE-327 / MITRE ATT&CK T1557 (Adversary-in-the-Middle) / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary
In a TLS downgrade, an on-path attacker interferes with the handshake so client and server agree on an obsolete protocol version or a weak (historically export-grade) cipher suite that the attacker can then break or exploit. The attack only works if both sides still support something weak. The most important control is removing legacy protocols and ciphers entirely — allowing only TLS 1.2 and 1.3 with ECDHE and AEAD suites — so there is nothing to downgrade to, reinforced by HSTS and current TLS libraries with built-in downgrade protection.

## 2. How the attack works
A man-in-the-middle forces a weaker protocol version or cipher to break confidentiality.

By tampering with the handshake, the attacker negotiates obsolete protocols or export-grade ciphers (as in historic downgrade attacks), enabling decryption. Conceptually there are two patterns: (1) **version fallback** — the attacker causes handshake failures so a client that retries with lower versions ends up on SSLv3/TLS 1.0, exposing protocol-level weaknesses; TLS_FALLBACK_SCSV lets a server detect and refuse such illegitimate retries; (2) **cipher/parameter downgrade** — flaws in implementations let the attacker steer negotiation to export-grade RSA/DH or other weak parameters. TLS 1.3 signs the full handshake and embeds a downgrade sentinel in the server random so a TLS 1.3-capable client detects a forced downgrade to TLS 1.2 or below. A related attack, SSL stripping, prevents TLS altogether on the first HTTP request — HSTS addresses that.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker gains on-path position - Wi-Fi, ARP, DNS, BGP"] --> A2["Intercepts ClientHello"]
    A2 --> A3["Tampers or forces fallback to legacy version or cipher"]
    A3 --> A4["Weak session negotiated"]
    A4 --> A5["Session decrypted or manipulated"]
    C1["Server allows only TLS 1.2 and 1.3 with ECDHE + AEAD"] -.blocks.-> A3
    C2["TLS_FALLBACK_SCSV + TLS 1.3 downgrade sentinel - current OpenSSL/BoringSSL"] -.blocks.-> A3
    C3["HSTS with preload"] -.blocks.-> A2
    C4["Clients with legacy versions disabled"] -.blocks.-> A4
    D1["TLS version/cipher logging"] -.detects.-> A4
    D2["Zeek ssl.log inappropriate-fallback alerts"] -.detects.-> A3
```

## 4. Threat model
- **Preconditions:** attacker is on-path (rogue Wi-Fi, ARP/DNS spoofing, compromised router); server and/or client still support legacy protocols or weak ciphers, or run outdated TLS libraries.
- **Assets at risk / impact:** confidentiality and integrity of sessions — credentials, session cookies, API tokens, sensitive data in transit.
- **Affected environments:** web servers (nginx, Apache, IIS), load balancers and CDNs, mail servers (SMTP/IMAP STARTTLS), VPNs, IoT devices and embedded TLS stacks, Windows SChannel, Java/.NET clients.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Server | TLS 1.2 + 1.3 only; disable SSLv3, TLS 1.0/1.1 | Prevent | P1 |
| Server | ECDHE + AEAD suites only; no RC4, 3DES, export, NULL | Prevent | P1 |
| Web | HSTS with long `max-age`, `includeSubDomains`, preload | Prevent | P1 |
| Library | Current OpenSSL/BoringSSL/SChannel with fallback SCSV and TLS 1.3 sentinel | Prevent | P1 |
| Cloud | TLS 1.2+ load balancer security policies | Prevent | P1 |
| Clients | Disable legacy protocols in OS and app clients | Prevent | P2 |
| Governance | Regular TLS configuration scanning | Detect | P2 |
| Monitoring | Log negotiated protocol/cipher; alert on legacy | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory TLS endpoints (public and internal), including load balancers, mail, VPN and APIs.
- Scan each with `testssl.sh` or `sslyze` (authorized, in scope) to list supported protocols, suites, and HSTS status.
- Measure client impact: log negotiated `$ssl_protocol`/`$ssl_cipher` for a period to see how much traffic still uses TLS 1.0/1.1.
- Check TLS library versions on servers and appliances.

### Phase 2 — Implement
1. Allow only TLS 1.2 and 1.3 with ECDHE + AEAD suites; disable SSLv3, TLS 1.0/1.1, RC4, 3DES, and export/NULL ciphers. Send HSTS with a long `max-age`, `includeSubDomains`, and submit to the HSTS preload list.
```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
ssl_prefer_server_ciphers off;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
```
2. Apache httpd equivalent:
```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
SSLHonorCipherOrder off
Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
```
3. Windows/IIS: set `Enabled=0` under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server` (and TLS 1.1, SSL 3.0), plus `DisabledByDefault=1`; reboot to apply.
```powershell
$p = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
foreach ($v in "SSL 3.0","TLS 1.0","TLS 1.1") {
  New-Item -Path "$p\$v\Server" -Force | Out-Null
  New-ItemProperty -Path "$p\$v\Server" -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path "$p\$v\Server" -Name DisabledByDefault -Value 1 -PropertyType DWord -Force | Out-Null
}
```
4. Cloud load balancers: pick a TLS 1.2+ policy (e.g. AWS `ELBSecurityPolicy-TLS13-1-2-2021-06`; Azure Application Gateway predefined TLS policy with minimum TLS 1.2; GCP SSL policy with `MODERN` or `RESTRICTED` profile and min TLS 1.2).
```bash
aws elbv2 modify-listener --listener-arn "$LISTENER_ARN" \
  --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06
gcloud compute ssl-policies create tls12-modern --profile MODERN --min-tls-version 1.2
```
5. Use current OpenSSL/BoringSSL, which implement TLS_FALLBACK_SCSV and the TLS 1.3 downgrade sentinel; patch appliances and embedded stacks.
6. Harden clients too: set minimum TLS 1.2 in application HTTP clients (e.g. Java `jdk.tls.disabledAlgorithms`, .NET relying on OS defaults, Python `ssl.TLSVersion.TLSv1_2` as `minimum_version`), and for mail use MTA-STS for SMTP between servers.
7. Prefer ECDSA or RSA >= 2048 certificates; enable OCSP stapling.

### Phase 3 — Roll out
- **Pilot:** apply the policy to a staging endpoint and an internal-only service; monitor handshake failures.
- **Broad:** roll out per endpoint group after legacy traffic falls below an agreed threshold; communicate with partners using old clients.
- **Enforce:** add HSTS preload once all subdomains serve HTTPS; make TLS config scanning part of CI/IaC checks.
- **Compatibility risks:** old Android/Java/embedded clients and partner integrations failing handshakes; HSTS preload is hard to undo. **Rollback:** revert to the previous LB policy or server config; for HSTS, start with a short `max-age` and increase gradually before preloading.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Endpoint inventory and scans | Security engineer | S |
| Server/LB configuration | Platform / network team | M |
| Windows SChannel GPO/registry | Windows administrators | S |
| Client compatibility and partner comms | Application owners | M |
| HSTS preload | Web platform team | S |

## 7. Verification and testing
- Run `testssl.sh` or `sslyze` (or an authorized `nmap --script ssl-enum-ciphers`) against each endpoint and confirm only TLS 1.2/1.3 AEAD suites and HSTS are reported.
- `openssl s_client -connect host:443 -tls1_1` fails to negotiate; `-tls1_2` and `-tls1_3` succeed.
- Check the HSTS preload list status for your domain.
- CI: a scheduled job runs `sslyze` against production endpoints and fails on any regression.
- IaC policy checks (Checkov/tfsec) flag listeners using legacy TLS policies.

## 8. Detection and monitoring
- **Log sources:** web server access logs with TLS fields, load balancer logs (`ssl_protocol`, `ssl_cipher`), Zeek `ssl.log`, Windows SChannel event logging, CDN logs.
- **Signals:** any negotiated legacy version; Zeek `ssl.log` showing old versions or inappropriate-fallback alerts indicates downgrade attempts; spikes in handshake failures from a network segment.

```nginx
log_format tls '$remote_addr [$time_local] "$request" $status '
               '$ssl_protocol $ssl_cipher';
access_log /var/log/nginx/tls.log tls;
```
```spl
index=zeek sourcetype=zeek_ssl
| where version IN ("SSLv3","TLSv10","TLSv11") OR match(cipher, "RC4|3DES|EXPORT|NULL")
| stats count by id.orig_h, id.resp_h, version, cipher
```
- **Expected false positives:** legacy internal clients pending upgrade, vulnerability scanners on authorized schedules.

## 9. Incident response playbook
1. **Triage:** identify endpoints and clients where legacy negotiation occurred; check for on-path indicators (ARP/DNS anomalies, rogue APs).
2. **Contain:** disable legacy protocols/suites on the affected endpoint immediately; block the rogue network position.
3. **Eradicate:** patch TLS libraries; remove the attacker's MITM foothold.
4. **Recover:** rotate credentials and session tokens that may have traversed weak sessions; consider certificate re-issuance if private keys could be affected.
5. **Lessons learned:** add the endpoint to scheduled scanning; tighten client-side minimum versions.

## 10. Implementation checklist
- [ ] TLS endpoint inventory complete
- [ ] Legacy traffic measured and stakeholders notified
- [ ] SSLv3, TLS 1.0, TLS 1.1 disabled on all servers
- [ ] Only ECDHE + AEAD suites enabled
- [ ] Load balancers on TLS 1.2+ policies
- [ ] SChannel protocols disabled via GPO/registry
- [ ] TLS libraries and appliances patched
- [ ] HSTS deployed with long `max-age` and `includeSubDomains`; preload submitted
- [ ] Clients enforce minimum TLS 1.2
- [ ] Negotiated protocol/cipher logged
- [ ] Scheduled `sslyze`/`testssl.sh` scans with regression alerts
- [ ] Legacy-negotiation alert live

## 11. References
- Mozilla Server Side TLS guidelines and SSL Configuration Generator
- NIST SP 800-52 Rev. 2 (Guidelines for TLS Implementations)
- RFC 8446 (TLS 1.3), RFC 7507 (TLS_FALLBACK_SCSV), RFC 8996 (Deprecating TLS 1.0 and 1.1), RFC 6797 (HSTS)
- OWASP Transport Layer Security Cheat Sheet and HTTP Strict Transport Security Cheat Sheet
- Microsoft — "TLS/SSL Settings" for SChannel
- AWS — "Security policies for your Application Load Balancer"
