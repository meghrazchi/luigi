# Man-in-the-middle

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [ARP spoofing](../10-network/02-arp-spoofing.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [DHCP spoofing](../10-network/05-dhcp-spoofing.md), [SSL stripping](../10-network/11-ssl-stripping.md), [BGP hijacking](../10-network/12-bgp-hijacking.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [Evil twin AP](../13-wireless/01-evil-twin-ap.md)
> **Standards:** CWE-300, CWE-295 / MITRE ATT&CK T1557 / CAPEC-94 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary

A man-in-the-middle (MitM) attacker inserts themselves between two communicating parties so they can read, alter or inject traffic in transit. Positioning is achieved through many lower-level techniques (ARP, DNS or DHCP spoofing, rogue access points, BGP hijacking), so it is a common end-state of network attacks. The single most important control is an independently authenticated, encrypted channel: TLS 1.2/1.3 with strict certificate validation that fails closed, backed by HSTS and mutual TLS for service-to-service traffic.

## 2. How the attack works

The attacker positions between two parties to read or alter traffic in transit.

Positioning is achieved via ARP/DNS/DHCP spoofing, rogue access points, or BGP hijacking. Once in the path, the attacker can downgrade encryption, inject content, or harvest credentials unless the channel is independently authenticated. If the client verifies the server's certificate chain and hostname, and refuses to fall back to plaintext or weaker protocols, a path-level attacker can at most drop or delay traffic; they cannot read or silently modify it. Most real-world MitM successes therefore exploit a validation gap: code that disables certificate checks, users clicking through warnings, first-visit HTTP requests without HSTS, or internal protocols that never used encryption at all.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains path position via ARP, DNS, DHCP, rogue AP or BGP"] --> A2["Victim traffic flows through attacker"]
    A2 --> A3["Attacker attempts downgrade or presents forged certificate"]
    A3 --> A4["Credentials or data read or modified"]
    C1["L2 and L3 controls: DAI, DHCP snooping, RPKI, 802.1X"] -.blocks.-> A1
    C2["HSTS and HTTPS-only, no plaintext fallback"] -.blocks.-> A3
    C3["Strict cert validation, pinning, mTLS"] -.blocks.-> A3
    C4["End-to-end encryption"] -.blocks.-> A4
    D1["Detect: CT log monitoring, TLS validation failure telemetry, Zeek x509 issuers"] -.detects.-> A3
    D2["Detect: switch DAI and snooping alerts"] -.detects.-> A1
```

## 4. Threat model

- **Preconditions:** The attacker can influence the network path (same LAN or Wi-Fi, control of a resolver, router or upstream AS) AND at least one of: plaintext protocol in use, client that does not validate certificates, client willing to downgrade, user willing to accept a certificate warning, or a CA willing to mis-issue for the domain.
- **Assets at risk / impact:** Credentials and session tokens, API keys, personal and financial data in transit; integrity of downloaded software and updates; injected scripts or malware; confidentiality of internal service traffic.
- **Affected environments:** Any network: corporate LAN and Wi-Fi, public hotspots, cloud VPCs with flat internal trust, mobile apps, IoT and OT devices using legacy protocols, internal microservices using plaintext HTTP or gRPC.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Transport | TLS 1.2/1.3 only, fail closed on certificate errors | Prevent | P1 |
| Code / CI | Ban validation bypasses (`verify=False`, `InsecureSkipVerify`, `rejectUnauthorized: false`) | Prevent | P1 |
| Web | HSTS with `includeSubDomains` and preload | Prevent | P1 |
| Service mesh | Mutual TLS (Istio `STRICT`, nginx `ssl_verify_client on`) | Prevent | P1 |
| PKI | CAA records restricting issuing CAs | Prevent | P2 |
| Mobile | SPKI pinning with backup pins | Prevent | P2 |
| Network | DAI, DHCP snooping, 802.1X, RPKI (see related docs) | Prevent | P2 |
| Monitoring | Certificate Transparency monitoring | Detect | P1 |
| Monitoring | TLS validation failure and unknown-issuer telemetry | Detect | P2 |
| Process | Certificate revocation and rotation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every listener and client connection: externally (authorized TLS scans of all public hostnames) and internally (Zeek `conn.log`/`ssl.log` to find plaintext HTTP, LDAP, SMTP, FTP, Telnet between hosts).
- Grep code and configuration for certificate-validation bypasses: `verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, custom `TrustManager` that accepts all, `curl -k`.
- Check which domains lack HSTS or CAA, and which internal services accept unauthenticated clients.
- Identify mobile and thick clients handling high-value data that might warrant pinning.

### Phase 2 — Implement

1. Enforce TLS 1.2/1.3 only (Mozilla "intermediate" or "modern" profile) and fail closed on certificate errors.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
# mutual TLS for an internal API
ssl_client_certificate /etc/nginx/ca/internal-ca.pem;
ssl_verify_client on;
```

2. Ban validation bypasses in code with Bandit (B501 `request_with_no_cert_validation`) and Semgrep rules as a failing CI gate. Example Semgrep rule:

```yaml
rules:
  - id: no-tls-verify-bypass-python
    languages: [python]
    severity: ERROR
    message: TLS certificate verification must not be disabled
    pattern-either:
      - pattern: requests.$M(..., verify=False, ...)
      - pattern: ssl._create_unverified_context(...)
  - id: no-insecure-skip-verify-go
    languages: [go]
    severity: ERROR
    message: InsecureSkipVerify must not be true
    pattern: "tls.Config{..., InsecureSkipVerify: true, ...}"
```

3. Write clients that validate correctly and pin a minimum TLS version:

```go
cfg := &tls.Config{
    MinVersion: tls.VersionTLS12,
    RootCAs:    internalPool, // explicit trust store for internal CA
    ServerName: "api.internal.example.com",
}
client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
```

4. Send HSTS on all HTTPS responses (see step 1) and publish CAA records restricting which CAs may issue for your domains:

```text
example.com.  3600 IN CAA 0 issue "letsencrypt.org"
example.com.  3600 IN CAA 0 issuewild ";"
example.com.  3600 IN CAA 0 iodef "mailto:security@example.com"
```

5. Use mTLS for service-to-service traffic. Istio:

```yaml
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
```

6. Pin in high-value mobile clients via SPKI hashes with at least one backup pin (Android Network Security Config `<pin-set>` with an `expiration`, iOS `NSPinnedDomains` in Info.plist). Pin to the issuing CA or your own key, never only to a single leaf.

```xml
<network-security-config>
  <domain-config cleartextTrafficPermitted="false">
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2027-12-31">
      <pin digest="SHA-256">PRIMARY_SPKI_BASE64=</pin>
      <pin digest="SHA-256">BACKUP_SPKI_BASE64=</pin>
    </pin-set>
  </domain-config>
</network-security-config>
```

7. Remove the positioning opportunities with the layer-2/3 controls in the related documents (DAI, DHCP snooping, 802.1X, RA Guard, RPKI).

### Phase 3 — Roll out

- **Pilot:** Turn on CI gates in "warn" mode for a sprint to size the backlog; enable HSTS with a short `max-age` (for example 300) on one domain; enable Istio `PERMISSIVE` mode and watch telemetry for plaintext callers.
- **Broad:** Raise HSTS `max-age` stepwise (1 week, 1 month, 2 years); switch mesh namespaces to `STRICT` one by one; fix bypasses found by CI.
- **Enforce:** Make CI rules blocking, add `preload` and submit to the preload list only once every subdomain serves HTTPS.
- **Compatibility risks:** Legacy clients without TLS 1.2; internal tools using self-signed certs (fix by distributing an internal CA, not by disabling validation); pinning can brick apps if keys rotate without backup pins. **Rollback:** lower HSTS `max-age` (browsers honour the last seen value only on next visit, so preloading is effectively irreversible for months); revert mesh to `PERMISSIVE`; ship pin-set updates with expiration dates.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| TLS profile and HSTS on edge | Platform / web ops | S |
| CI validation-bypass gate | AppSec | S |
| Fix existing bypasses | Development teams | M |
| Service mesh mTLS rollout | Platform engineering | L |
| CAA records and CT monitoring | Security engineering / DNS owner | S |
| Mobile pinning | Mobile engineering | M |

## 7. Verification and testing

- Test endpoints with `testssl.sh` or Qualys SSL Labs; expect only TLS 1.2/1.3 and a valid chain.
- `curl -sI https://example.com | grep -i strict-transport-security` returns the header.
- `dig CAA example.com +short` returns your intended CAs.
- Keep the Bandit/Semgrep checks as a failing CI gate; add a unit test that a client configured for production rejects a self-signed test certificate:

```python
import pytest, requests
def test_rejects_untrusted_cert(untrusted_tls_server_url):
    with pytest.raises(requests.exceptions.SSLError):
        requests.get(untrusted_tls_server_url, timeout=5)
```

- `istioctl x describe pod <pod>` or Kiali shows mTLS STRICT; a plaintext request from a pod outside the mesh is refused.
- In an authorized, in-scope lab test, an interception proxy with an untrusted CA should cause clients to fail, not continue.

## 8. Detection and monitoring

- **Log sources:** Certificate Transparency monitors (Cert Spotter, crt.sh, Facebook CT monitoring), client TLS error telemetry (app logs, mobile crash/analytics), Zeek `ssl.log` and `x509.log`, proxy logs, switch syslog for DAI/snooping events.
- **Key signals:** Certificates for your domains from unexpected CAs; spikes in client "unknown CA" or hostname-mismatch errors; internal TLS sessions with issuers outside your approved list; sudden plaintext traffic on ports that should be TLS.
- **Example detection (Zeek x509 log, SPL):**

```text
index=zeek sourcetype=zeek_x509
| search san.dns{}="*.example.com" OR certificate.subject="*example.com*"
| where NOT match('certificate.issuer', "(Let's Encrypt|DigiCert|Internal Issuing CA)")
| stats count values(id.resp_h) as servers by certificate.issuer certificate.subject
```

- **Expected false positives:** Sanctioned TLS-inspection proxies (whitelist their issuer), CA changes by a CDN provider, developer test certificates.

## 9. Incident response playbook

1. **Triage:** Determine whether the alert is a mis-issued certificate, a client seeing forged certificates, or plaintext exposure. Identify affected hosts, networks and time window.
2. **Contain:** Isolate the network segment or AP where interception is occurring; block the attacker MAC/port; if a certificate was mis-issued, request revocation from the CA and report via the CA's problem-reporting channel.
3. **Eradicate:** Remove the positioning mechanism (rogue AP, poisoned ARP/DNS entries, rogue DHCP server, hijacked route); fix any client that accepted the forged certificate.
4. **Recover:** Rotate credentials, session tokens and API keys that transited the path during the window; re-issue certificates and keys if private keys may be exposed; invalidate sessions.
5. **Lessons learned:** Add missing CI rules, extend HSTS/mTLS coverage, close the layer-2/3 gap that allowed positioning, and update detection thresholds.

## 10. Implementation checklist

- [ ] TLS 1.2/1.3 only on all public and internal endpoints
- [ ] Bandit B501 and Semgrep bypass rules blocking in CI
- [ ] Existing `verify=False` / `InsecureSkipVerify` / `rejectUnauthorized: false` removed
- [ ] HSTS deployed with 2-year `max-age` and `includeSubDomains`
- [ ] CAA records published for all domains
- [ ] Service mesh or nginx mTLS enforced for service-to-service traffic
- [ ] SPKI pinning with backup pins in high-value mobile clients
- [ ] DAI, DHCP snooping and 802.1X enabled on access networks
- [ ] CT log monitoring alerting to security on new certificates
- [ ] TLS validation-failure telemetry alerting configured
- [ ] Credential and certificate rotation runbook tested

## 11. References

- OWASP Transport Layer Security Cheat Sheet
- OWASP Pinning Cheat Sheet
- OWASP HTTP Strict Transport Security Cheat Sheet
- Mozilla Server Side TLS guidelines and SSL Configuration Generator
- NIST SP 800-52 Rev. 2, Guidelines for the Selection, Configuration, and Use of TLS Implementations
- RFC 6797 (HSTS), RFC 8659 (CAA), RFC 6962 (Certificate Transparency)
- Istio documentation: Mutual TLS Migration
- Android Network Security Configuration documentation; Apple Identity Pinning (NSPinnedDomains)
- MITRE ATT&CK T1557 Adversary-in-the-Middle
