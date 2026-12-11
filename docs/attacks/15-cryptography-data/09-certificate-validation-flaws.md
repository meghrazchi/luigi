# Certificate validation flaws

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [SSL stripping](../10-network/11-ssl-stripping.md), [Insecure network communication and missing pinning](../20-mobile/02-insecure-network-communication-and-missing-pinning.md), [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md)
> **Standards:** CWE-295 / CWE-297 / CWE-296 / CWE-298 / CWE-299 / MITRE ATT&CK T1557 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary

Certificate validation flaws occur when a TLS client accepts a server certificate without fully checking its chain of trust, hostname, validity period or revocation status. The connection still looks encrypted, but anyone on the network path can present their own certificate and read or alter the traffic. The control that matters most is leaving the platform's default validation enabled everywhere, never shipping code that disables verification, and gating builds on that rule.

## 2. How the attack works

TLS only authenticates the server if the client validates the certificate: the chain must lead to a trusted root, the leaf must match the hostname being contacted, the certificate must be within its validity window, and it should not be revoked. Developers often switch these checks off to get past a self-signed test certificate or a corporate proxy, and the change ships to production.

In depth:
- **Verification disabled entirely.** Settings such as `verify=False` in Python `requests`, `InsecureSkipVerify: true` in Go, `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0` in Node.js, `curl -k`, or a Java `TrustManager` whose `checkServerTrusted` does nothing accept any certificate.
- **Hostname not checked.** A valid certificate for any domain is accepted, for example via an all-accepting `HostnameVerifier` in Java or `check_hostname = False` in Python `ssl`. Hostname checking is distinct from chain validation and is often missed in low-level TLS APIs.
- **Custom validation bugs.** Hand-written checks that only compare the common name, mishandle wildcards, ignore name constraints or basic constraints, or accept a leaf certificate acting as a CA.
- **Library bugs.** Historic flaws such as Apple's "goto fail" and GnuTLS's chain verification bug showed that even mature libraries can skip a check.
- **Overbroad trust stores.** Adding interception or test roots to production trust stores, or trusting every certificate an MDM profile installs.
- **Missing revocation and expiry handling.** Accepting expired or revoked certificates allows reuse of compromised keys.

A network-positioned attacker (rogue Wi-Fi, ARP spoofing, compromised router, DNS manipulation) can then intercept credentials, tokens and data in transit. Research on non-browser software has repeatedly found SDKs, mobile apps and payment libraries with broken validation.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains network path position"] --> B["Client connection intercepted"]
    B --> C["Attacker presents own certificate"]
    C --> D["Client skips chain or hostname check"]
    D --> E["TLS session to attacker accepted"]
    E --> F["Credentials and data read or modified"]
    N["Network controls and 802.1X"] -.blocks.-> A
    H["HSTS and HTTPS-only"] -.blocks.-> B
    V["Default library validation enforced"] -.blocks.-> D
    S["SAST gate on verify-disable flags"] -.blocks.-> D
    P["Pinning for high-value mobile clients"] -.blocks.-> E
    M["mTLS between services"] -.blocks.-> E
    E --> D1["TLS inspection sees unknown issuer"]
    F --> D2["Anomalous session use alerts"]
```

## 4. Threat model

- **Preconditions:** a client disables or mis-implements certificate validation, or trusts an overbroad root set; the attacker can sit on the network path or redirect DNS.
- **Assets at risk / impact:** credentials, session tokens, API keys, personal and payment data in transit; integrity of downloaded updates and configuration; service-to-service trust.
- **Affected environments:** backend HTTP clients, scripts and CLIs, mobile apps, IoT firmware, SDKs, update agents, database and message-queue clients, internal service meshes with self-signed certificates.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Never disable verification; use library defaults | Prevent | P1 |
| SDLC | SAST rules for verify-disable flags in CI | Prevent | P1 |
| PKI | Internal CA distributed properly instead of skipping checks | Prevent | P1 |
| Code | Hostname verification enabled in low-level TLS APIs | Prevent | P1 |
| Config | Production trust stores contain only required roots | Prevent | P2 |
| Mobile | Platform network security config, optional pinning with backup pins | Prevent | P2 |
| Service | mTLS with automated certificate rotation | Prevent | P2 |
| Network | Egress inspection of untrusted issuers | Detect | P3 |
| Response | Credential rotation after suspected interception | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code and config for: `verify=False`, `CERT_NONE`, `check_hostname = False`, `InsecureSkipVerify`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED`, `curl -k`/`--insecure`, `ServerCertificateValidationCallback` returning `true`, `ServerCertificateCustomValidationCallback`, `TrustAllCerts`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `setHostnameVerifier`.
- Check Android apps for `android:usesCleartextTraffic` and network security config with user-installed trust anchors; check iOS `NSAllowsArbitraryLoads`.
- Inventory internal services using self-signed certificates — the usual reason verification is disabled.
- Review trust stores on servers and container base images for unexpected roots.

### Phase 2 — Implement

1. **Remove verification bypasses and trust an internal CA instead.**

```python
import requests

# Trust the organisation's internal CA bundle; verification stays on
resp = requests.get(
    "https://inventory.internal.example/api",
    verify="/etc/pki/internal-ca.pem",
    timeout=10,
)
```

```go
pool, _ := x509.SystemCertPool()
pem, _ := os.ReadFile("/etc/pki/internal-ca.pem")
pool.AppendCertsFromPEM(pem)
client := &http.Client{Transport: &http.Transport{
    TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
}}
```

2. **Keep hostname checking on in low-level APIs.** In Python use `ssl.create_default_context()` (sets `CERT_REQUIRED` and `check_hostname=True`) and pass `server_hostname`.

```python
import socket, ssl

ctx = ssl.create_default_context(cafile="/etc/pki/internal-ca.pem")
with socket.create_connection((host, 443)) as sock:
    with ctx.wrap_socket(sock, server_hostname=host) as tls:
        print(tls.version())
```

3. **Java:** use the default `SSLContext` and `HttpsURLConnection` hostname verifier, or `HttpClient` defaults; load internal CAs into a dedicated truststore via `javax.net.ssl.trustStore` rather than a custom permissive `X509TrustManager`.
4. **Android:** declare trust anchors in `network_security_config.xml`; exclude user certificates in release builds; use `debug-overrides` for test CAs only.

```xml
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system" />
    </trust-anchors>
  </base-config>
  <debug-overrides>
    <trust-anchors><certificates src="user" /></trust-anchors>
  </debug-overrides>
</network-security-config>
```

5. **CI gate.** Enable Semgrep/CodeQL rules for disabled certificate validation (CodeQL `py/request-without-cert-validation`, `go/disabled-certificate-check`, `js/disabled-certificate-validation`; Bandit B501) and block merges.
6. **Pinning (selective).** For high-value mobile apps, pin to the public key of the intermediate or own CA with at least one backup pin; avoid pinning leaf certificates that rotate.
7. **Service-to-service mTLS.** Use a mesh or internal CA (for example cert-manager, SPIFFE/SPIRE) with short-lived certificates so teams never need to bypass checks.
8. **Trim trust stores** in base images to the required public and internal roots; remove test and interception roots from production.

### Phase 3 — Roll out

- **Pilot:** fix internet-facing clients and anything handling credentials or payments first.
- **Broad:** publish the internal CA bundle to all base images and secret stores; switch SAST to blocking for new findings.
- **Enforce:** quarterly scans for bypass flags; exceptions require security sign-off and an expiry date.
- **Compatibility risks:** services with expired or misnamed certificates will fail once checks are enforced; TLS-inspecting proxies need their CA trusted explicitly. **Rollback:** fix the server certificate rather than reverting the client; as a short-term exception, trust a specific CA file for one destination only.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Remove bypasses from code | Application developers | M |
| Internal CA distribution and mTLS | PKI / platform team | M |
| SAST rules and CI gate | AppSec / DevOps | S |
| Mobile network security config and pinning | Mobile developers | M |
| Trust store hardening in images | Platform team | S |
| Detection content | SOC / detection engineering | S |

## 7. Verification and testing

- **Negative tests:** in CI, point each client at test endpoints serving a self-signed, expired and wrong-hostname certificate and assert the connection fails.

```bash
# Authorized test servers in staging; each command must fail
curl -sS https://self-signed.test.example/ ; echo "exit=$?"
curl -sS https://wrong-host.test.example/  ; echo "exit=$?"
openssl s_client -connect api.example.com:443 -servername api.example.com \
  -verify_return_error -verify_hostname api.example.com </dev/null
```

- **Unit tests:** mock TLS with a certificate for a different hostname and assert the client raises a verification error.
- **Mobile:** in an authorized test, route the app through an interception proxy whose CA is user-installed and confirm release builds refuse the connection.
- **SAST:** a branch introducing `verify=False` fails the build.

## 8. Detection and monitoring

**Log sources:** client TLS error logs, egress proxy / TLS inspection logs, Zeek `ssl.log` and `x509.log`, EDR network telemetry, certificate transparency monitoring.

**Key signals:**
- TLS sessions where the server certificate issuer is not in the organisation's expected set, especially for internal hostnames.
- Self-signed certificates presented for public SaaS domains.
- Sudden change of certificate fingerprint for a stable internal service.

```spl
index=zeek sourcetype=zeek_ssl validation_status!="ok"
| stats count values(server_name) AS sni values(issuer) AS issuers BY id.orig_h
| where count > 5
```

**Expected false positives:** legitimate TLS inspection proxies, captive portals, developer test environments, certificate renewals.

## 9. Incident response playbook

1. **Triage:** identify the client, the bypass (flag, custom trust manager, broad trust store), and the destinations affected; determine if traffic crossed untrusted networks.
2. **Contain:** push a fixed build or configuration; block the client from untrusted networks; revoke any interception roots wrongly installed.
3. **Eradicate:** remove the bypass, add a regression test, and scan the codebase for the same pattern.
4. **Recover:** rotate credentials, API keys and tokens sent over affected connections; force re-authentication of affected users.
5. **Scope:** review network logs for unknown issuers on affected destinations during the exposure window.
6. **Lessons learned:** fix the root cause that led to the bypass (usually missing internal CA distribution) and strengthen the CI gate.

## 10. Implementation checklist

- [ ] No `verify=False`, `InsecureSkipVerify`, `rejectUnauthorized: false` or equivalent in production code
- [ ] `NODE_TLS_REJECT_UNAUTHORIZED` not set in any deployment
- [ ] Hostname verification enabled in all low-level TLS usage
- [ ] Internal CA bundle distributed to images and clients
- [ ] SAST rules for disabled validation block merges
- [ ] Android network security config excludes user CAs in release
- [ ] iOS App Transport Security exceptions reviewed
- [ ] Pinning with backup pins for high-value mobile apps
- [ ] mTLS with automated rotation for internal services
- [ ] Production trust stores trimmed
- [ ] Negative TLS tests in CI
- [ ] Alerts on unexpected issuers for internal and key SaaS hosts

## 11. References

- OWASP Transport Layer Security Cheat Sheet
- OWASP Pinning Cheat Sheet
- OWASP Mobile Application Security Testing Guide (network communication)
- MITRE CWE-295: Improper Certificate Validation; CWE-297: Improper Validation of Certificate with Host Mismatch
- RFC 5280 — Internet X.509 PKI Certificate and CRL Profile
- RFC 6125 — Representation and Verification of Domain-Based Application Service Identity
- Android Developers — Network security configuration
- Georgiev et al., "The Most Dangerous Code in the World: Validating SSL Certificates in Non-Browser Software" (2012)
