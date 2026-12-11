# Hardcoded secrets

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Firmware dumping via SPI/I2C flash](../07-embedded-iot-radio/02-firmware-dumping-via-spi-i-c-flash.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md)
> **Standards:** CWE-798 / CWE-321 / CWE-259 / MITRE ATT&CK T1552.001 (Unsecured Credentials: Credentials In Files) / OWASP Top 10 A07:2021 Identification and Authentication Failures

## 1. Summary
Passwords, API keys, encryption keys and certificates embedded in source code, compiled binaries, mobile apps or device firmware can be recovered by anyone who obtains the artifact. Because the same secret ships in every install, one extraction compromises every user or device, and the secret usually cannot be rotated without a software update. The most important control is never shipping shared secrets in artifacts: fetch secrets at runtime via workload identity, and provision unique per-device credentials in hardware-backed storage.

## 2. How the attack works
Keys and passwords embedded in code or firmware are extracted and reused.

Static secrets in binaries, mobile apps, or device firmware are recovered by anyone who obtains the artifact, and because they are shared across all installs, one extraction compromises everyone. Artifacts are easy to obtain — apps are downloadable, firmware is published for updates or dumped from flash, containers are pullable — and string extraction or decompilation reveals embedded values; obfuscation only slows this down. Typical cases: a mobile app holding a third-party API key with full account rights, firmware with a hardcoded root password or a single fleet-wide TLS/signing key, a backend with a static JWT signing secret or database password in a config class. Rotation is hard because the secret is baked into every copy in the field.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker obtains artifact - app, firmware, binary, image"] --> A2["Extracts strings or decompiles"]
    A2 --> A3["Recovers shared secret"]
    A3 --> A4["Reuses secret against backend or other devices"]
    A4 --> A5["Fleet-wide or tenant-wide compromise"]
    C1["Runtime secret fetch via workload identity"] -.blocks.-> A3
    C2["Short-lived backend tokens instead of app API keys"] -.blocks.-> A3
    C3["Unique per-device keys in TPM / secure element / Keystore"] -.blocks.-> A5
    C4["Artifact secret scanning gates release"] -.blocks.-> A1
    C5["Rotation runbook with SLA"] -.blocks.-> A4
    D1["One credential used from many devices or IPs"] -.detects.-> A4
    D2["Vault / Key Vault audit - unexpected identities"] -.detects.-> A4
```

## 4. Threat model
- **Preconditions:** a secret is embedded in a distributable artifact; attacker can obtain the artifact; the secret is valid and grants access beyond a single install.
- **Assets at risk / impact:** backend APIs and third-party accounts (billing, messaging, maps), device fleets (remote access), encrypted data protected by a shared key, code-signing/update integrity.
- **Affected environments:** mobile apps (Android APK/AAB, iOS IPA), desktop apps, IoT/embedded firmware, container images, JavaScript bundles, server code and config.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Runtime secret retrieval (Vault, Secrets Manager, Key Vault) via workload identity | Prevent | P1 |
| Mobile/client | Exchange user auth for short-lived, scoped backend tokens; backend proxies third-party APIs | Prevent | P1 |
| Devices | Unique per-device keys/certs provisioned at manufacturing in TPM/secure element | Prevent | P1 |
| Pipeline | Secret scanning of source, images, APK/IPA and firmware before release | Prevent | P1 |
| Credential design | Scope and restrict any unavoidable client key (API restrictions, app attestation) | Prevent | P2 |
| Operations | Rotation runbook with defined SLA | Respond | P1 |
| Monitoring | Usage anomaly detection per credential | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Scan source and history with gitleaks/trufflehog; scan built artifacts: images with Trivy `--scanners secret`, APK/IPA with a mobile static analyzer (e.g. MobSF), firmware with a firmware analyzer (e.g. EMBA).
- For each finding record: secret type, scope, whether it is shared across installs, and how it can be rotated.
- Check whether any two devices share a credential (manufacturing records, certificate serials).

### Phase 2 — Implement
1. Fetch secrets at runtime from Vault / Secrets Manager / Key Vault using workload identity.
```csharp
// .NET - Azure Key Vault with managed identity (no secret in config)
var client = new SecretClient(new Uri("https://myvault.vault.azure.net/"),
                              new DefaultAzureCredential());
KeyVaultSecret db = await client.GetSecretAsync("db-password");
```
```python
import hvac
c = hvac.Client(url="https://vault.internal:8200")
c.auth.kubernetes.login(role="orders",
    jwt=open("/var/run/secrets/kubernetes.io/serviceaccount/token").read())
db = c.secrets.kv.v2.read_secret_version(path="orders/db")["data"]["data"]
```
2. Mobile apps should exchange user auth for short-lived backend tokens instead of shipping API keys; route third-party API calls through your backend, and where a client key is unavoidable restrict it (bundle ID / package + signing cert restrictions, quota) and add app attestation (Play Integrity API, App Attest).
3. Provision unique per-device keys/certificates at manufacturing, stored in a TPM, secure element, or Android Keystore / iOS Secure Enclave; generate keys on-device so the private key never leaves hardware, and register the public key/CSR with your device CA.
4. Remove hardcoded default passwords from firmware: require credential setup on first boot or derive per-device credentials.
5. Scan source with gitleaks/trufflehog, container images with Trivy `--scanners secret`, and firmware images with EMBA before release; gate the release pipeline on these scans.
```yaml
# CI release gate (GitHub Actions excerpt)
- name: Secret scan built image
  run: trivy image --scanners secret --exit-code 1 "$IMAGE"
- name: Secret scan repository history
  run: gitleaks detect --source . --redact --exit-code 1
```
6. Maintain a rotation runbook: on exposure revoke, rotate, and redeploy within a defined SLA; design every secret to be rotatable without a client release (dual-key acceptance windows, key IDs).

### Phase 3 — Roll out
- **Pilot:** migrate one backend service and one mobile feature to runtime secrets/backend tokens.
- **Broad:** move remaining services; introduce per-device provisioning in the next hardware revision and a field update for existing devices where possible.
- **Enforce:** release pipeline blocks on any artifact secret finding; architecture review rejects designs with shared embedded secrets.
- **Compatibility risks:** old app versions in the field using the embedded key; devices that cannot be re-provisioned. **Rollback:** keep old key accepted with tight scope and monitoring during a forced-upgrade window; restrict by attestation.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Artifact scanning and triage | AppSec engineer | M |
| Runtime secret retrieval | Backend developers / platform | M |
| Mobile token redesign | Mobile and backend developers | M |
| Per-device provisioning | Firmware / manufacturing engineering | L |
| Rotation runbook | Security operations | S |

## 7. Verification and testing
- Release pipeline gates on secret scans of the final artifacts (APK/IPA, firmware, images); a planted test secret fails the build.
- A review of manufacturing/PKI records confirms no two devices share a credential (unique certificate serials and public keys).
- Decompiled release builds (authorized, in scope) contain no usable credentials.
- Rotation drill: rotate a backend secret and confirm services pick it up without a code change; rotate a device certificate remotely.
- Configuration review confirms services authenticate to the secret store with workload identity, not a bootstrap static secret.

## 8. Detection and monitoring
- **Log sources:** API gateway / backend auth logs, third-party provider usage dashboards, Vault audit device, Azure Key Vault diagnostic logs, AWS CloudTrail (Secrets Manager), device management/PKI logs.
- **Signals:** one credential used from many devices/IPs or geographies; Vault/Key Vault audit logs showing access by unexpected identities; sudden third-party API quota spikes.

```spl
index=api_gateway auth_type=api_key
| stats dc(client_ip) as ips dc(geo_country) as countries dc(device_id) as devices by api_key_id
| where ips > 100 OR countries > 5 OR devices > 1000
| sort - ips
```
- **Expected false positives:** legitimately shared keys for public, low-privilege endpoints (should be rate-limited instead), CDN/proxy egress IPs.

## 9. Incident response playbook
1. **Triage:** identify the extracted secret, which artifact versions contain it, and what it grants; review usage logs since the artifact's release.
2. **Contain:** revoke or restrict the secret (scope, rate limit, IP/attestation restrictions) — balance against breaking legitimate installs.
3. **Eradicate:** ship a build/firmware without the embedded secret; move functionality behind backend-issued tokens; re-provision devices with unique keys.
4. **Recover:** force-upgrade clients; retire the old credential after the transition window; audit actions taken with it.
5. **Lessons learned:** add artifact scanning where it was missing; update secure design standards for clients and devices.

## 10. Implementation checklist
- [ ] Source, image, mobile and firmware artifacts scanned for secrets
- [ ] Services fetch secrets at runtime via workload identity
- [ ] No third-party API keys with broad rights in client apps
- [ ] Mobile apps use short-lived backend tokens and app attestation
- [ ] Unavoidable client keys restricted (package/bundle, quota)
- [ ] Per-device keys generated in TPM/secure element/Keystore
- [ ] No hardcoded default passwords in firmware
- [ ] Release pipeline blocks on artifact secret findings
- [ ] Every secret rotatable without a client release
- [ ] Rotation runbook with SLA documented and drilled
- [ ] Credential usage anomaly alerts live
- [ ] Secret store audit logs monitored

## 11. References
- OWASP Secrets Management Cheat Sheet
- OWASP Mobile Application Security Verification Standard (MASVS) — storage and crypto requirements
- NIST SP 800-57 Part 1 (Recommendation for Key Management)
- NISTIR 8259A IoT Device Cybersecurity Capability Core Baseline
- ETSI EN 303 645 (Cyber Security for Consumer IoT) — no universal default passwords
- HashiCorp Vault, AWS Secrets Manager and Azure Key Vault documentation
