# Code signing key compromise

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Compromised software update mechanism](../23-supply-chain-cicd/05-compromised-software-update-mechanism.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md)
> **Standards:** MITRE ATT&CK T1553.002, T1588.003 / OWASP Top 10 2021 A08 Software and Data Integrity Failures

## 1. Summary

A code signing key compromise happens when an attacker obtains, or gains the ability to use, the private key an organization uses to sign software, drivers, containers, packages or firmware. Anything signed with that key inherits the organization's reputation: operating systems, app stores, allowlisting tools and update clients accept it as genuine. The control that matters most is keeping signing keys non-exportable in hardware (an HSM or cloud KMS validated to FIPS 140-3) behind a signing service that only signs approved builds, so the key cannot be copied and every signature is attributable and logged.

## 2. How the attack works

A signature proves only that someone with access to the private key approved the bytes. If the key file, its password, or the system allowed to call the signing API is compromised, malware can be signed and will look exactly like a legitimate release.

In depth:
- **Key theft.** Private keys stored as `.pfx`/`.p12` files on build servers, developer laptops, file shares or in repositories are copied along with their passwords (often in a script or CI variable next to them). Leaked NVIDIA certificates in 2022 and Stuxnet's use of stolen Realtek and JMicron certificates are well-known examples of stolen certificates used to sign malware.
- **Signing oracle abuse.** Even when the key is in an HSM, an attacker who controls the build system or a privileged CI job can submit malicious binaries to the signing service and get them signed. The key never leaves the HSM, but the attacker still gets valid signatures.
- **Platform and firmware keys.** Leaked firmware or boot keys (for example the 2023 MSI leak that exposed Intel Boot Guard keys for affected products) cannot be revoked easily on deployed hardware and undermine secure boot for years.
- **Weak lifecycle.** Long-validity certificates, one key for all products, no timestamping and no tested revocation plan make a leak hard to contain: revoking the certificate without timestamped signatures invalidates every legitimate release too.

Since June 2023 the CA/Browser Forum Baseline Requirements for publicly trusted code signing certificates require private keys to be generated and stored in hardware crypto modules, which reduces file-based theft but does not prevent oracle abuse.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches build host, CI or developer machine"] --> B["Steals key file or gains signing API access"]
    B --> C["Signs malicious binary or package"]
    C --> D["Distributes via update channel or phishing"]
    D --> E["Endpoints trust and execute signed malware"]
    H["Non-exportable key in HSM or KMS"] -.blocks.-> B
    S["Signing service signs only approved provenance-verified builds"] -.blocks.-> C
    K["Keyless short-lived signing with transparency log"] -.blocks.-> B
    T["Timestamping plus rehearsed revocation"] -.blocks.-> E
    A2["Application control pins publisher and version"] -.blocks.-> E
    C --> X1["Alert: sign operation outside release pipeline"]
    C --> X2["Alert: unknown artifact in transparency log"]
```

## 4. Threat model

- **Preconditions:** the attacker can read the key material or call a signing interface; the signing path does not check what it is signing; verifiers trust the certificate or key without additional context such as provenance or version allowlists.
- **Assets at risk / impact:** customers and internal endpoints executing signed malware, organizational reputation and certificate trust, secure boot chains, app store and package registry accounts; revocation can disrupt every legitimately signed release.
- **Affected environments:** Windows Authenticode and kernel driver signing, Apple Developer ID and notarization, Android APK signing, Linux package signing (GPG for apt/rpm), container image signing (cosign/Notation), firmware and UEFI signing, package registries (npm provenance, PyPI attestations).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Key storage | Keys generated and held non-exportable in HSM/KMS (FIPS 140-3 Level 3 where possible) | Prevent | P1 |
| Access | Signing service with dedicated identity; no human or general CI access to keys | Prevent | P1 |
| Policy | Sign only artifacts with verified build provenance from protected branches | Prevent | P1 |
| Approval | Multi-party approval (M-of-N) for release and key operations | Prevent | P2 |
| Lifecycle | Separate keys per product/platform; short certificate validity; RFC 3161 timestamping | Prevent | P1 |
| Keyless | Sigstore keyless signing for containers/packages where supported | Prevent | P2 |
| Monitoring | Audit every sign operation; transparency log monitoring | Detect | P1 |
| Endpoint | Application control rules on publisher plus product/version | Prevent | P3 |
| Response | Pre-written revocation and re-signing runbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every signing key and certificate: purpose, issuing CA, algorithm, expiry, storage location, who and what can use it.
- Search file shares, repos, CI variables and build hosts for `.pfx`, `.p12`, `.pem`, `.key`, `.jks`, `.keystore` and GPG secret keyrings; check CI secret stores for signing passwords.
- Map signing flows: which pipeline signs what, from which branch, with which approvals, and whether timestamping is used.
- Check verifier behavior: what do update clients, deployment tools and admission controllers actually verify?

### Phase 2 — Implement

1. **Move keys into hardware.** Generate new keys inside an HSM or cloud KMS (AWS KMS, Azure Key Vault Managed HSM, Google Cloud KMS with HSM protection level) as non-exportable; obtain new certificates for them and retire file-based keys.
2. **Build a signing service.** Only one service identity can call the sign operation. Restrict it with a key policy, and have the service verify build provenance (SLSA provenance or equivalent attestation, protected branch, approved workflow) before signing.

```json
{
  "Sid": "OnlyReleaseSignerMaySign",
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::111122223333:role/release-signer" },
  "Action": ["kms:Sign", "kms:GetPublicKey"],
  "Resource": "*"
}
```

3. **Sign Windows binaries with an HSM-backed key and timestamp.** Use a KMS-aware signer (for example Jsign or a vendor signing service) and always timestamp so signatures stay valid after the certificate expires or is revoked from a later date.

```bash
jsign --storetype AWS --keystore eu-west-1 \
  --alias release-signing-key \
  --certfile release-cert-chain.pem \
  --tsaurl http://timestamp.example-ca.com \
  --alg SHA-256 \
  dist/app-setup.exe
```

4. **Use keyless signing for containers and packages** where possible: Sigstore cosign obtains a short-lived certificate from Fulcio bound to the CI OIDC identity and records the signature in the Rekor transparency log, so there is no long-lived key to steal.

```bash
# in CI, with id-token: write
cosign sign --yes registry.corp.example/app@sha256:<digest>

# at deploy time, verify the identity, not just "any signature"
cosign verify registry.corp.example/app@sha256:<digest> \
  --certificate-identity "https://github.com/corp/app/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

5. **Separate and shorten.** Use distinct keys per product line and platform, keep certificate validity short, and keep any offline root or GPG primary key on an air-gapped HSM with signing subkeys for routine use.
6. **Multi-party control.** Require two approvers for release signing jobs (protected environment with reviewers) and M-of-N quorum for HSM administrative operations.
7. **Plan revocation.** Document how to revoke each certificate (with the CA's revocation date option to keep earlier timestamped releases valid), how to publish new keys to update clients, and how to notify platform vendors.

### Phase 3 — Roll out

- **Pilot:** move the highest-impact key (installers, drivers or update manifests) to the HSM-backed signing service first.
- **Broad:** migrate remaining keys; switch container signing to cosign with admission-time verification.
- **Enforce:** delete or revoke file-based keys; block signing outside the service by policy; alert on any sign call by other principals.
- **Compatibility risks:** new certificates may reset SmartScreen reputation; old verifiers may not support new algorithms or timestamp formats. **Rollback:** keep the old certificate valid (not revoked) until the new path is proven, unless it is known compromised.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Key inventory and discovery | Security engineering / PKI team | M |
| HSM/KMS provisioning and key ceremony | PKI team | M |
| Signing service with provenance checks | Platform / release engineering | L |
| Keyless signing and admission verification | Platform / Kubernetes team | M |
| Revocation runbook and vendor contacts | PKI team / incident response | S |
| Sign-operation monitoring | Detection engineering | S |

## 7. Verification and testing

- **Non-exportability:** confirm key attributes in the HSM/KMS (for AWS KMS, key origin `AWS_KMS` or `AWS_CLOUDHSM` with no import; for PKCS#11, `CKA_EXTRACTABLE` false and `CKA_SENSITIVE` true).
- **No stray keys:** a scheduled scan of repos, shares and build hosts finds no private key files or keystores.
- **Signature checks:** verify releases are signed and timestamped.

```powershell
signtool verify /pa /v /all dist\app-setup.exe
Get-AuthenticodeSignature dist\app-setup.exe |
  Select-Object Status, SignerCertificate, TimeStamperCertificate
```

- **Policy test:** submitting an artifact without valid provenance, or from a non-protected branch, to the signing service is rejected.
- **Admission test:** an unsigned image, or one signed by a different identity, is rejected by the cluster policy.
- **Revocation drill:** run a tabletop or test-CA exercise of the revocation runbook.

## 8. Detection and monitoring

**Log sources:** KMS/HSM audit logs (CloudTrail `Sign` events, Azure Key Vault diagnostic logs, Cloud KMS audit logs), signing service logs, Rekor transparency log monitors, EDR telemetry of files signed with your certificate, external threat intelligence on your certificate thumbprints.

**Key signals:**
- Sign operations by any principal other than the signing service, or outside release windows.
- Signatures whose artifact hash does not match a known release in the release inventory.
- Rekor entries for your OIDC identity that do not correspond to pipeline runs.
- Your certificate seen on files in threat intelligence feeds.

```kql
// AWSCloudTrail table as ingested in Microsoft Sentinel
AWSCloudTrail
| where EventSource == "kms.amazonaws.com" and EventName == "Sign"
| where RequestParameters has "release-signing-key"
| where UserIdentityArn !endswith "role/release-signer"   // role name is a placeholder
| project TimeGenerated, UserIdentityArn, SourceIpAddress, RequestParameters
```

**Expected false positives:** key rotation tests, emergency manual signing approved through change management, new signer infrastructure not yet allowlisted.

## 9. Incident response playbook

1. **Triage:** determine whether key material was exfiltrated or only the signing interface was abused; list all signatures produced in the suspect window from audit and transparency logs.
2. **Contain:** disable the key or signing role, suspend release pipelines, and block known-malicious hashes in EDR and application control.
3. **Scope:** compare every signed artifact in the window against the release inventory; identify distribution channels and customers that received unknown signed files.
4. **Eradicate:** revoke the certificate with an appropriate revocation date, generate new keys in hardware, close the access path that led to the compromise.
5. **Recover:** re-sign legitimate releases with the new key, push new trust anchors through update channels, and notify customers, platform vendors (Microsoft, Apple, Google) and the issuing CA.
6. **Lessons learned:** add provenance checks or approvals that would have stopped the signing, and shorten key and certificate lifetimes.

## 10. Implementation checklist

- [ ] Inventory of all signing keys, certificates and their users
- [ ] No private key files in repos, shares, CI variables or build hosts
- [ ] Keys generated non-exportable in HSM/KMS (FIPS 140-3 validated)
- [ ] Only the signing service identity can call sign operations
- [ ] Signing requires verified provenance from protected branches
- [ ] Two-person approval for release signing and HSM admin tasks
- [ ] All signatures timestamped (RFC 3161)
- [ ] Separate keys per product/platform, short certificate validity
- [ ] Container and package signing uses cosign keyless with identity verification
- [ ] Every sign operation logged and alerted outside the expected principal
- [ ] Transparency log monitoring for your identities
- [ ] Revocation and re-signing runbook rehearsed

## 11. References

- CA/Browser Forum — Baseline Requirements for the Issuance and Management of Publicly-Trusted Code Signing Certificates
- NIST — Security Considerations for Code Signing (Cybersecurity White Paper, 2018)
- NIST FIPS 140-3 — Security Requirements for Cryptographic Modules
- NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management
- Sigstore documentation — cosign, Fulcio and Rekor
- SLSA specification — provenance and build track
- Microsoft documentation — SignTool and Authenticode timestamping
- MITRE ATT&CK T1553.002 Subvert Trust Controls: Code Signing; T1588.003 Obtain Capabilities: Code Signing Certificates
