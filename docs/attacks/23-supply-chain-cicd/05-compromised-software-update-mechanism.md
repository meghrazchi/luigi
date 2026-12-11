# Compromised software update mechanism

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Unsafe software update and patching gaps](../17-other/10-unsafe-software-update-and-patching-gaps.md), [Code signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [Managed service provider (MSP) compromise](../23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md)
> **Standards:** CWE-494 / MITRE ATT&CK T1195.002 / OWASP Top 10 2021 A08 Software and Data Integrity Failures

## 1. Summary

A compromised software update mechanism is when an attacker takes control of a vendor's trusted update channel (update servers, CDN origins, update metadata, or the keys that sign it) and uses it to push malicious code to every installed client at once. Clients are designed to trust and run updates automatically, often with high privileges, so one compromise reaches thousands of organizations. The control that matters most is end-to-end signed update metadata with offline, threshold-protected root keys, following The Update Framework (TUF), so that taking over a server or a single online key is not enough to ship a trusted update.

## 2. How the attack works

An update system has several parts: a server or CDN that hosts packages, metadata telling clients what the latest version is, a signing process, and a client that downloads, checks and installs. Each part is a place where trust can be subverted.

In depth:
- **Update server takeover.** Attackers who compromise the vendor's update server replace the hosted package or point the manifest at their own payload. In 2017 the NotPetya wiper was delivered through the update server of the Ukrainian accounting software M.E.Doc.
- **Signed malicious updates.** If the update signing key or the signing pipeline is also compromised, malicious updates pass client checks. In the 2019 ASUS Live Update incident (ShadowHammer), trojanized updates were signed with legitimate ASUS certificates and served from the official update servers, targeting a selected set of machines.
- **Metadata attacks without key theft.** Clients that verify only "is this signed by the vendor" can still be fooled: a freeze attack keeps clients on an old vulnerable version, a rollback attack serves an older signed version with known flaws, and a mix-and-match attack combines individually valid files. TUF was designed to counter exactly these.
- **Channel hijack.** DNS or BGP hijacking, expired update domains, or plain HTTP channels let attackers serve updates in transit to clients that do not authenticate content end to end.
- **Distribution partners.** Mirrors, resellers and remote management tools that redistribute updates extend the attack surface (see [MSP compromise](../23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md)).

This file covers compromise of the distribution and update channel. Tampering inside the build that produces the update is covered in [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md); clients that never verify updates and missing patches are covered in [Unsafe software update and patching gaps](../17-other/10-unsafe-software-update-and-patching-gaps.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker compromises update server, CDN or DNS"] --> B["Replaces package or manifest"]
    B --> C["Optionally obtains online signing key"]
    C --> D["Clients poll and download update"]
    D --> E["Client installs with high privileges"]
    E --> F["Mass compromise of customers"]
    T["TUF roles with offline threshold root and targets keys"] -.blocks.-> C
    V["Client verifies signed metadata, version and hash"] -.blocks.-> B
    R["Rollback and freeze protection via snapshot and timestamp"] -.blocks.-> D
    S["Staged rollout rings and kill switch"] -.blocks.-> F
    H["Hardened isolated update infrastructure"] -.blocks.-> A
    B --> X1["Alert: hosted hash differs from release inventory"]
    E --> X2["Alert: updater spawns unusual child process"]
```

## 4. Threat model

- **Preconditions:** the attacker controls part of the distribution path (server, storage bucket, CDN origin, DNS, mirror) or the signing step; clients trust whatever the channel serves, or trust a single key that is reachable online; no staged rollout or independent integrity check exists.
- **Assets at risk / impact:** every client installation of the product, often running as SYSTEM/root; customer networks reached via trusted software; the vendor's reputation and legal exposure.
- **Affected environments:** desktop auto-updaters (Windows services, macOS Sparkle, Electron autoUpdater), agents (EDR, monitoring, RMM), mobile and IoT/OTA firmware updates, automotive ECUs, package repositories run by vendors, and enterprise internal update mirrors.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | TUF-style metadata: separate root, targets, snapshot and timestamp roles | Prevent | P1 |
| Keys | Offline root and targets keys in HSMs with threshold (M-of-N) signing | Prevent | P1 |
| Client | Verify signature with a pinned key, version monotonicity and hash before install | Prevent | P1 |
| Client | Refuse expired metadata (freeze protection) and older versions (rollback) | Prevent | P1 |
| Infrastructure | Isolated, hardened update origin; write access only from release pipeline | Prevent | P1 |
| Release | Release inventory of expected hashes; publication requires two approvals | Prevent/Detect | P2 |
| Rollout | Staged rollout rings with health gates and a kill switch | Prevent/Respond | P2 |
| Consumer | Enterprise update rings and internal mirrors; app control for updaters | Prevent | P2 |
| Monitoring | Integrity monitoring of hosted files; EDR on updater behavior | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every update path the product uses: endpoints, storage buckets, CDNs, DNS zones, manifest formats, and which keys sign what.
- Check what the client verifies today: TLS only, a signature on the package, a signature on the manifest, version checks, expiry?
- Identify who and what can write to the update origin and the CDN configuration; review cloud IAM and CI credentials with that access.
- As a consumer, inventory third-party software with auto-update enabled and its privileges, especially agents running as SYSTEM/root.

### Phase 2 — Implement

1. **Adopt TUF (or Uptane for vehicles).** Separate responsibilities: `root` (offline, threshold) delegates to `targets` (offline or tightly controlled, signs what may be installed), `snapshot` (consistent view of all metadata), and `timestamp` (short-lived online key proving freshness). Compromise of the online timestamp key alone cannot introduce new code.
2. **Use a maintained TUF client library** rather than custom verification. Example with python-tuf:

```python
from tuf.ngclient import Updater

updater = Updater(
    metadata_dir="/var/lib/app/tuf-metadata",   # holds trusted root.json
    metadata_base_url="https://updates.example.com/metadata/",
    target_base_url="https://updates.example.com/targets/",
    target_dir="/var/lib/app/downloads",
)
updater.refresh()                       # verifies root, timestamp, snapshot, targets
info = updater.get_targetinfo("app-2.4.1.tar.gz")
if info is None:
    raise SystemExit("update not listed in signed targets metadata")
path = updater.find_cached_target(info) or updater.download_target(info)
# path now holds a file whose length and hashes match signed metadata
```

3. **If TUF is not yet possible, verify a signed manifest with a pinned key** and enforce version monotonicity and expiry in the client.

```go
func verifyManifest(raw, sig []byte, m Manifest, installed semver.Version) error {
	if !ed25519.Verify(pinnedUpdateKey, raw, sig) { // key compiled into the client
		return errors.New("manifest signature invalid")
	}
	if time.Now().After(m.Expires) {
		return errors.New("manifest expired: possible freeze attack")
	}
	if !m.Version.GreaterThan(installed) {
		return errors.New("not newer than installed: possible rollback")
	}
	return nil // then verify the package SHA-256 against m.SHA256 before install
}
```

4. **Platform updaters.** For macOS Sparkle, set `SUPublicEDKey` in `Info.plist` so updates must carry a valid EdDSA signature; for Electron and Windows installers, verify Authenticode publisher and hash before executing.
5. **Harden the update origin.** Host it in a dedicated cloud account; allow writes only from the release pipeline role; enable object versioning and immutability (for example S3 Object Lock) on released artifacts; protect DNS with registrar lock and DNSSEC; require MFA and change approval for CDN configuration.
6. **Staged rollout.** Release to internal and canary rings first, gate on crash and telemetry health, and keep a server-side kill switch that clients honor only when it is itself signed.
7. **Consumer side.** Route vendor updates through rings (pilot group before fleet), mirror critical updates internally where the vendor supports it, and use application control so updater processes can only launch expected signed binaries.

### Phase 3 — Roll out

- **Pilot:** ship a client release that verifies signed metadata in log-only mode and reports failures via telemetry.
- **Broad:** switch to enforcing verification after failure rates are understood; migrate keys to the offline threshold setup through a documented key ceremony.
- **Enforce:** remove legacy unsigned update endpoints; reject clients older than the first verifying release from receiving updates through the old path.
- **Compatibility risks:** old clients cannot verify new metadata and need a bridge release; clock skew on clients can trigger expiry failures (allow a bounded tolerance). **Rollback:** keep the bridge release path signed with the new keys, never fall back to unsigned delivery.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| TUF/signed-manifest client implementation | Product engineering | L |
| Key ceremony, offline and threshold keys | PKI / security engineering | M |
| Update origin hardening and DNS protection | Cloud platform / network | M |
| Staged rollout and kill switch | Release engineering / SRE | M |
| Consumer update rings and app control | IT operations / endpoint team | M |
| Integrity and behavior monitoring | Detection engineering | S |

## 7. Verification and testing

- **Client negative tests:** automated tests feed the client a tampered package, a manifest signed by the wrong key, an expired manifest and an older version; each must be rejected and logged.
- **TUF conformance:** run the library's test suite and your own repository tests (for example with the python-tuf repository simulator) for rollback, freeze and mix-and-match cases.
- **Origin integrity:** a scheduled job recomputes hashes of every hosted artifact and compares them to the release inventory.

```bash
aws s3api get-object-lock-configuration --bucket updates-example-prod
aws s3api list-object-versions --bucket updates-example-prod \
  --prefix targets/ --query 'Versions[?IsLatest==`true`].[Key,LastModified]'
```

- **Access review:** confirm only the release pipeline role has write access to the origin and CDN configuration.
- **Ring test:** confirm a release cannot reach the general ring without passing the canary health gate.

## 8. Detection and monitoring

**Log sources:** object storage and CDN access/audit logs, release pipeline logs, DNS registrar and zone change logs, client update telemetry (verification failures), EDR process telemetry for updater binaries on your own and customer endpoints.

**Key signals:**
- Writes to the update origin not originating from the release pipeline role.
- Hosted artifact hashes or manifests that differ from the release inventory.
- Spikes in client signature or metadata verification failures.
- Updater processes spawning shells, scripting engines or unexpected network connections.

```yaml
title: Software updater spawns shell or script interpreter
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\VendorUpdater.exe'   # placeholder: your updater binaries
      - '\UpdateAgent.exe'     # placeholder
  selection_child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\wscript.exe'
      - '\mshta.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Installers that legitimately run post-install scripts
level: high
```

**Expected false positives:** updaters that run legitimate post-install scripts, CDN cache purges and re-uploads during planned releases.

## 9. Incident response playbook

1. **Triage:** confirm which files or metadata on the update channel differ from the release inventory and since when; preserve server, CDN and pipeline logs.
2. **Contain:** take the update channel offline or activate the signed kill switch; revoke compromised online keys; block malicious hashes in EDR for your own fleet and share them with customers.
3. **Scope:** use download logs and client telemetry to list which clients fetched the malicious update, and determine whether the signing keys or only the hosting was compromised.
4. **Eradicate:** rebuild the update infrastructure from known-good configuration; rotate compromised TUF roles (root rotation if needed); close the initial access path.
5. **Recover:** publish a clean signed release that supersedes the malicious one, provide customers with detection and remediation guidance, and coordinate disclosure with CERTs.
6. **Lessons learned:** move remaining online keys offline or to threshold signing and add origin integrity checks that would have detected the change sooner.

## 10. Implementation checklist

- [ ] Update paths, endpoints, keys and write permissions mapped
- [ ] Client verifies signed metadata with a pinned key before install
- [ ] Rollback (version) and freeze (expiry) protection enforced in the client
- [ ] TUF roles separated; root and targets keys offline with threshold signing
- [ ] Update origin isolated; writes only from the release pipeline role
- [ ] Released artifacts immutable (versioning and object lock)
- [ ] DNS registrar lock and DNSSEC on update domains
- [ ] Staged rollout rings with health gates and signed kill switch
- [ ] Release inventory of expected hashes with scheduled comparison
- [ ] Alerts on unexpected origin writes and verification-failure spikes
- [ ] EDR rule for updaters spawning shells or scripting engines
- [ ] Consumer-side update rings and app control for third-party updaters

## 11. References

- The Update Framework (TUF) specification
- Uptane Standard for Design and Implementation (automotive OTA)
- python-tuf documentation — `ngclient` Updater
- Sparkle documentation — EdDSA signing and `SUPublicEDKey`
- NIST SP 800-161 Rev. 1 — Cybersecurity Supply Chain Risk Management Practices
- NIST SP 800-218 — Secure Software Development Framework (SSDF)
- CISA — Defending Against Software Supply Chain Attacks
- MITRE CWE-494: Download of Code Without Integrity Check
- MITRE ATT&CK T1195.002 Compromise Software Supply Chain
