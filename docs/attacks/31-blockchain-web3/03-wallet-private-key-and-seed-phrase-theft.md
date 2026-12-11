# Wallet private key and seed phrase theft

> **Category:** Blockchain & Web3 · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Wallet drainer phishing](../31-blockchain-web3/04-wallet-drainer-phishing.md), [Cross-chain bridge compromise](../31-blockchain-web3/05-cross-chain-bridge-compromise.md), [Infostealer](../11-malware-endpoint/13-infostealer.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md)
> **Standards:** CWE-522 / CWE-312 / CWE-798 / MITRE ATT&CK T1552, T1555, T1115, T1566

## 1. Summary

A blockchain private key or the seed phrase (BIP-39 mnemonic) it is derived from is the asset itself: whoever holds it can sign transfers, and there is no bank, password reset or chargeback. Keys are stolen from developer laptops and CI secrets, cloud storage and screenshots, browser-extension wallet data harvested by infostealers, and via social engineering of the people who hold signing keys. The control that matters most is to never keep valuable keys as plaintext secrets at all: put treasury and protocol-admin authority behind a threshold multisig (for example Safe) whose signers use hardware wallets, HSM or MPC custody, so no single stolen key moves funds.

## 2. How the attack works

An externally owned account (EOA) is controlled by one secp256k1 private key; HD wallets derive many keys from one seed phrase (BIP-32/39/44). Anyone who learns that material can import it into any wallet and sign immediately, from anywhere, and on-chain transfers are final within minutes.

Common theft paths:
- **Developer and deployer keys in plaintext.** Private keys in `.env` files, Hardhat/Foundry configs, shell history, notebooks, Docker images or public repositories. Automated scanners watch public commits and sweep funded keys within seconds.
- **CI/CD and cloud secrets.** Deployer keys stored as pipeline variables or in cloud secret stores are exposed when a pipeline, dependency or cloud account is compromised.
- **Infostealer malware.** Commodity stealers target browser-extension wallet storage (for example MetaMask's extension data directory), desktop wallet files, password-manager vaults and screenshots or text files containing "seed" or "mnemonic". Encrypted vaults are then brute-forced offline if the password is weak.
- **Clipboard and supply-chain malware.** Clipper malware swaps copied addresses; malicious npm/PyPI packages and fake wallet apps or browser extensions exfiltrate keys at generation or unlock time.
- **Social engineering of key holders.** Fake job offers, fake support agents asking for the seed phrase, and targeted attacks on validator or multisig signers. The 2022 Ronin bridge loss (about 620 million USD) followed compromise of five of nine validator keys, partly via a fake job offer; the Harmony Horizon bridge loss the same year involved only two keys of a 2-of-5 multisig.
- **Insecure key generation or handling in wallet software.** Weak randomness (the 2022 Profanity vanity-address generator flaw) or seed phrases accidentally sent to telemetry (the 2022 Slope wallet incident) expose many users at once.
- **Physical and backup exposure.** Seed phrases photographed, stored in cloud notes or email drafts, or written backups found during burglary or by insiders.

Why it matters: there is no revocation for an EOA key; the only remedy is to move remaining assets to a new key before the thief does, and many thefts are automated sweeps that complete in a single block.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Key material in plaintext or on hot device"] --> B["Exposure via repo, CI, infostealer or social engineering"]
    B --> C["Attacker imports key or seed"]
    C --> D["Signs transfer or admin transaction"]
    D --> E["Funds swept and laundered"]
    KMS["HSM, KMS or MPC custody with no plaintext key"] -.blocks.-> A
    HW["Hardware wallets for signers"] -.blocks.-> B
    SCAN["Secret scanning and pre-commit hooks"] -.blocks.-> B
    EDR["EDR and infostealer controls on signer devices"] -.blocks.-> B
    MS["Safe multisig threshold for value and admin"] -.blocks.-> D
    TL["Timelock and spending limits"] -.blocks.-> E
    B --> M1["Detect: secret-scan alert or wallet-file access"]
    D --> M2["Detect: outflow not from approved path"]
```

## 4. Threat model

- **Preconditions:** a private key or seed phrase exists in recoverable form outside a hardware boundary (file, environment variable, clipboard, screenshot, cloud note, unlocked extension); or a single key controls significant value or contract admin rights; or key holders can be socially engineered into revealing or using keys.
- **Assets at risk / impact:** treasury and hot-wallet balances, user funds in custody, protocol admin/upgrade rights (a stolen admin key can upgrade contracts and drain all users), validator stakes, NFTs, and reputation; losses are typically total and irreversible.
- **Affected environments:** developer workstations, CI/CD (GitHub Actions, GitLab CI), cloud secret stores, exchange and custodian hot wallets, validator and bridge signer infrastructure, browser-extension and mobile wallets, and individual users' devices.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Custody | Safe multisig (threshold, e.g. 3-of-5) for treasury and all contract admin roles | Prevent | P1 |
| Custody | Signers on hardware wallets; server signing via HSM, cloud KMS or MPC | Prevent | P1 |
| Custody | Tiered wallets: small hot balance, cold/multisig for the rest, automated top-ups | Prevent | P1 |
| Dev | No plaintext keys in repos or `.env`; encrypted keystores or hardware for deploys | Prevent | P1 |
| SDLC | Secret scanning (pre-commit and server side) for keys and mnemonics | Prevent/Detect | P1 |
| Endpoint | Dedicated, hardened signer devices with EDR and app allowlisting | Prevent | P2 |
| People | Signer verification procedures, anti-social-engineering training | Prevent | P2 |
| Contract | Timelock on admin actions, spending limits, guardian pause | Prevent/Respond | P2 |
| Backup | Seed backups offline (steel/paper), split (SLIP-39 Shamir) or BIP-39 passphrase, geographically separated | Prevent | P2 |
| Monitoring | On-chain outflow monitors on all controlled addresses | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an inventory of every address the organisation controls: purpose, chain, balance, privileges (owner, admin, upgrader, minter, pauser), and how its key is stored.
- Flag any address with value or privilege controlled by a single EOA key.
- Run historical secret scanning across all repositories, container images and CI variables for 64-hex-character private keys, keystore JSON and 12/24-word mnemonics.
- Identify signers and their devices; check whether signing happens on general-purpose laptops with email and browsing.
- Review backup locations for seed phrases (cloud notes, password managers, photos) and who knows them.

### Phase 2 — Implement

1. **Move value and admin rights behind a Safe multisig.** Transfer `owner`/`DEFAULT_ADMIN_ROLE` and treasury balances to a Safe with a threshold such that compromising any minority of signers is insufficient; signers use distinct hardware wallets from different vendors where practical.
2. **Remove plaintext deployer keys.** Use Foundry's encrypted keystore or a hardware wallet instead of `PRIVATE_KEY` environment variables.

```bash
# Import a deployer key into an encrypted keystore (prompted, not in shell history)
cast wallet import deployer --interactive

# Deploy using the keystore account or a Ledger, never a raw key on the command line
forge script script/Deploy.s.sol --rpc-url "$RPC_URL" \
  --account deployer --sender 0xYourDeployerAddress --broadcast

forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --ledger --broadcast
```

3. **Use non-exportable keys for automated signing.** For bots and relayers, generate secp256k1 keys inside a cloud KMS or HSM so the private key never leaves the boundary; restrict `kms:Sign` to the relayer role.

```bash
aws kms create-key \
  --key-spec ECC_SECG_P256K1 \
  --key-usage SIGN_VERIFY \
  --description "relayer signing key - low balance hot wallet"
```

4. **Least-value hot wallets.** Keep hot-wallet balances to an operational float; refill from the multisig on a schedule with alerting.
5. **Secret scanning.** Add a pre-commit hook and CI job (for example gitleaks or GitHub secret scanning with push protection) plus a custom rule for raw keys.

```toml
# .gitleaks.toml (excerpt) - extends the default ruleset
[extend]
useDefault = true

[[rules]]
id = "evm-private-key"
description = "Possible raw EVM private key"
regex = '''(?i)(private[_-]?key|pk|deployer[_-]?key)\s*[:=]\s*['"]?(0x)?[a-f0-9]{64}\b'''
keywords = ["private_key", "privatekey", "pk", "deployer_key"]
```

6. **Harden signer endpoints.** Dedicated devices used only for signing, full-disk encryption, EDR, browser-extension allowlist, no email or chat on the device; block known wallet-file access by non-wallet processes where the EDR supports it. See [Infostealer](../11-malware-endpoint/13-infostealer.md).
7. **Timelocks and limits.** Put upgrade and parameter changes behind `TimelockController` so a stolen admin path still has a delay in which the guardian can react; use Safe spending-limit modules for routine payments.
8. **Seed backup policy.** Seeds never typed into a computer or photographed; offline backups (metal plates) in separate secure locations; consider SLIP-39 Shamir shares or a BIP-39 passphrase held separately.
9. **People controls.** Out-of-band verification for any signing request, a rule that no legitimate party ever asks for a seed phrase, and training for signers on fake job offers and support impersonation.

### Phase 3 — Roll out

- **Pilot:** create the Safe on a testnet, rehearse a full signing ceremony, ownership transfer and an emergency pause; measure signer response time.
- **Broad:** transfer admin roles contract by contract (via the existing owner) and verify on-chain that the old EOA has no remaining privileges; migrate treasury in tranches.
- **Enforce:** policy that no new contract ships with an EOA owner; secret-scanning push protection blocking; quarterly signer and access review.
- **Compatibility risks:** multisig thresholds slow emergency response, and lost signer devices can lock funds. **Rollback/resilience:** keep a documented signer-replacement procedure, spare enrolled hardware wallets, and a threshold that tolerates the loss of at least one signer.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Address and privilege inventory | Protocol security | S |
| Safe deployment and role transfer | Protocol ops / governance | M |
| KMS/HSM/MPC signing for bots | Platform / DevOps | M |
| Secret scanning and pre-commit hooks | AppSec / DevOps | S |
| Signer endpoint hardening | IT security | M |
| Monitoring and runbook | Security operations | S |

## 7. Verification and testing

- **On-chain privilege check:** read `owner()`, `hasRole(DEFAULT_ADMIN_ROLE, ...)` and proxy admin slots for every contract and confirm they point to the Safe or timelock, not an EOA.

```bash
cast call "$CONTRACT" "owner()(address)" --rpc-url "$RPC_URL"
cast call "$SAFE" "getThreshold()(uint256)" --rpc-url "$RPC_URL"
cast call "$SAFE" "getOwners()(address[])" --rpc-url "$RPC_URL"
```

- **Secret scanning:** a CI test commit containing a dummy (unfunded) key is blocked by push protection or fails the pipeline.
- **Signing drill:** a scheduled exercise where signers verify and approve a test transaction and an emergency pause within the target time.
- **Endpoint posture:** EDR reports compliance for all signer devices; extension allowlist enforced via browser policy.
- **Authorized red-team:** social-engineering exercises against signer procedures only when authorized and in scope.

## 8. Detection and monitoring

**Log sources:** on-chain monitors (Forta, OpenZeppelin Defender/Monitor, Tenderly alerts) on every controlled address; secret-scanning alerts; EDR telemetry on signer devices; cloud KMS audit logs (for example CloudTrail `Sign` events).

**Key signals:**
- Any outgoing transfer or approval from a controlled address not initiated via the approved path (Safe transaction, relayer service).
- KMS `Sign` calls from an unexpected principal or at unusual volume.
- Non-wallet processes reading wallet extension or desktop wallet data.
- A secret-scanning hit for a key pattern in any repository or log.

```yaml
title: Non-browser process reading MetaMask extension storage
status: experimental
logsource:
  product: windows
  category: file_access
detection:
  selection:
    TargetFilename|contains: '\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn'
  filter_browsers:
    Image|endswith:
      - '\chrome.exe'
      - '\msedge.exe'
      - '\brave.exe'
  condition: selection and not filter_browsers
level: high
```

**Expected false positives:** backup agents and EDR or AV scanners reading the profile directory, browser updates, and sanctioned wallet migration tools; allowlist by signed image path.

## 9. Incident response playbook

1. **Triage:** confirm which key or seed is exposed, what addresses derive from it, and what balances and privileges they hold across chains.
2. **Contain:** immediately move remaining assets to a fresh, clean address (prepared in advance) and revoke the compromised address's roles via multisig; pause contracts if an admin key is affected; revoke token approvals granted by the address.
3. **Scope:** trace stolen funds, identify the exposure path (repo, CI, endpoint, person), and check whether other keys shared that path.
4. **Eradicate:** rotate every key that shared the exposure path, rebuild affected endpoints, remove secrets from history and images, and close the social-engineering vector.
5. **Recover:** notify exchanges, stablecoin issuers and law enforcement for possible freezes; communicate with users; restore operations with the new keys under multisig.
6. **Lessons learned:** remove any remaining single-key authority, shorten hot-wallet float, and update signer procedures.

## 10. Implementation checklist

- [ ] Inventory of all controlled addresses, balances and privileges
- [ ] Treasury and all admin roles held by a Safe multisig with hardware-wallet signers
- [ ] No EOA owners on production contracts; verified on-chain
- [ ] Deployer keys in encrypted keystores or hardware wallets, not `.env`
- [ ] Bot/relayer keys non-exportable in KMS, HSM or MPC
- [ ] Hot-wallet balances capped with scheduled top-ups
- [ ] Secret scanning with push protection and custom private-key rule
- [ ] Dedicated hardened signer devices with EDR
- [ ] Timelock on upgrades and parameter changes
- [ ] Offline, split seed backups; no seeds in cloud notes or photos
- [ ] Outflow and KMS-usage monitors routed to on-call
- [ ] Pre-provisioned clean rescue addresses and a rehearsed key-compromise runbook

## 11. References

- MITRE CWE-522, CWE-312 and CWE-798
- MITRE ATT&CK T1552 Unsecured Credentials, T1555 Credentials from Password Stores, T1115 Clipboard Data, T1566 Phishing
- BIP-32, BIP-39 and BIP-44; SLIP-0039 Shamir's Secret-Sharing for Mnemonic Codes
- Safe documentation — Safe{Wallet} and Safe smart account owners and thresholds
- Foundry Book — `cast wallet` and keystore usage
- AWS KMS Developer Guide — asymmetric keys (ECC_SECG_P256K1)
- NIST SP 800-57 Part 1 — Recommendation for Key Management
- CryptoCurrency Security Standard (CCSS)
- OWASP Secrets Management Cheat Sheet
