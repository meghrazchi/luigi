# Cross-chain bridge compromise

> **Category:** Blockchain & Web3 · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Smart contract access control flaws](../31-blockchain-web3/07-smart-contract-access-control-flaws.md), [Wallet private key and seed phrase theft](../31-blockchain-web3/03-wallet-private-key-and-seed-phrase-theft.md), [Smart contract reentrancy](../31-blockchain-web3/01-smart-contract-reentrancy.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Replay attack](../15-cryptography-data/06-replay-attack.md), [Spear phishing](../12-social-engineering/02-spear-phishing.md)
> **Standards:** CWE-347 / CWE-345 / CWE-294 / MITRE ATT&CK T1078 / OWASP Smart Contract Top 10 — Access Control Vulnerabilities

## 1. Summary

A cross-chain bridge locks or burns assets on one chain and releases or mints matching assets on another, based on a message that a set of validators, a light client or an optimistic verifier attests to. A bridge compromise happens when that attestation can be forged, replayed or signed by an attacker, so the destination chain releases funds with nothing locked behind them. Bridges concentrate very large pooled balances behind one verification path, which is why they account for many of the largest losses in the industry. The control that matters most is a verification path with no single point of failure: a high threshold of independently operated, hardware-protected signers (or a light-client proof), strict message validation with replay protection, and rate limits that cap what any one failure can release.

## 2. How the attack works

A bridge is only as strong as the component that decides "this deposit really happened on the source chain". Attackers target that component rather than the cryptography of either chain.

- **Validator or multisig key compromise.** Many bridges use an M-of-N set of signers. If the threshold is low, signers are run by one organisation, or keys sit on internet-connected servers, an intruder who reaches enough keys can sign arbitrary withdrawals. The Ronin bridge loss in March 2022 (about 620M USD) involved 5 of 9 validator keys, reached partly through a social-engineering intrusion and a stale delegated-signing permission; the Harmony Horizon bridge (June 2022, about 100M USD) used a 2-of-5 multisig.
- **Signature or proof verification bugs.** The destination contract fails to check that the signatures or proof it accepts are genuine — for example by trusting an account or precompile that the caller can substitute. The Wormhole incident (February 2022, about 320M USD) stemmed from a signature-verification check on the Solana side that could be bypassed.
- **Initialization and upgrade mistakes.** A routine upgrade or initialization sets a trusted root, verifier address or validator set to a default value, making every message appear valid. The Nomad incident (August 2022, about 190M USD) followed an upgrade that marked a zero root as trusted, after which many unrelated copycats replayed the same pattern.
- **Message replay and domain confusion.** Messages lacking a unique nonce, source chain ID, destination chain ID and destination contract address can be replayed on another chain or twice on the same chain.
- **Off-chain relayer and front-end compromise.** Relayers, oracle nodes and admin consoles are ordinary servers; compromise of their hosts, cloud accounts or CI pipelines gives the same outcome as stolen keys.
- **Operator insider or custody risk.** Where a small team controls the keys, an insider, coercion or legal seizure can move funds (the Multichain collapse in 2023 is a frequently cited example).

Why it matters: a bridge typically holds the full collateral for every wrapped token it has issued, so one failure both steals the locked assets and leaves wrapped tokens on the other chain unbacked, spreading losses to every protocol that accepted them as collateral. Root causes are low signer thresholds, shared operational control, unverified message fields, unsafe upgrades and no limit on how much can leave per period.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker targets bridge verification path"] --> B["Compromise signer keys or relayer hosts"]
    A --> C["Find verification or initialization bug"]
    B --> D["Forged attestation for non-existent deposit"]
    C --> D
    D --> E["Destination contract accepts message"]
    E --> F["Mint or release of unbacked assets"]
    F --> G["Funds swapped and laundered"]
    K["High threshold of independent HSM or MPC signers"] -.blocks.-> B
    V["Strict proof and signature verification with domain separation"] -.blocks.-> C
    U["Timelocked audited upgrades with init checks"] -.blocks.-> C
    R["Nonce and chain ID replay protection"] -.blocks.-> E
    L["Per-asset rate limits and delayed large withdrawals"] -.blocks.-> F
    P["Guardian pause on invariant breach"] -.blocks.-> G
    F --> M1["Monitor: minted exceeds locked"]
    E --> M2["Monitor: signer set or verifier change event"]
```

## 4. Threat model

- **Preconditions:** the destination chain trusts an attestation that can be produced without a matching source-chain event — because signer keys are reachable, too few signers are needed, the verifier contract has a logic gap, or a message can be replayed; and no rate limit or delay prevents bulk release.
- **Assets at risk / impact:** all locked collateral in the bridge escrow; the value of every wrapped asset it issued; solvency of lending markets and AMMs that hold those wrapped assets; user trust and regulatory exposure for operators.
- **Affected environments:** lock-and-mint and burn-and-release token bridges, generic arbitrary-message bridges, validator/multisig bridges, optimistic bridges with challenge windows, light-client and zero-knowledge bridges, and the off-chain relayers, guardians and admin tooling around them.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Key management | High signer threshold (for example 2/3 or more) across independently operated organisations | Prevent | P1 |
| Key management | Signer keys in HSM, MPC or dedicated hardware, never in hot server memory or env vars | Prevent | P1 |
| Contract | Verify every signature or proof against the current signer set; reject duplicates and unsorted signers | Prevent | P1 |
| Contract | EIP-712 domain with chain ID, verifying contract, nonce and source chain in every message | Prevent | P1 |
| Contract | Per-asset, per-period rate limits; delay queue for withdrawals above a threshold | Prevent | P1 |
| Governance | Upgrades and signer-set changes via timelock plus multisig; initialization asserted in deployment scripts | Prevent | P1 |
| Operations | Hardened, isolated relayer and validator hosts; separate cloud accounts; MFA and phishing-resistant auth for operators | Prevent | P2 |
| SDLC | Audits, formal verification of verifier logic, invariant fuzzing (minted ≤ locked) | Prevent | P1 |
| Monitoring | Cross-chain reconciliation of locked vs minted supply; alerts on admin events | Detect | P1 |
| Response | Guardian pause role, pre-agreed incident runbook with exchanges and stablecoin issuers | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Document the trust model: who can attest a message, how many are needed, who operates each signer, where each key lives, and how the signer set can be changed.
- Inventory every contract on every chain (escrow, minter, verifier, proxy admin) and record its owner, upgrade path and timelock delay.
- Review message format: confirm it includes nonce, source chain ID, destination chain ID, destination contract and asset/amount, and that a consumed-message mapping exists.
- Check rate limits and caps per asset; compute the maximum loss if the verification path fails for one hour.
- Review the off-chain estate: relayer hosts, cloud accounts, CI/CD that deploys contracts, operator laptops, and any delegated signing permissions that were granted temporarily and never revoked.

### Phase 2 — Implement

1. **Raise and distribute the signer threshold.** Use a threshold such that compromise of any single organisation, cloud account or data centre cannot reach quorum. Track an explicit independence matrix (operator, hosting, client software, jurisdiction).
2. **Protect signer keys.** Keep validator keys in HSMs or MPC services with signing policies that check message fields (destination, amount caps) before signing; remove plaintext keys from servers. Rotate keys on a schedule and immediately after any operator change.
3. **Verify messages strictly with domain separation and replay protection.**

```solidity
pragma solidity ^0.8.20;
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

abstract contract BridgeVerifier is EIP712("Bridge", "1") {
    bytes32 private constant MSG_TYPEHASH = keccak256(
        "Release(uint256 srcChainId,uint256 nonce,address token,address to,uint256 amount)");
    mapping(bytes32 => bool) public consumed;      // replay protection
    mapping(address => bool) public isSigner;
    uint256 public threshold;

    function _verify(uint256 srcChainId, uint256 nonce, address token, address to,
        uint256 amount, bytes[] calldata sigs) internal returns (bytes32 digest) {
        digest = _hashTypedDataV4(keccak256(abi.encode(MSG_TYPEHASH, srcChainId, nonce, token, to, amount)));
        require(!consumed[digest], "replayed");
        require(sigs.length >= threshold && threshold > 0, "quorum");
        address last;
        for (uint256 i; i < sigs.length; ++i) {
            address s = ECDSA.recover(digest, sigs[i]);   // reverts on malformed sigs
            require(s > last && isSigner[s], "bad signer"); // strictly increasing: no duplicates
            last = s;
        }
        consumed[digest] = true;
    }
}
```

The EIP-712 domain separator binds the destination chain ID and verifying contract; the typed struct binds the source chain and nonce. `threshold > 0` guards against an uninitialized verifier accepting an empty signature list.

4. **Rate-limit releases.** Cap outflow per asset per window and queue larger withdrawals behind a delay that monitoring can act on.

```solidity
// Excerpt: rolling per-token outflow cap (called inside release)
struct Limit { uint128 capPerWindow; uint128 used; uint64 windowStart; uint64 window; }
mapping(address => Limit) public limits;

function _consumeLimit(address token, uint256 amount) internal {
    Limit storage l = limits[token];
    require(l.window != 0, "token not enabled");
    if (block.timestamp >= l.windowStart + l.window) {
        l.windowStart = uint64(block.timestamp);
        l.used = 0;
    }
    require(l.used + amount <= l.capPerWindow, "rate limited");
    l.used += uint128(amount);
}
```

5. **Govern upgrades and signer-set changes.** Route proxy upgrades, `threshold` changes and signer additions through an OpenZeppelin `TimelockController` owned by a Safe multisig; assert post-deployment state (non-zero threshold, expected signer set, trusted roots non-zero) in the deployment script and fail the pipeline otherwise.
6. **Harden off-chain components.** Run relayers and validators in isolated accounts with least-privilege IAM, no shared admin credentials, phishing-resistant MFA for operators, and signed, reviewed deployments. Revoke temporary delegations on a fixed expiry.
7. **Add a guardian pause.** A narrowly scoped `PAUSER_ROLE` (held by a monitoring-driven multisig) can pause releases but cannot move funds or change the signer set.

### Phase 3 — Roll out

- **Pilot:** deploy new verifier and rate-limit logic on testnet and a low-value route first; run monitoring in alert-only mode and tune thresholds against real traffic.
- **Broad:** migrate assets route by route; publish the new trust model and limits so integrators can assess risk.
- **Enforce:** enable rate limits and the withdrawal delay on all routes; make signer independence a contractual requirement for operators.
- **Compatibility risks:** rate limits can delay large legitimate transfers and market makers; a higher threshold raises latency and liveness risk if signers go offline. **Rollback:** limits are configurable through the timelock; keep the previous verifier behind the proxy history but never re-enable it without review.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Trust-model review and signer independence matrix | Protocol security lead | M |
| HSM/MPC signer migration and key rotation | Validator operators / infrastructure | L |
| Verifier, replay and rate-limit contract changes | Smart contract engineers | M |
| Timelock and multisig governance | Protocol governance / security | S |
| External audit and formal verification | AppSec / external auditors | L |
| Reconciliation monitoring and pause runbook | Security operations | M |

## 7. Verification and testing

- **Invariant fuzzing:** a Foundry invariant asserting total minted on the destination never exceeds total locked on the source in a simulated two-chain harness.

```solidity
// Foundry invariant (handler drives deposits, releases and signer changes)
function invariant_mintedNeverExceedsLocked() public view {
    assertLe(wrappedToken.totalSupply(), escrow.totalLocked());
}

function test_RevertWhen_MessageReplayed() public {
    bridge.release(srcChainId, 1, token, user, 1e18, validSigs);
    vm.expectRevert(bytes("replayed"));
    bridge.release(srcChainId, 1, token, user, 1e18, validSigs);
}
```

- **Negative unit tests:** duplicate signatures, signatures from removed signers, wrong chain ID, zero threshold and messages above the rate limit all revert.
- **Deployment assertions:** a post-deploy script reads `threshold`, signer set, timelock delay and proxy admin on every chain and compares them to a signed manifest.
- **Key custody audit:** confirm no signer key exists outside its HSM/MPC boundary (configuration review, not key extraction).
- **Authorized review:** independent audit and, where available, a bug bounty scoped to the verifier and relayers.

## 8. Detection and monitoring

**Log sources:** on-chain events from escrow, minter, verifier and proxy contracts on every chain (via an indexer or monitoring service such as OpenZeppelin Defender/Monitor, Forta or Tenderly alerts), relayer and validator host logs, HSM/MPC signing audit logs, cloud audit logs.

**Key signals:**
- Destination mint/release with no matching source-chain lock event within the expected latency.
- Wrapped supply exceeding locked collateral for any asset.
- `Upgraded`, signer-set, threshold or role-change events; any change outside a scheduled timelock operation.
- HSM/MPC signing requests outside policy (unusual destination, size, time) or from unexpected hosts.

```sql
-- Placeholder tables populated by an indexer: placeholder_src_locks, placeholder_dst_releases
SELECT r.tx_hash, r.token, r.amount, r.recipient, r.block_time
FROM placeholder_dst_releases r
LEFT JOIN placeholder_src_locks l
  ON l.message_id = r.message_id
WHERE r.block_time > NOW() - INTERVAL '15 minutes'
  AND l.message_id IS NULL;      -- release with no matching lock: page on-call immediately
```

**Expected false positives:** indexer lag on the source chain, chain reorganisations, and planned liquidity rebalancing by the operator (which should be pre-announced and suppressed by ticket).

## 9. Incident response playbook

1. **Triage:** confirm the anomaly (unbacked release, unexpected admin event) on a block explorer and a second indexer; identify affected routes and assets.
2. **Contain:** trigger the guardian pause on all routes, not just the affected one; ask signers to halt signing; revoke relayer credentials if hosts may be compromised.
3. **Coordinate:** notify centralised exchanges, stablecoin issuers and major integrators with attacker addresses so they can freeze or flag funds; engage chain-analysis firms and law enforcement.
4. **Scope:** determine the root cause (key compromise vs verification bug), signer hosts affected, and total unbacked supply per asset.
5. **Eradicate:** rotate every signer key, rebuild affected hosts from clean images, and deploy a fixed verifier through an expedited but reviewed upgrade.
6. **Recover:** reconcile supply, publish a post-mortem and a recovery or compensation plan, then unpause routes gradually with reduced limits.
7. **Lessons learned:** raise thresholds or move to proof-based verification, tighten rate limits, and add the failure mode to invariant tests.

## 10. Implementation checklist

- [ ] Trust model and signer independence matrix documented and reviewed
- [ ] Signer threshold such that no single organisation or cloud account reaches quorum
- [ ] All signer keys in HSM or MPC with field-checking signing policy
- [ ] EIP-712 domain plus nonce and source chain ID in every message; consumed-message mapping
- [ ] Verifier rejects duplicate, unsorted, unknown or zero-threshold signatures
- [ ] Per-asset rate limits and delayed queue for large releases
- [ ] Upgrades, threshold and signer changes only through timelock plus multisig
- [ ] Post-deployment state assertions in CI on every chain
- [ ] Invariant fuzzing for minted ≤ locked and replay tests in CI
- [ ] Reconciliation monitor for unbacked releases and admin events, paging on-call
- [ ] Guardian pause role tested in a drill
- [ ] Incident contact list for exchanges, issuers and analytics firms maintained

## 11. References

- OWASP Smart Contract Top 10
- OpenZeppelin Contracts documentation — EIP712, ECDSA, TimelockController, AccessControl
- EIP-712: Typed structured data hashing and signing
- EIP-155: Simple replay attack protection (chain ID)
- NIST SP 800-57 Part 1 — Recommendation for Key Management
- Public post-mortems of the Ronin, Wormhole, Nomad and Harmony Horizon bridge incidents
- MITRE CWE-347: Improper Verification of Cryptographic Signature
