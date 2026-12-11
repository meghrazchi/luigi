# Wallet drainer phishing

> **Category:** Blockchain & Web3 · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Wallet private key and seed phrase theft](../31-blockchain-web3/03-wallet-private-key-and-seed-phrase-theft.md), [Phishing](../12-social-engineering/01-phishing.md), [Lookalike and typosquatted domains](../25-dns-domain/03-lookalike-and-typosquatted-domains.md), [Domain and registrar account hijacking](../25-dns-domain/02-domain-and-registrar-account-hijacking.md), [Third-party script and CDN compromise](../24-browser-client-side/08-third-party-script-and-cdn-compromise.md), [Social media and angler phishing](../12-social-engineering/16-social-media-and-angler-phishing.md)
> **Standards:** CWE-451 / MITRE ATT&CK T1566, T1583.001, T1204

## 1. Summary

Wallet drainers are phishing kits, often sold as drainer-as-a-service, that trick a user into connecting a wallet to a fake or compromised dApp and signing a transaction or off-chain message that grants the attacker control of the user's assets. Unlike key theft, the victim never reveals a seed phrase: they sign an unlimited token approval, an NFT `setApprovalForAll`, a Permit/Permit2 signature or a marketplace order that looks harmless in a wallet prompt. The control that matters most is making every signature legible and verified before it is approved: clear signing of EIP-712 typed data on hardware wallets, transaction simulation that shows asset changes, and minimal, exact, short-lived approvals, backed by regular revocation of standing allowances.

## 2. How the attack works

Lures bring the victim to a phishing page: compromised project X/Discord accounts announcing a "mint" or "airdrop", search and social ads, lookalike domains, address-poisoning transactions, fake support DMs, and occasionally real dApp front-ends hijacked through DNS/registrar takeover or a compromised third-party script (the December 2023 Ledger Connect Kit npm compromise injected a drainer into many dApps). The kit fingerprints the connected wallet, values its holdings, and requests the signature that captures the most value.

Signature types abused:
- **On-chain approvals.** ERC-20 `approve` for the maximum amount, or ERC-721/1155 `setApprovalForAll(operator, true)`, after which the attacker's contract can transfer the assets at any time.
- **Off-chain permits.** EIP-2612 `permit` and Uniswap Permit2 (`PermitSingle`, `PermitBatch`, `PermitTransferFrom`) signatures cost no gas and are submitted later by the attacker; users often do not realise a "sign message" prompt authorises spending.
- **Marketplace orders.** Off-chain listing signatures (for example Seaport orders) that sell NFTs for near-zero value to the attacker.
- **Blind signing.** Raw hash signing (`eth_sign`, now disabled by default in major wallets) or hardware wallets showing only a hash; in early 2025 a large exchange lost about 1.5 billion USD after a compromised multisig web interface presented signers with a benign-looking transaction whose underlying payload changed contract logic.
- **Account delegation.** Since EIP-7702 (Pectra, 2025), EOAs can sign authorisations that delegate account code to a contract; a malicious delegation gives broad control and is a new drainer target.
- **Direct transfers dressed up.** Native-token transfers labelled "claim" or "verify", and fake security or revoke tools.

Why it matters: drainers have taken hundreds of millions of dollars per year from individuals, DAOs and companies; approvals persist long after the phishing page is gone, and a single signature can expose an entire wallet across many tokens.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Lure via hijacked social account, ad or lookalike domain"] --> B["Victim connects wallet to drainer site"]
    B --> C["Site requests approval, permit or order signature"]
    C --> D["Wallet shows opaque or misleading prompt"]
    D --> E["Victim signs"]
    E --> F["Attacker uses approval to transfer assets"]
    DOM["Domain monitoring, registrar lock, account MFA"] -.blocks.-> A
    BL["Wallet and browser phishing blocklists"] -.blocks.-> B
    MIN["dApp requests exact, short-lived EIP-712 permits"] -.blocks.-> C
    CS["Clear signing and transaction simulation"] -.blocks.-> D
    HW["Hardware wallet verify-on-device policy"] -.blocks.-> E
    REV["Approval revocation and Permit2 lockdown"] -.blocks.-> F
    C --> M1["Detect: approval to new unverified spender"]
    F --> M2["Detect: transferFrom sweep from monitored wallet"]
```

## 4. Threat model

- **Preconditions:** a user or signer can be lured to a malicious or compromised front-end; the wallet prompt does not render intent clearly or the user approves without reading; standing unlimited approvals or permit-enabled tokens are present; the organisation's dApp front-end, domain or third-party scripts can be tampered with.
- **Assets at risk / impact:** ERC-20 balances, NFTs, staked or LP positions, DAO and treasury funds held by Safe signers, and user trust in a project whose brand or front-end was used; on-chain losses are typically irreversible.
- **Affected environments:** browser-extension wallets, mobile wallets via WalletConnect, hardware wallets used in blind-signing mode, multisig web interfaces, dApp front-ends and their CDN/npm dependencies, project social and community channels.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Wallet / user | Hardware wallet with clear signing; refuse blind signing | Prevent | P1 |
| Wallet / user | Transaction simulation showing balance and approval changes before signing | Prevent | P1 |
| Wallet / user | Periodic revocation of approvals; Permit2 `lockdown` and nonce invalidation | Respond | P1 |
| Org signers | Verify Safe transaction hash and decoded calldata on device and in an independent tool | Prevent | P1 |
| dApp | EIP-712 typed data with explicit domain, exact amounts and short deadlines | Prevent | P1 |
| dApp | Front-end integrity: pinned dependencies, SRI, CSP, build provenance | Prevent | P1 |
| Brand | Registrar lock, DNSSEC, lookalike-domain monitoring, MFA on social accounts | Prevent/Detect | P1 |
| Ecosystem | Report drainer domains and contracts to wallet blocklists | Respond | P2 |
| Monitoring | Alerts on approvals and transfers from organisation wallets | Detect | P1 |
| People | Training: "sign message" can move funds; official links only | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory organisation wallets and Safes, their signers, and current token approvals (ERC-20 allowances, `isApprovedForAll`, Permit2 allowances).
- Check whether signers use hardware wallets in blind-signing mode and how Safe transactions are verified.
- Audit your dApp's signing requests: are approvals unlimited, are permits long-lived, are EIP-712 domains complete (`name`, `version`, `chainId`, `verifyingContract`)?
- Review front-end supply chain: npm dependencies, third-party scripts, CDN, CSP, and who can change DNS and deploy.
- Review MFA and recovery on project domains, X, Discord and Telegram admin accounts.

### Phase 2 — Implement

1. **Signer policy.** All organisation signers use hardware wallets with clear signing enabled; blind signing is disabled except for documented exceptions; every Safe transaction is verified by comparing the safeTxHash and decoded calldata shown on the device with an independent decoder or simulation, not only the web UI.
2. **Simulate before signing.** Wallet-integrated simulation or a Tenderly simulation of the exact transaction must show expected balance changes and no unexpected approvals or `delegatecall`.
3. **Request minimal approvals from your dApp.** Approve exact amounts, or use EIP-712 permits with short deadlines, and show human-readable intent. Use OpenZeppelin `EIP712` and `ECDSA` for verification.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Nonces} from "@openzeppelin/contracts/utils/Nonces.sol";

contract OrderBook is EIP712("OrderBook", "1"), Nonces {
    bytes32 private constant ORDER_TYPEHASH = keccak256(
        "Order(address owner,address token,uint256 amount,uint256 nonce,uint256 deadline)");
    error Expired();
    error BadSignature();

    function _verify(address owner, address token, uint256 amount, uint256 deadline, bytes calldata sig)
        internal
    {
        if (block.timestamp > deadline) revert Expired();
        bytes32 structHash = keccak256(
            abi.encode(ORDER_TYPEHASH, owner, token, amount, _useNonce(owner), deadline));
        if (ECDSA.recover(_hashTypedDataV4(structHash), sig) != owner) revert BadSignature();
    }
}
```

4. **Front-end: sign typed data with a fully specified domain** and a short deadline; never ask users for `eth_sign` or raw hash signatures.

```typescript
import { walletClient, account } from "./clients";

const signature = await walletClient.signTypedData({
  account,
  domain: { name: "OrderBook", version: "1", chainId: 1, verifyingContract: ORDER_BOOK },
  types: {
    Order: [
      { name: "owner", type: "address" }, { name: "token", type: "address" },
      { name: "amount", type: "uint256" }, { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" },
    ],
  },
  primaryType: "Order",
  message: { owner: account.address, token: TOKEN, amount, nonce,
             deadline: BigInt(Math.floor(Date.now() / 1000) + 600) },
});
```

5. **Clear-signing metadata.** Publish ERC-7730 clear-signing descriptors (or equivalent wallet metadata) for your contracts so hardware wallets display decoded intent instead of hashes; verify your contracts on block explorers.
6. **Front-end integrity.** Pin and lock dependencies, review updates to wallet-connector libraries, serve third-party scripts with Subresource Integrity, enforce a strict CSP with `connect-src` limited to your RPC and API hosts, and require signed, reviewed deployments. See [Third-party script and CDN compromise](../24-browser-client-side/08-third-party-script-and-cdn-compromise.md).
7. **Brand and domain protection.** Registrar lock, DNSSEC, hardware-key MFA on registrar and social admin accounts, lookalike-domain monitoring and takedown, and an official-links page users can verify.
8. **Revocation hygiene.** Review and revoke unused approvals at least monthly for organisation wallets (for example via a block explorer token-approval checker or a revocation tool), and use Permit2's `lockdown` and `invalidateNonces`/`invalidateUnorderedNonces` for Permit2 allowances. Revocations can be sent from the Safe or by CLI.

```bash
# Revoke an ERC-20 allowance and an NFT operator approval (send via Safe for org wallets)
cast send "$TOKEN" "approve(address,uint256)" "$SPENDER" 0 \
  --account opsWallet --rpc-url "$RPC_URL"
cast send "$NFT" "setApprovalForAll(address,bool)" "$OPERATOR" false \
  --account opsWallet --rpc-url "$RPC_URL"
```

### Phase 3 — Roll out

- **Pilot:** enable clear signing and simulation for one Safe and its signers; run a mock signing ceremony including a deliberately unexpected transaction that signers must reject.
- **Broad:** apply the signer policy to all organisation wallets; ship the exact-amount approval and short-deadline permit flow in the dApp behind a feature flag.
- **Enforce:** blind signing prohibited by policy; CSP enforced (after report-only tuning); monthly approval review tracked; registrar and social MFA audited quarterly.
- **Compatibility risks:** exact approvals add an extra transaction for users; strict CSP can break wallet connectors or analytics; some hardware wallets lack clear signing for every contract. **Rollback:** keep CSP in report-only as a fallback; allow unlimited-approval opt-in with an explicit warning rather than as default.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Signer policy, hardware wallets and verification drill | Protocol ops / treasury | S |
| Minimal approvals and EIP-712 permits in dApp | Smart contract and front-end engineers | M |
| Front-end integrity (SRI, CSP, dependency pinning) | Front-end / AppSec | M |
| Domain and social account hardening | IT security / community team | S |
| Approval monitoring and revocation cadence | Security operations | S |
| User education and official-links page | Community / communications | S |

## 7. Verification and testing

- **Signing drill:** signers detect and reject a planted unexpected transaction (wrong recipient, added approval, `delegatecall`) during a scheduled exercise.
- **Contract tests:** Foundry tests confirm permits revert after `deadline`, on reused nonces, and when signed for a different `chainId` or `verifyingContract`.
- **Approval audit:** a script lists all non-zero allowances and operator approvals for organisation wallets; the expected result is only allowlisted spenders.
- **Front-end:** CSP and SRI validated in CI (for example a headless browser check that blocks unknown script origins); dependency lockfile diff reviewed on every release.
- **Domain:** registrar lock and DNSSEC status verified; lookalike-monitoring feed producing results.
- **Authorized phishing simulation:** for staff and signers only, authorized and in scope, using benign test pages.

## 8. Detection and monitoring

**Log sources:** on-chain monitors (Forta scam-detection bots, OpenZeppelin Defender/Monitor, Tenderly alerts) on organisation wallets, decoded `Approval`, `ApprovalForAll` and Permit2 events, front-end CSP violation reports, domain-monitoring feeds, social account security logs.

**Key signals:**
- An organisation wallet grants an approval or operator status to a spender that is not on the allowlist, especially a recently deployed, unverified contract.
- `transferFrom` or NFT transfers out of a monitored wallet not initiated by the wallet itself.
- CSP violation reports showing scripts or connections to unknown origins on your dApp.
- New lookalike domains or impersonating social accounts.

```sql
-- placeholder_approvals is a PLACEHOLDER for your indexed Approval/ApprovalForAll events
SELECT a.block_time, a.owner, a.spender, a.token, a.amount, a.approved_all
FROM placeholder_approvals a
LEFT JOIN placeholder_spender_allowlist s ON s.spender = a.spender
WHERE a.owner IN (SELECT address FROM placeholder_org_wallets)
  AND s.spender IS NULL
  AND (a.approved_all = TRUE OR a.amount > 0)
ORDER BY a.block_time DESC;
```

**Expected false positives:** approvals to newly integrated legitimate protocols not yet allowlisted, router upgrades by trusted protocols, and staff test wallets; keep the allowlist current via change management.

## 9. Incident response playbook

1. **Triage:** identify the signature or transaction approved, the spender or operator, and which assets remain exposed across chains.
2. **Contain:** revoke the malicious approvals and Permit2 allowances immediately (or move remaining assets to a fresh wallet if revocation would be front-run); if your dApp front-end or domain is compromised, take it offline, post warnings on official channels, and ask wallet providers to block the domain.
3. **Scope:** list all victims who signed on the malicious front-end (from on-chain approvals to the drainer contract); identify the compromise vector (DNS, dependency, social account).
4. **Eradicate:** restore DNS and registrar control, remove the malicious dependency or script, rotate deploy and social credentials, and redeploy from a verified build.
5. **Recover:** publish affected-user guidance with revocation steps, report the drainer contracts and domains to blocklists, exchanges and law enforcement, and evaluate compensation.
6. **Lessons learned:** tighten signer verification, front-end integrity and account MFA; add the drainer indicators to monitoring.

## 10. Implementation checklist

- [ ] All organisation signers use hardware wallets with clear signing; blind signing prohibited
- [ ] Safe transactions verified via hash and decoded calldata on device and in an independent tool
- [ ] Transaction simulation required before signing
- [ ] dApp requests exact approvals or short-lived EIP-712 permits with full domain
- [ ] No `eth_sign` or raw-hash signature requests from the dApp
- [ ] Clear-signing metadata published and contracts verified on explorers
- [ ] Front-end dependencies pinned, SRI on third-party scripts, strict CSP enforced
- [ ] Registrar lock, DNSSEC and hardware-key MFA on domain and social admin accounts
- [ ] Lookalike-domain and impersonation monitoring with takedown process
- [ ] Monthly approval review and revocation, including Permit2
- [ ] Alerts on non-allowlisted approvals and unexpected transfers from org wallets
- [ ] Incident runbook for front-end compromise and user notification

## 11. References

- MITRE ATT&CK T1566 Phishing, T1583.001 Acquire Infrastructure: Domains, T1204 User Execution
- MITRE CWE-451: User Interface (UI) Misrepresentation of Critical Information
- EIP-712 Typed Structured Data Hashing and Signing; EIP-2612 Permit Extension for ERC-20; EIP-7702 Set EOA Account Code
- ERC-7730 Structured Data Clear Signing Format
- Uniswap Permit2 documentation — AllowanceTransfer and SignatureTransfer
- OpenZeppelin Contracts v5 documentation — EIP712, ECDSA, Nonces, ERC20Permit
- Safe documentation — transaction verification and Transaction Guards
- OWASP Content Security Policy Cheat Sheet; W3C Subresource Integrity
- CryptoCurrency Security Standard (CCSS)
