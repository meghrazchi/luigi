# Smart contract reentrancy

> **Category:** Blockchain & Web3 · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Oracle manipulation and flash loan attacks](../31-blockchain-web3/02-oracle-manipulation-and-flash-loan-attacks.md), [Smart contract access control flaws](../31-blockchain-web3/07-smart-contract-access-control-flaws.md), [Cross-chain bridge compromise](../31-blockchain-web3/05-cross-chain-bridge-compromise.md), [Application race condition (TOCTOU)](../17-other/05-application-race-condition-toctou.md), [Business logic abuse and price manipulation](../29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md)
> **Standards:** CWE-841 / CWE-1265 / CWE-362 / SWC-107 Reentrancy / OWASP Smart Contract Top 10 — Reentrancy Attacks

## 1. Summary

Reentrancy happens when a contract hands control to an external address (an ETH transfer, a token callback, a call to another protocol) before it has finished updating its own state, so the callee can call back in and act on stale balances or invariants. Because contracts are public, immutable and hold pooled funds, a single reentrant path can drain a protocol in one transaction. The control that matters most is the checks-effects-interactions ordering backed by a reentrancy lock (OpenZeppelin `nonReentrant`) on every state-changing entry point that touches external code, verified by static analysis and invariant tests before deployment.

## 2. How the attack works

The EVM executes external calls synchronously: when contract A calls contract B, B's code runs to completion before A continues. If A sends value or calls B *before* recording the effect of the operation (for example, before zeroing a user's balance), B can call A again while A still believes the old state is valid. Every reentrant call passes the same checks and repeats the same payout.

Variants:
- **Single-function reentrancy.** The callee re-enters the same function (for example `withdraw`) before the balance is decremented. This is the pattern behind The DAO incident in 2016, which led to the Ethereum/Ethereum Classic split.
- **Cross-function reentrancy.** The callee re-enters a *different* function that shares state (for example calls `transfer` while `withdraw` is mid-flight), so a lock on only one function is not enough.
- **Cross-contract reentrancy.** Several contracts of one protocol share state; the callee re-enters a sibling contract that reads state the first contract has not yet updated.
- **Read-only reentrancy.** The callee calls a `view` function (for example a pool's price or share-value getter) during the inconsistent window; a *third-party* protocol that relies on that getter is the one that loses funds. Several Curve-pool-integrating lending protocols were hit this way in 2022–2023.
- **Callback-token reentrancy.** Token standards with receiver hooks (ERC-777 `tokensReceived`, ERC-721 `onERC721Received` from `safeTransferFrom`, ERC-1155 `onERC1155Received`) hand control to the recipient even when no ETH moves, so "it's only a token transfer" is not safe.
- **Compiler/lock failures.** In July 2023 a Vyper compiler bug broke reentrancy locks in specific compiler versions, and several Curve pools were drained; locks are only as good as the toolchain that emits them.

Why it matters: losses are immediate and usually irreversible, the bug is visible to anyone reading verified bytecode, and automated searchers often exploit or front-run each other within blocks of deployment. Root causes are interaction-before-effect ordering, missing or partial locks, trust in "safe" token transfers, and third-party view functions consumed without considering their consistency.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker contract calls vulnerable entry point"] --> B["Checks pass on current balance"]
    B --> C["Contract makes external call before updating state"]
    C --> D["Callee re-enters same or sibling function"]
    D --> E["Stale state passes checks again"]
    E --> F["Repeated payouts drain pooled funds"]
    CEI["Checks-effects-interactions ordering"] -.blocks.-> C
    RG["nonReentrant lock on shared-state entry points"] -.blocks.-> D
    PULL["Pull-payment withdrawals"] -.blocks.-> C
    RO["Reentrancy check in view functions used by integrators"] -.blocks.-> E
    SA["Slither and invariant fuzzing in CI"] -.blocks.-> C
    CAP["Per-tx and rate caps with pause"] -.blocks.-> F
    D --> M1["Monitor: nested call into same contract"]
    F --> M2["Monitor: TVL drop alert"]
```

## 4. Threat model

- **Preconditions:** a state-changing function performs an external call (ETH send, token transfer with hooks, arbitrary call to a user-supplied address or integrated protocol) before final state is written; no lock covers every function sharing that state; or an integrator reads a view function that can be called mid-update.
- **Assets at risk / impact:** all value held by the contract or vault (ETH, ERC-20, NFTs), protocol solvency and peg, user positions in integrating protocols, and reputation; recovery normally depends on negotiation or chain-level intervention, which is rare.
- **Affected environments:** EVM chains (Ethereum, L2 rollups, BNB Chain, Polygon, Avalanche C-Chain) in Solidity and Vyper; any contract that integrates ERC-777/721/1155 tokens, lending markets, AMMs, vaults (ERC-4626), bridges and NFT marketplaces. Non-EVM chains have analogous issues (for example cross-program invocation in Solana) with different mechanics.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Checks-effects-interactions ordering in every function | Prevent | P1 |
| Code | OpenZeppelin `ReentrancyGuard` / `nonReentrant` on all external state-changing entry points sharing state | Prevent | P1 |
| Code | Pull-payment pattern instead of pushing ETH/tokens in loops | Prevent | P1 |
| Code | Reentrancy-aware view functions (`_reentrancyGuardEntered()`) for getters used by integrators | Prevent | P2 |
| Code | Treat all token transfers as untrusted calls; `SafeERC20`; allowlist supported tokens | Prevent | P2 |
| SDLC | Slither reentrancy detectors and Foundry/Echidna invariant fuzzing gate in CI | Prevent | P1 |
| SDLC | Independent audit plus pinned, audited compiler version | Prevent | P1 |
| Runtime | Pausable circuit breaker, per-transaction and per-block withdrawal caps | Respond | P2 |
| Monitoring | On-chain monitors for nested self-calls and abnormal outflows | Detect | P1 |
| Response | Incident multisig, war-room runbook, bug bounty | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory deployed contracts and their admin/pauser roles, verified source and compiler versions (check Vyper versions against the 2023 advisory).
- Run Slither over every repository and record `reentrancy-eth`, `reentrancy-no-eth`, `reentrancy-benign` and `reentrancy-events` findings as a baseline.
- For each external call (`call`, `transfer`, `safeTransfer`, `safeTransferFrom`, calls into other protocols), note which state is written *after* it and which functions read that state.
- List supported tokens and flag any with hooks (ERC-777, ERC-721/1155 safe transfers) or non-standard behaviour.
- Identify view functions that third parties consume for pricing or collateral (share price, virtual price, exchange rate).

### Phase 2 — Implement

1. **Apply checks-effects-interactions.** Validate, write all state, emit events, and only then call out. Combine with a lock so cross-function paths are covered.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";

contract Vault is ReentrancyGuard {
    mapping(address => uint256) public balanceOf;
    error InsufficientBalance();

    function deposit() external payable nonReentrant {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external nonReentrant {
        if (balanceOf[msg.sender] < amount) revert InsufficientBalance(); // checks
        balanceOf[msg.sender] -= amount;                                 // effects
        Address.sendValue(payable(msg.sender), amount);                  // interaction
    }
}
```

2. **Lock every function that shares state**, not just the one that pays out. In OpenZeppelin v5 the guard lives at `@openzeppelin/contracts/utils/ReentrancyGuard.sol` (it moved from `security/` in v4). On chains with EIP-1153 transient storage, `ReentrancyGuardTransient` (OpenZeppelin v5.1+) is a cheaper drop-in. Note `nonReentrant` functions cannot call each other; factor shared logic into `private` functions.
3. **Use pull payments.** Do not push ETH to many recipients in a loop; credit balances and let each recipient withdraw. OpenZeppelin v5 removed the `PullPayment` helper, so implement it directly.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";

contract Payouts is ReentrancyGuard {
    mapping(address => uint256) public owed;

    function _credit(address to, uint256 amount) internal {
        owed[to] += amount; // no external call while distributing
    }

    function claim() external nonReentrant {
        uint256 amount = owed[msg.sender];
        owed[msg.sender] = 0;
        Address.sendValue(payable(msg.sender), amount);
    }
}
```

4. **Protect view functions against read-only reentrancy.** Getters that integrators use for pricing should revert while the contract is mid-update. OpenZeppelin v5 exposes `_reentrancyGuardEntered()`.

```solidity
function sharePrice() external view returns (uint256) {
    if (_reentrancyGuardEntered()) revert ReentrancyGuardReentrantCall();
    return totalShares == 0 ? 1e18 : (totalAssets * 1e18) / totalShares;
}
```

5. **As an integrator**, when consuming another protocol's price getter, call that protocol's documented reentrancy check first (for example a no-op state-changing call protected by its lock) or use an independent oracle; see [Oracle manipulation and flash loan attacks](../31-blockchain-web3/02-oracle-manipulation-and-flash-loan-attacks.md).
6. **Treat token transfers as external calls.** Use `SafeERC20` (`@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol`), keep a token allowlist, and apply CEI around `safeTransferFrom` for ERC-721/1155.
7. **Pin the compiler** (`pragma solidity 0.8.x` exact in production builds, or a pinned `solc_version` in `foundry.toml`) and track compiler security advisories.
8. **Add a circuit breaker.** Inherit `Pausable` (`@openzeppelin/contracts/utils/Pausable.sol` in v5), give the pauser role to a Safe multisig, and cap withdrawals per transaction or per block.

### Phase 3 — Roll out

- **Pilot:** apply fixes to a fork of mainnet state and run the full test and invariant suite; deploy to testnet and run monitors in alert-only mode.
- **Broad:** for upgradeable proxies, ship the upgrade through a timelock and multisig; for immutable contracts, deploy a new version and migrate liquidity with an announced window.
- **Enforce:** Slither and invariant fuzzing become blocking CI checks; audits required before any mainnet deployment; bug bounty live.
- **Compatibility risks:** adding `nonReentrant` breaks legitimate internal call chains between guarded functions and adds gas; reverting view functions may break integrators that call them inside their own callbacks. **Rollback:** upgradeable deployments keep the previous implementation address for a timelocked revert; immutable deployments keep the old contract paused rather than destroyed.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| CEI refactor and guards | Smart contract engineers | M |
| Pull-payment migration | Smart contract engineers | M |
| Slither and invariant CI gate | Protocol security / DevOps | S |
| External audit | Security lead with external auditor | L |
| Pause and cap controls with multisig | Protocol governance / ops | S |
| On-chain monitors and runbook | Security operations | M |

## 7. Verification and testing

- **Static analysis:** `slither . --detect reentrancy-eth,reentrancy-no-eth` reports no findings, and CI fails a test branch that reintroduces a call-before-effect.
- **Invariant tests:** Foundry invariant tests drive a handler that deposits, withdraws and transfers in random order (including through a receiver mock that calls back) and assert solvency after every sequence.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {Vault} from "../src/Vault.sol";
import {VaultHandler} from "./handlers/VaultHandler.sol";

contract VaultInvariants is Test {
    Vault vault;
    VaultHandler handler;

    function setUp() public {
        vault = new Vault();
        handler = new VaultHandler(vault); // tracks ghost sum of deposits
        targetContract(address(handler));
    }

    function invariant_solvent() public view {
        assertGe(address(vault).balance, handler.ghostTotalBalances());
    }
}
```

- **Echidna/Medusa:** a property such as `echidna_solvent()` returning `address(this).balance >= totalCredits` run in CI with a fixed corpus.
- **Guard coverage test:** a unit test confirms every external non-view function sharing balance state carries `nonReentrant` (compare against the Slither `function-summary` printer output).
- **Audit and authorized review:** findings tracked to closure; any adversarial testing is authorized, in scope, and run on forks or testnets.

## 8. Detection and monitoring

**Log sources:** transaction traces (`debug_traceTransaction` or an indexer), emitted events, Forta detection bots, OpenZeppelin Defender/Monitor, Tenderly alerts, TVL dashboards.

**Key signals:**
- A single transaction whose call trace enters the same contract (or protocol) more than once at increasing depth from an external callee.
- Outflow from a vault exceeding a threshold percentage of TVL within one block.
- Many `Withdraw` events for the same account in one transaction.
- Calls from freshly deployed, unverified contracts funded via mixers or bridges.

```sql
-- placeholder_traces is a PLACEHOLDER for your indexed call-trace table
SELECT tx_hash, block_number, COUNT(*) AS reentries
FROM placeholder_traces
WHERE to_address = :vault_address
  AND call_depth > 1
  AND from_address <> :vault_address
GROUP BY tx_hash, block_number
HAVING COUNT(*) > 2
ORDER BY block_number DESC;
```

**Expected false positives:** aggregators and routers that legitimately call the protocol several times in one transaction, keeper bots batching operations, and flash-loan-based liquidations; allowlist known router addresses.

## 9. Incident response playbook

1. **Triage:** confirm the trace shows repeated entry and state inconsistency; estimate funds at risk across all contracts sharing state.
2. **Contain:** pause affected contracts via the pauser multisig, disable deposits, and notify integrators that consume affected view functions; if a white-hat rescue is considered, coordinate with a security incident response group under clear authorization.
3. **Scope:** identify attacker addresses, funding source, and destination of funds; notify exchanges, stablecoin issuers and bridge operators who may be able to freeze assets.
4. **Eradicate:** fix the ordering/lock, add a regression invariant, re-audit the patch, and check other contracts for the same pattern.
5. **Recover:** upgrade or redeploy, migrate funds, publish a post-mortem, and agree a user reimbursement plan; consider an on-chain message offering a bounty for return of funds.
6. **Lessons learned:** add the pattern to custom Slither detectors, review integration assumptions, and tighten withdrawal caps.

## 10. Implementation checklist

- [ ] All state-changing functions follow checks-effects-interactions
- [ ] `nonReentrant` on every external function that shares state with an external call
- [ ] Push-payment loops replaced with pull-payment `claim()`
- [ ] Integrator-facing view functions revert while the guard is entered
- [ ] Token allowlist and `SafeERC20`; hooks from ERC-777/721/1155 treated as external calls
- [ ] Compiler version pinned and checked against advisories
- [ ] Slither reentrancy detectors blocking in CI
- [ ] Foundry/Echidna solvency invariants run in CI
- [ ] External audit completed before mainnet deploy
- [ ] Pausable circuit breaker held by a Safe multisig, with withdrawal caps
- [ ] Monitors for nested self-calls and TVL drops routed to on-call
- [ ] Incident runbook and bug bounty published

## 11. References

- SWC Registry — SWC-107 Reentrancy
- MITRE CWE-841, CWE-1265 and CWE-362
- OWASP Smart Contract Top 10 — Reentrancy Attacks
- OpenZeppelin Contracts v5 documentation — ReentrancyGuard, ReentrancyGuardTransient, Pausable, SafeERC20
- Solidity documentation — Security Considerations (Re-Entrancy; Use the Checks-Effects-Interactions Pattern)
- Consensys Smart Contract Best Practices — Reentrancy
- Slither detector documentation (reentrancy detectors), Foundry Book — Invariant Testing, Echidna documentation
- EIP-1153 Transient Storage Opcodes
