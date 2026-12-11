# Front-running and MEV extraction

> **Category:** Blockchain & Web3 · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Oracle manipulation and flash loan attacks](../31-blockchain-web3/02-oracle-manipulation-and-flash-loan-attacks.md), [Smart contract reentrancy](../31-blockchain-web3/01-smart-contract-reentrancy.md), [Wallet drainer phishing](../31-blockchain-web3/04-wallet-drainer-phishing.md), [Application race condition (TOCTOU)](../17-other/05-application-race-condition-toctou.md), [Scalping and inventory hoarding bots](../29-business-logic-fraud/06-scalping-and-inventory-hoarding-bots.md)
> **Standards:** SWC-114 Transaction Order Dependence / CWE-362 / OWASP Smart Contract Top 10

## 1. Summary

On public blockchains, pending transactions are visible before they are included in a block, and block builders choose their order. Maximal extractable value (MEV) is the profit someone can capture by inserting, reordering or censoring transactions around yours — for example buying just before a large swap and selling just after it (a sandwich), or copying a profitable transaction and paying a higher fee to land first. For users it shows up as worse prices and failed transactions; for protocols it turns any order-dependent logic into a race. The control that matters most is designing so ordering cannot be profitably exploited: tight slippage and deadlines on every trade, private order flow for sensitive transactions, and commit-reveal or batch mechanisms where outcomes depend on who goes first.

## 2. How the attack works

A transaction broadcast to the public mempool can be seen by automated searchers that simulate it, estimate the profit available from acting around it, and submit their own transactions with fees or builder payments that secure a better position in the block.

- **Sandwich attacks.** A searcher sees a swap with loose slippage tolerance, buys the same asset first (moving the price up), lets the victim's swap execute at the worse price, then sells. The victim's loss is bounded by the slippage they allowed.
- **Displacement front-running.** A searcher copies a transaction whose value comes from being first — claiming a bounty, submitting a solution, buying a scarce NFT mint, registering a name — and lands it earlier. Generalised front-running bots can replay any profitable call they can simulate.
- **Back-running.** A transaction placed directly after a state change (an oracle update, a large trade) to capture arbitrage or a liquidation. Much of this is benign market activity but it can be combined with manipulation.
- **Approval and allowance races.** The ERC-20 `approve` pattern lets a spender use the old allowance before a change to a new allowance lands, then spend the new one too.
- **Time-bandit and censorship effects.** Builders or validators delaying or excluding transactions, for example to delay a liquidation or an oracle update.
- **Secret leakage on-chain.** Any "secret" submitted in plain calldata (an answer, a password, a random seed) is public the moment it is broadcast.

Why it matters: the losses are a hidden tax on every user of an affected protocol and erode trust, and order-dependent contract logic can turn into outright theft (a bot taking a bounty or a whitehat rescue). Root causes are public mempools, loose or missing slippage limits, logic that rewards whoever is first, on-chain secrets, and spot-price dependencies.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User signs swap or order-sensitive transaction"] --> B["Broadcast to public mempool"]
    B --> C["Searcher simulates and finds profit"]
    C --> D["Searcher bundles transactions around victim"]
    D --> E["Builder orders bundle in block"]
    E --> F["Victim executes at worse price or loses race"]
    S["Tight amountOutMin and deadline"] -.blocks.-> F
    P["Private order flow RPC"] -.blocks.-> B
    CR["Commit-reveal for first-come logic"] -.blocks.-> C
    BA["Batch auctions or intent-based settlement"] -.blocks.-> D
    TW["TWAP oracles not spot price"] -.blocks.-> E
    F --> M1["Monitor: sandwich pattern on protocol pools"]
    C --> M2["Monitor: failed tx spike for users"]
```

## 4. Threat model

- **Preconditions:** transactions are visible before inclusion (public mempool), and their outcome depends on state that others can change first, on ordering, or on a secret included in calldata; slippage or price bounds are loose or absent.
- **Assets at risk / impact:** user funds lost to price impact, protocol fees and reputation, bounties or allocations taken by bots, liquidation fairness, and the integrity of on-chain games, auctions and mints.
- **Affected environments:** AMMs and DEX aggregators, lending protocols with liquidations, NFT mints and auctions, on-chain games and lotteries, name registries, governance actions, and any dApp front-end that builds swap transactions. Mechanisms differ on chains with private or first-come sequencers (some L2s) but ordering risk still exists.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Front-end | Compute and enforce `amountOutMin` from a quote with a small, user-visible slippage tolerance | Prevent | P1 |
| Front-end | Short transaction `deadline` on every swap | Prevent | P1 |
| Transport | Route sensitive transactions through a private order flow RPC (for example Flashbots Protect, MEV Blocker) | Prevent | P1 |
| Contract | Commit-reveal for first-come or secret-dependent actions | Prevent | P1 |
| Contract | Batch auctions or intent-based settlement (for example CoW Protocol, Dutch auctions) for large trades | Prevent | P2 |
| Contract | Avoid spot-price reads; use TWAP or robust oracles | Prevent | P1 |
| Contract | Avoid raw `approve` races: use `SafeERC20.forceApprove` or set allowance to 0 first, or Permit-style signed approvals with deadlines | Prevent | P2 |
| Contract | No secrets or randomness derived from on-chain data; use a VRF | Prevent | P1 |
| Monitoring | Sandwich and front-run detection on protocol pools and user transactions | Detect | P2 |
| Response | User communication and slippage-default review after incidents | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List every user-facing transaction your dApp builds and the slippage, deadline and price bounds it sets; flag any that pass `0` for a minimum output or a far-future deadline.
- Review contracts for logic where the first caller wins (bounties, claims, mints, registrations) or where calldata contains a secret.
- Identify all price reads and whether they use spot reserves, TWAP or an external oracle.
- Measure: query historical swaps on your pools for sandwich patterns to estimate current user losses.

### Phase 2 — Implement

1. **Enforce slippage and deadlines in the front-end and router calls.** Compute the minimum output from a fresh quote and a conservative tolerance; never send zero.

```typescript
// ethers v6: Uniswap V2-style router call with bounded slippage and deadline
const SLIPPAGE_BPS = 50n;                       // 0.50% user-visible default
const quoted = (await router.getAmountsOut(amountIn, path)).at(-1)!;
const amountOutMin = quoted * (10_000n - SLIPPAGE_BPS) / 10_000n;
const deadline = BigInt(Math.floor(Date.now() / 1000) + 120); // 2 minutes

if (amountOutMin === 0n) throw new Error("refusing unbounded swap");
const tx = await router.swapExactTokensForTokens(
  amountIn, amountOutMin, path, recipient, deadline);
```

2. **Use private order flow for sensitive transactions.** Offer a protected RPC endpoint (Flashbots Protect or MEV Blocker) as the default wallet network for your users and for your own operational transactions (treasury moves, liquidations, whitehat rescues), so they are not visible in the public mempool before inclusion.
3. **Commit-reveal for first-come logic.** Users commit a hash of their action and a salt, then reveal after a minimum delay; front-runners see only an opaque hash.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CommitReveal {
    uint256 public constant MIN_DELAY = 2;           // blocks
    mapping(address => bytes32) public commitment;
    mapping(address => uint256) public committedAt;

    function commit(bytes32 h) external {
        commitment[msg.sender] = h;
        committedAt[msg.sender] = block.number;
    }

    function reveal(bytes calldata action, bytes32 salt) external {
        require(block.number >= committedAt[msg.sender] + MIN_DELAY, "too early");
        // bind to sender so a copied reveal cannot be replayed by someone else
        require(keccak256(abi.encode(msg.sender, action, salt)) == commitment[msg.sender], "bad reveal");
        delete commitment[msg.sender];
        _execute(msg.sender, action);
    }

    function _execute(address user, bytes calldata action) internal virtual {}
}
```

4. **Remove spot-price dependencies.** Use TWAP or robust oracle feeds for any valuation (see the oracle manipulation plan); enforce bounds on price deviation per block.
5. **Fix allowance races.** With OpenZeppelin v5 use `SafeERC20.forceApprove` or `safeIncreaseAllowance`; in UIs, prefer exact-amount approvals or Permit/Permit2 signatures with short deadlines.
6. **Use a VRF for randomness** (for example Chainlink VRF) instead of `block.prevrandao`, timestamps or block hashes for anything with value at stake.
7. **Consider batch or intent-based execution** for large or institutional trades so orders are settled at a uniform clearing price.

### Phase 3 — Roll out

- **Pilot:** enable the new slippage defaults and protected RPC suggestion for a percentage of front-end users; compare fill rates and failed transactions.
- **Broad:** make protected RPC the recommended network in onboarding; ship commit-reveal in the next contract version.
- **Enforce:** block zero-minimum swaps at the front-end and in any router you control; require commit-reveal or auctions for new first-come features at design review.
- **Compatibility risks:** tight slippage raises revert rates in volatile markets; private RPCs can add inclusion latency; commit-reveal adds a second transaction and user friction. **Rollback:** slippage defaults are a front-end config value; contract changes ship as new versions, leaving old ones operable.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Slippage and deadline enforcement in front-end | Front-end / dApp engineers | S |
| Protected RPC defaults and docs | Product / developer relations | S |
| Commit-reveal and VRF redesigns | Smart contract engineers | M |
| Oracle and allowance fixes | Smart contract engineers | M |
| Sandwich detection analytics | Data / security operations | M |

## 7. Verification and testing

- **Front-end tests:** unit tests assert that every transaction builder produces a non-zero `amountOutMin` within the configured tolerance and a deadline under the maximum.
- **Contract tests:** Foundry tests show that a reveal from a different sender, a reveal before `MIN_DELAY`, and a replayed reveal all revert.

```solidity
function test_RevertWhen_RevealCopiedByOtherSender() public {
    bytes32 salt = keccak256("s");
    vm.prank(alice);
    cr.commit(keccak256(abi.encode(alice, action, salt)));
    vm.roll(block.number + 2);
    vm.prank(bob);                          // bob replays alice's revealed data
    vm.expectRevert(bytes("bad reveal"));
    cr.reveal(action, salt);
}
```

- **Fork simulation:** on a mainnet fork, simulate the swap with a preceding price-moving trade and confirm the victim transaction reverts on the slippage bound rather than filling at the worse price.
- **Static analysis:** Slither and manual review for `block.timestamp`/`blockhash`-based randomness and unbounded swaps.

## 8. Detection and monitoring

**Log sources:** indexed swap events from your pools, front-end transaction submissions and revert reasons, protected-RPC delivery status, and third-party MEV dashboards.

**Key signals:**
- Two swaps by the same address in the same block and pool, in opposite directions, bracketing a third-party swap.
- Rising slippage-revert rates or realised price impact far above quoted impact for your users.
- Bounty or claim transactions from addresses other than the expected claimant immediately after a user's submission.

```sql
-- Placeholder indexed table: placeholder_swaps(block_number, tx_index, pool, trader, direction, tx_hash)
SELECT v.tx_hash AS victim_tx, a.trader AS suspected_searcher, v.pool, v.block_number
FROM placeholder_swaps v
JOIN placeholder_swaps a ON a.block_number = v.block_number AND a.pool = v.pool
  AND a.tx_index < v.tx_index AND a.direction = v.direction AND a.trader <> v.trader
JOIN placeholder_swaps b ON b.block_number = v.block_number AND b.pool = v.pool
  AND b.tx_index > v.tx_index AND b.trader = a.trader AND b.direction <> a.direction
WHERE v.block_number > (SELECT MAX(block_number) - 7200 FROM placeholder_swaps);
```

**Expected false positives:** ordinary arbitrage that happens to bracket a swap, market makers rebalancing, and aggregators routing several user orders through the same pool in one block.

## 9. Incident response playbook

1. **Triage:** confirm the pattern on a block explorer; quantify user losses and identify whether the cause is loose slippage, a contract design flaw or leaked calldata.
2. **Contain:** lower front-end slippage defaults, switch submissions to protected RPC, and pause any contract function whose first-come logic is being exploited.
3. **Eradicate:** redesign the affected logic (commit-reveal, auction, TWAP) and deploy through the normal review and timelock path.
4. **Recover:** communicate with affected users; decide on compensation where a protocol design caused the loss.
5. **Lessons learned:** add an MEV review item to the design checklist and add the scenario to fork-simulation tests.

## 10. Implementation checklist

- [ ] Every swap built by the front-end has non-zero `amountOutMin` from a fresh quote
- [ ] Every swap has a short deadline
- [ ] Protected RPC offered as default for users and used for operational transactions
- [ ] First-come and secret-dependent logic uses commit-reveal bound to `msg.sender`
- [ ] Large trades use batch auctions or intent-based settlement where available
- [ ] No spot-price reads for valuation; TWAP or oracle with deviation bounds
- [ ] Allowance changes use `forceApprove`/`safeIncreaseAllowance` or Permit with deadlines
- [ ] Randomness from a VRF, not block data
- [ ] Fork simulation tests for sandwich resistance in CI
- [ ] Sandwich detection query scheduled with dashboard and alert
- [ ] MEV review included in contract design review

## 11. References

- SWC Registry — SWC-114 Transaction Order Dependence
- OWASP Smart Contract Top 10
- Flashbots documentation — Flashbots Protect RPC
- Uniswap V2 and V3 documentation — router parameters `amountOutMin` and `deadline`, oracle observations
- OpenZeppelin Contracts documentation — SafeERC20
- Chainlink VRF documentation
- "Flash Boys 2.0" (Daian et al., IEEE S&P 2020) — origin of the MEV term
