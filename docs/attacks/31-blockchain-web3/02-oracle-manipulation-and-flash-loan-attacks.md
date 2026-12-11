# Oracle manipulation and flash loan attacks

> **Category:** Blockchain & Web3 · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Smart contract reentrancy](../31-blockchain-web3/01-smart-contract-reentrancy.md), [Front-running and MEV extraction](../31-blockchain-web3/06-front-running-and-mev-extraction.md), [Smart contract access control flaws](../31-blockchain-web3/07-smart-contract-access-control-flaws.md), [Business logic abuse and price manipulation](../29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md), [Unsafe consumption of third-party APIs](../19-api-security/08-unsafe-consumption-of-third-party-apis.md)
> **Standards:** CWE-345 / OWASP Smart Contract Top 10 — Price Oracle Manipulation / OWASP Smart Contract Top 10 — Flash Loan Attacks

## 1. Summary

Oracle manipulation happens when a protocol prices collateral, shares or swaps from a source an attacker can move, typically the instantaneous spot reserves of a single AMM pool. Flash loans make this cheap: they provide very large uncollateralized capital for the length of one transaction, so an attacker can distort a price, borrow or mint against it, and unwind before the block ends. The control that matters most is never pricing value from a manipulable spot source: use decentralized oracle feeds (for example Chainlink) with staleness and sanity checks, or time-weighted averages over a sufficiently long window, plus deviation bounds that pause the protocol when sources disagree.

## 2. How the attack works

DeFi protocols need prices to decide how much a user may borrow, how many vault shares a deposit is worth, or when a position can be liquidated. If that price is read from a source whose value depends on state the attacker can change in the same transaction, the attacker controls the price.

Mechanism and variants:
- **Spot-price oracles.** Reading `getReserves()` on a constant-product pool, or the current tick/`slot0` on a concentrated-liquidity pool, yields a price that moves with any large swap. A large trade skews the pool, the victim protocol reads the skewed price, and the trade is reversed afterwards.
- **Flash loans as amplifier.** Lending protocols and AMMs offer flash loans (and flash swaps) that must be repaid within the same transaction. They remove the capital requirement, so manipulation that once needed a whale is available to anyone. Flash loans are not a vulnerability by themselves; they expose weaknesses that already exist.
- **Donation and share-inflation.** A vault that computes share price from its own token balance can be skewed by direct token transfers (donations), causing rounding losses for later depositors (the ERC-4626 inflation attack).
- **Thin-liquidity and cross-market manipulation.** Even off-chain or aggregated oracles can be moved if the underlying market is illiquid; the 2022 Mango Markets incident involved pumping a thinly traded asset's price across venues to borrow against it.
- **Stale or failed feeds.** A feed that stops updating, an L2 sequencer outage, or a circuit-breaker floor price can leave a protocol using a price far from reality.
- **Governance via flash-borrowed votes.** Token-weighted governance that counts balances at execution time can be captured with borrowed tokens (Beanstalk, 2022).

Real-world context: bZx (2020), Harvest Finance (2020), Cream Finance (2021) and many smaller lending forks lost funds to spot-price or share-price manipulation, often for tens of millions per incident. The common root cause is a design assumption that "the market price" is whatever a single on-chain pool says right now.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker takes flash loan"] --> B["Large swap skews thin or single pool"]
    B --> C["Victim reads spot price from that pool"]
    C --> D["Over-borrow, mint or liquidate at false price"]
    D --> E["Swap reversed and loan repaid in same tx"]
    E --> F["Protocol left with bad debt"]
    TWAP["TWAP over long window or Chainlink feed"] -.blocks.-> C
    STALE["Staleness, sequencer and bounds checks"] -.blocks.-> C
    DEV["Multi-source deviation check with pause"] -.blocks.-> D
    CAP["Borrow caps and collateral listing policy"] -.blocks.-> D
    SNAP["Snapshot voting and timelocks"] -.blocks.-> A
    VIRT["Virtual shares for ERC-4626"] -.blocks.-> D
    B --> M1["Monitor: oracle vs reference deviation"]
    F --> M2["Monitor: bad debt or TVL drop"]
```

## 4. Threat model

- **Preconditions:** the protocol derives a price from a source that can be moved within one transaction or a few blocks (spot reserves, `slot0`, own balance, short TWAP on a thin pool); the protocol lets users act on that price (borrow, mint, redeem, liquidate) in the same transaction; capital is available via flash loans.
- **Assets at risk / impact:** lending pool reserves, vault deposits, stablecoin collateralisation, liquidity providers' funds, governance control; bad debt can make the protocol insolvent and cascade to integrators.
- **Affected environments:** lending/borrowing markets, CDP stablecoins, yield vaults and ERC-4626 tokens, derivatives and perps, AMMs with oracle-dependent fees, bridges or protocols that price wrapped assets, DAO governance contracts on all EVM chains and L2s.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Oracle | Use decentralized price feeds (Chainlink) instead of AMM spot prices | Prevent | P1 |
| Oracle | Staleness (`updatedAt`), positivity and min/max bounds checks on every read | Prevent | P1 |
| Oracle | L2 sequencer uptime feed with grace period on rollups | Prevent | P1 |
| Oracle | Uniswap v3 TWAP via `observe()` over a long window, on deep pools only | Prevent | P2 |
| Oracle | Dual-source deviation check, pause or fallback when sources disagree | Prevent/Detect | P2 |
| Protocol | Borrow/supply caps, conservative LTV for illiquid assets, listing policy | Prevent | P1 |
| Protocol | ERC-4626 virtual shares / decimals offset; internal accounting not `balanceOf` | Prevent | P1 |
| Governance | Snapshot-based voting power, voting delay and timelock | Prevent | P1 |
| SDLC | Fork tests with large-trade scenarios, invariant fuzzing, audit | Prevent | P1 |
| Monitoring | Oracle deviation and bad-debt monitors with automated pause | Detect/Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every place a price, exchange rate or share value is read: `getReserves`, `slot0`, `balanceOf(address(this))`, `latestAnswer`, `latestRoundData`, `observe`, custom oracle adapters.
- For each source, record liquidity depth, update frequency (heartbeat, deviation threshold), chain and whether a sequencer uptime feed exists.
- Identify functions that act on prices in the same transaction a user can influence them (borrow, mint, redeem, liquidate, rebalance).
- Review governance: is voting power measured at a past snapshot, and is there a timelock between vote and execution?
- Check vaults for share-price computation from raw balances.

### Phase 2 — Implement

1. **Read Chainlink feeds with full validation.** Never use the deprecated `latestAnswer()`; use `latestRoundData()` and check answer, freshness and bounds. Set `maxStaleness` per feed from its documented heartbeat.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface AggregatorV3Interface {
    function decimals() external view returns (uint8);
    function latestRoundData() external view returns (
        uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

library SafeOracle {
    error InvalidPrice();
    error StalePrice();

    function read(AggregatorV3Interface feed, uint256 maxStaleness, int256 minAns, int256 maxAns)
        internal view returns (uint256 price, uint8 decimals)
    {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        if (answer <= 0 || answer < minAns || answer > maxAns) revert InvalidPrice();
        if (updatedAt == 0 || block.timestamp - updatedAt > maxStaleness) revert StalePrice();
        return (uint256(answer), feed.decimals());
    }
}
```

2. **Check the L2 sequencer uptime feed** on rollups before trusting any price: answer `0` means up, `1` means down; require a grace period after it comes back.

```solidity
function _checkSequencer(AggregatorV3Interface uptimeFeed, uint256 gracePeriod) internal view {
    (, int256 answer, uint256 startedAt, , ) = uptimeFeed.latestRoundData();
    if (answer != 0) revert SequencerDown();
    if (block.timestamp - startedAt <= gracePeriod) revert GracePeriodNotOver();
}
```

3. **If an on-chain TWAP is required, use Uniswap v3 `observe()`** over a long window (commonly 30 minutes or more, sized to liquidity) on a deep pool, after confirming the pool's observation cardinality is large enough. Convert the tick to a price with `OracleLibrary.getQuoteAtTick` from v3-periphery.

```solidity
function _twapTick(IUniswapV3Pool pool, uint32 window) internal view returns (int24 tick) {
    uint32[] memory secondsAgos = new uint32[](2);
    secondsAgos[0] = window;
    secondsAgos[1] = 0;
    (int56[] memory cumulatives, ) = pool.observe(secondsAgos);
    int56 delta = cumulatives[1] - cumulatives[0];
    tick = int24(delta / int56(uint56(window)));
    if (delta < 0 && (delta % int56(uint56(window)) != 0)) tick--; // round toward -inf
}
```

4. **Cross-check sources.** Compare the primary feed with a secondary (TWAP or a second provider); if deviation exceeds a configured basis-point bound, revert price-sensitive actions or pause the market.

```solidity
function _checkDeviation(uint256 primary, uint256 secondary, uint256 maxBps) internal pure {
    uint256 diff = primary > secondary ? primary - secondary : secondary - primary;
    if (diff * 10_000 > maxBps * primary) revert PriceDeviation();
}
```

5. **Never price from `balanceOf(address(this))` or spot reserves.** Track deposits in internal accounting. For ERC-4626 vaults on OpenZeppelin v5, override `_decimalsOffset()` to add virtual shares that make donation/inflation uneconomic.
6. **Risk parameters:** supply and borrow caps per asset, lower LTV and higher liquidation thresholds for thin-liquidity assets, and a listing policy that requires a robust feed before an asset is accepted as collateral.
7. **Governance hardening:** use `ERC20Votes` checkpoints (`getPastVotes`) so voting power is taken at a past block, plus `Governor` voting delay and a `TimelockController` before execution; flash-borrowed tokens then carry no votes.
8. **Same-block guards where appropriate:** for sensitive actions, require deposits and borrows to be in different blocks, which blunts single-transaction flash-loan sequences (accepting UX cost).

### Phase 3 — Roll out

- **Pilot:** deploy oracle adapters behind the existing interface on a mainnet fork; replay historical high-volatility periods and simulated large trades to confirm bounds and staleness settings do not trigger false pauses.
- **Broad:** migrate markets one by one through governance with timelock; set conservative caps initially.
- **Enforce:** oracle validation library mandatory for all new markets; risk review sign-off before listing.
- **Compatibility risks:** strict staleness or bounds can halt liquidations during real volatility (itself a solvency risk); long TWAPs lag real prices. **Rollback:** keep adapter addresses configurable via timelocked governance so parameters can be relaxed without redeploying core contracts.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Oracle adapter with validation and sequencer check | Smart contract engineers | M |
| TWAP / dual-source deviation logic | Smart contract engineers | M |
| Risk parameters and listing policy | Risk team / governance | M |
| Governance snapshot and timelock | Protocol governance | S |
| Fork and invariant test suite | Protocol security | M |
| Deviation and bad-debt monitors | Security operations | S |

## 7. Verification and testing

- **Unit tests** with a mock aggregator: stale `updatedAt`, zero or negative answer, out-of-bounds answer and sequencer-down all revert.

```solidity
function test_revertsOnStalePrice() public {
    mockFeed.setRoundData(2000e8, block.timestamp - 2 hours);
    vm.expectRevert(SafeOracle.StalePrice.selector);
    adapter.getPrice(address(weth));
}
```

- **Fork tests** (`forge test --fork-url $RPC_URL`): simulate a large swap on the reference pool within one test transaction and assert that the protocol's quoted collateral value does not change (or that deviation logic reverts).
- **Invariant fuzzing:** total borrows never exceed oracle-valued collateral times LTV across random sequences including large swaps.
- **Slither:** review oracle-related findings and custom checks for calls to `latestAnswer`, `getReserves` or `slot0` in pricing paths.
- **Audit:** oracle design and parameter review by an independent auditor; any adversarial simulation is authorized, in scope, and on forks only.

## 8. Detection and monitoring

**Log sources:** price feed `AnswerUpdated` events, AMM `Swap` events, protocol `Borrow`/`Liquidate`/`Deposit` events, flash-loan events from major lenders, Forta bots, OpenZeppelin Defender/Monitor, Tenderly alerts.

**Key signals:**
- Protocol-used price deviates from an off-chain reference by more than a threshold.
- A transaction that both takes a flash loan and performs a borrow, mint or liquidation in the protocol.
- Large swap on the reference pool immediately followed by protocol interaction in the same block.
- Rising bad debt or sudden utilisation spikes.

```sql
-- placeholder_events is a PLACEHOLDER for your indexed decoded-events table
SELECT e.tx_hash, e.block_number, e.from_address
FROM placeholder_events e
JOIN placeholder_events f
  ON f.tx_hash = e.tx_hash AND f.event_name = 'FlashLoan'
WHERE e.contract_address = :protocol_address
  AND e.event_name IN ('Borrow', 'Mint', 'Liquidate')
ORDER BY e.block_number DESC;
```

**Expected false positives:** legitimate flash-loan-based liquidations, refinancing and collateral swaps by aggregators; correlate with price deviation before paging.

## 9. Incident response playbook

1. **Triage:** confirm the price path used in the suspicious transaction and the deviation versus reference; estimate bad debt.
2. **Contain:** pause affected markets or set caps to zero via the guardian multisig; freeze the oracle adapter or switch to a fallback source.
3. **Scope:** trace attacker funds; alert stablecoin issuers, exchanges and bridges; check other markets using the same source.
4. **Eradicate:** replace the manipulable source, adjust bounds and caps, add regression fork tests, re-audit.
5. **Recover:** cover bad debt from treasury or safety module per governance; resume markets gradually; publish a post-mortem.
6. **Lessons learned:** update the listing policy and oracle risk framework; share indicators with industry groups.

## 10. Implementation checklist

- [ ] No pricing from AMM spot reserves, `slot0` or own token balance
- [ ] Chainlink reads use `latestRoundData` with answer, staleness and bounds checks
- [ ] L2 sequencer uptime feed and grace period checked on rollups
- [ ] Any TWAP uses `observe()` over a long window on deep pools with sufficient cardinality
- [ ] Dual-source deviation check pauses or reverts price-sensitive actions
- [ ] ERC-4626 vaults use virtual shares / decimals offset
- [ ] Supply/borrow caps and listing policy for illiquid assets
- [ ] Governance uses past-block voting power, voting delay and timelock
- [ ] Fork tests simulate large swaps against the pricing path
- [ ] Deviation, flash-loan-correlation and bad-debt monitors routed to on-call
- [ ] Guardian multisig can pause markets; runbook tested

## 11. References

- OWASP Smart Contract Top 10 — Price Oracle Manipulation; Flash Loan Attacks
- MITRE CWE-345: Insufficient Verification of Data Authenticity
- Chainlink Data Feeds documentation — Using Data Feeds, L2 Sequencer Uptime Feeds, monitoring data feeds
- Uniswap v3 documentation — Oracle (observations, `observe`), v3-periphery `OracleLibrary`
- OpenZeppelin Contracts v5 documentation — ERC4626 (inflation attack mitigation), ERC20Votes, Governor, TimelockController
- Foundry Book — Fork testing and Invariant testing
- Consensys Smart Contract Best Practices — Oracle Manipulation
