# Smart contract access control flaws

> **Category:** Blockchain & Web3 · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Cross-chain bridge compromise](../31-blockchain-web3/05-cross-chain-bridge-compromise.md), [Smart contract reentrancy](../31-blockchain-web3/01-smart-contract-reentrancy.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md), [Code signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md)
> **Standards:** CWE-284 / CWE-862 / CWE-665 / SWC-105 / SWC-106 / SWC-115 / OWASP Smart Contract Top 10 — Access Control Vulnerabilities

## 1. Summary

Smart contract access control flaws are missing, wrong or bypassable checks on who may call privileged functions — minting, withdrawing, upgrading, pausing, changing oracles or owners. Because contract functions are callable by anyone on the network and the code is public, an unprotected privileged function is found and used quickly, and the result (drained funds, infinite mint, hostile upgrade) is usually irreversible. Even correctly written checks fail if the privileged key is a single hot wallet. The control that matters most is explicit, tested role-based authorization on every privileged function, with the roles themselves held by a timelocked multisig rather than an individual key.

## 2. How the attack works

Every `external` or `public` function is an API endpoint open to the whole network. Access control failures fall into a few recurring groups:

- **Missing modifier.** A privileged function (`mint`, `setOracle`, `withdrawFees`, `upgradeTo`) is left without `onlyOwner`/`onlyRole`, or an internal helper is accidentally declared `public`.
- **Unprotected initializer.** Upgradeable contracts replace constructors with `initialize` functions. If the proxy is deployed without calling it atomically, or the implementation contract itself is left uninitialized, anyone can call `initialize` and become owner. The Parity multisig library incident in November 2017 — where an uninitialized library was claimed and then self-destructed, freezing roughly 500k ETH in dependent wallets — is the canonical example.
- **Unprotected self-destruct or delegatecall.** A function that self-destructs or performs `delegatecall` to a caller-supplied address lets the caller run arbitrary code in the contract's context.
- **`tx.origin` authorization.** Checking `tx.origin` instead of `msg.sender` lets any contract the owner interacts with act as the owner.
- **Flawed custom logic.** Inverted conditions, checks on the wrong variable, signature-based authorization without nonce or domain separation, or role admin set so a low-privilege role can grant itself a higher one.
- **Arbitrary external call targets.** Functions that forward arbitrary calldata to arbitrary targets let callers make the contract approve or transfer its own tokens. Cross-chain managers that could be made to call privileged functions on themselves were central to the Poly Network incident in 2021.
- **Centralised key risk.** Checks are correct, but the owner is a single externally owned account whose key is phished or stolen, or a deployer key retains roles long after launch.

Why it matters: these are among the most common causes of large DeFi losses; detection tools spot them easily, so attackers do too. Root causes are missing tests for unauthorized callers, upgradeable-proxy pitfalls, privileges granted at deploy time and never reviewed, and single-key ownership.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker scans verified contracts for privileged functions"] --> B["Finds unguarded function or uninitialized proxy"]
    B --> C["Calls privileged function or initializer"]
    C --> D["Gains owner or admin role"]
    D --> E["Mints, withdraws or upgrades to malicious logic"]
    E --> F["Funds drained or contract bricked"]
    AC["Explicit onlyRole on every privileged function"] -.blocks.-> C
    IN["Atomic initialize and disableInitializers on implementation"] -.blocks.-> C
    ST["Slither detectors and unauthorized-caller tests in CI"] -.blocks.-> B
    MS["Roles held by Safe multisig behind timelock"] -.blocks.-> D
    TL["Timelock delay on upgrades and role grants"] -.blocks.-> E
    D --> M1["Monitor: RoleGranted and OwnershipTransferred events"]
    E --> M2["Monitor: Upgraded event outside timelock"]
```

## 4. Threat model

- **Preconditions:** a state-changing privileged function lacks a correct authorization check, an initializer is callable by anyone, authorization relies on `tx.origin` or forgeable signatures, or the account holding a privileged role is a single compromisable key.
- **Assets at risk / impact:** all funds held or controlled by the contract, token supply integrity (unlimited mint), protocol configuration (oracles, fees, collateral factors), upgrade control and therefore all future logic, and user approvals granted to the contract.
- **Affected environments:** EVM contracts in Solidity and Vyper, especially upgradeable proxies (UUPS, Transparent, Beacon), token contracts, vaults, governance and treasury contracts, bridges, and factory-deployed clones; analogous signer and owner checks exist on non-EVM chains.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | OpenZeppelin `AccessControl` or `AccessManager` with least-privilege roles; `onlyRole` on every privileged function | Prevent | P1 |
| Code | `Ownable2Step` for single-owner contracts so ownership transfers need acceptance | Prevent | P2 |
| Code | Initialize proxies atomically in the deployment transaction; `_disableInitializers()` in implementation constructors | Prevent | P1 |
| Code | `_authorizeUpgrade` restricted to an upgrader role for UUPS | Prevent | P1 |
| Code | Never authorize with `tx.origin`; no arbitrary `delegatecall` or call targets | Prevent | P1 |
| Governance | Privileged roles held by a Safe multisig behind a `TimelockController`; deployer roles renounced | Prevent | P1 |
| SDLC | Slither detectors and Foundry tests asserting every privileged function reverts for unauthorized callers | Prevent | P1 |
| SDLC | Access-control matrix reviewed in audit | Prevent | P2 |
| Monitoring | Alerts on role, ownership, upgrade and pause events | Detect | P1 |
| Response | Pause role and emergency multisig runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an access-control matrix: every external/public state-changing function, the role required, and who holds that role on each chain.
- Enumerate current holders of every role and owner on-chain (read `owner()`, `hasRole`, role-granting events) and flag externally owned accounts, deployer addresses and former team members.
- For each proxy, confirm the implementation is initialized or has initializers disabled, and identify the upgrade authority and timelock delay.
- Run Slither across all repositories to baseline findings such as `suicidal`, `unprotected-upgrade`, `arbitrary-send-eth`, `tx-origin` and `controlled-delegatecall`.

### Phase 2 — Implement

1. **Role-based authorization on every privileged function.**

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

contract Treasury is AccessControl, Pausable {
    bytes32 public constant TREASURER_ROLE = keccak256("TREASURER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    constructor(address timelock, address guardian) {
        _grantRole(DEFAULT_ADMIN_ROLE, timelock);   // admin is the timelock, not an EOA
        _grantRole(TREASURER_ROLE, timelock);
        _grantRole(PAUSER_ROLE, guardian);          // guardian can only pause
    }

    function withdraw(address payable to, uint256 amount)
        external onlyRole(TREASURER_ROLE) whenNotPaused
    {
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function pause() external onlyRole(PAUSER_ROLE) { _pause(); }
}
```

2. **Safe upgradeable deployments.** Disable initializers on the implementation and restrict upgrades.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";

contract VaultV1 is Initializable, UUPSUpgradeable, AccessControlUpgradeable {
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() { _disableInitializers(); }       // implementation can never be initialized

    function initialize(address timelock) external initializer {
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, timelock);
        _grantRole(UPGRADER_ROLE, timelock);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
```

Deploy the proxy with the `initialize` calldata in the same transaction (for example `ERC1967Proxy(impl, abi.encodeCall(VaultV1.initialize, (timelock)))` or the OpenZeppelin Upgrades plugin `deployProxy`), so no one can initialize first.

3. **Move privileges to a timelocked multisig.** Deploy a `TimelockController` whose proposer and canceller is a Safe multisig, grant admin and upgrader roles to the timelock, then have the deployer call `renounceRole`. Keep a separate, narrowly scoped guardian for pausing.
4. **Ban unsafe patterns.** No `tx.origin` checks; no `delegatecall` or `call` to caller-supplied targets; no `selfdestruct`. For signature-based authorization, use EIP-712 with nonce, deadline and domain separation.
5. **Use `Ownable2Step`** where a single owner is unavoidable, so a mistyped address cannot take ownership.
6. **CI gate.** Run Slither and the OpenZeppelin Upgrades validation (storage layout and unsafe-pattern checks) on every pull request, and fail on high-severity findings.

```yaml
# .github/workflows/contracts.yml (excerpt)
- uses: foundry-rs/foundry-toolchain@v1
- run: forge test -vvv
- uses: crytic/slither-action@v0.4.0
  with:
    fail-on: high
```

### Phase 3 — Roll out

- **Pilot:** migrate roles to the timelock and multisig on testnet and one low-value deployment; rehearse an upgrade and a pause end to end.
- **Broad:** migrate production contracts one at a time; publish the role matrix and timelock delay for users and integrators.
- **Enforce:** deployer keys hold no roles; the CI gate blocks merges with unauthorized-caller test gaps or high Slither findings; quarterly on-chain role review.
- **Compatibility risks:** a timelock slows emergency fixes (mitigate with a pause-only guardian); renouncing roles is irreversible, so verify the timelock holds admin before renouncing. **Rollback:** role grants can be reversed through the timelock, but renouncements cannot — script and dry-run them on a fork first.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Access-control matrix and on-chain role inventory | Protocol security lead | M |
| Refactor to AccessControl / initializer fixes | Smart contract engineers | M |
| Timelock and Safe multisig governance | Protocol governance / operations | M |
| CI gate with Slither and unauthorized-caller tests | Smart contract engineers / DevOps | S |
| Event monitoring and alerting | Security operations | S |

## 7. Verification and testing

- **Unauthorized-caller tests:** for every privileged function, a Foundry test asserts that a random address reverts with the expected error.

```solidity
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

function testFuzz_RevertWhen_NonTreasurerWithdraws(address caller) public {
    vm.assume(!treasury.hasRole(treasury.TREASURER_ROLE(), caller));
    vm.expectRevert(abi.encodeWithSelector(
        IAccessControl.AccessControlUnauthorizedAccount.selector,
        caller, treasury.TREASURER_ROLE()));
    vm.prank(caller);
    treasury.withdraw(payable(caller), 1 ether);
}

function test_RevertWhen_ImplementationInitialized() public {
    vm.expectRevert(Initializable.InvalidInitialization.selector);
    implementation.initialize(address(this));
}
```

- **On-chain role audit:** a script reads `hasRole` for every role and known address on every deployed contract and diffs it against the approved matrix; it fails if any externally owned account holds admin or upgrader roles.
- **Static analysis:** Slither reports no `suicidal`, `unprotected-upgrade`, `arbitrary-send-eth`, `tx-origin` or `controlled-delegatecall` findings.
- **Audit:** independent review of the access-control matrix and upgrade path before mainnet.

## 8. Detection and monitoring

**Log sources:** on-chain events from all protocol contracts (indexer or a monitoring service such as OpenZeppelin Defender/Monitor, Forta or Tenderly), timelock `CallScheduled`/`CallExecuted` events, Safe transaction service history.

**Key signals:**
- `RoleGranted`, `RoleRevoked`, `OwnershipTransferred` or `Upgraded` events not preceded by a matching timelock operation.
- Successful calls to privileged functions from addresses outside the approved matrix.
- `Initialized` event on an implementation contract.
- Large mints or withdrawals shortly after any role change.

```sql
-- Placeholder indexed tables: placeholder_events, placeholder_timelock_ops
SELECT e.contract, e.event_name, e.tx_hash, e.block_time, e.args
FROM placeholder_events e
LEFT JOIN placeholder_timelock_ops t ON t.execute_tx_hash = e.tx_hash
WHERE e.event_name IN ('RoleGranted', 'OwnershipTransferred', 'Upgraded', 'Initialized')
  AND e.block_time > NOW() - INTERVAL '10 minutes'
  AND t.execute_tx_hash IS NULL;   -- privileged change outside the timelock: page on-call
```

**Expected false positives:** initial deployment transactions, approved emergency actions by the guardian (which should be recorded in the change ticket), and planned migrations announced in advance.

## 9. Incident response playbook

1. **Triage:** identify the function and caller involved, confirm on a block explorer whether privileges were gained or used, and estimate funds at risk.
2. **Contain:** pause affected contracts with the guardian role; revoke compromised roles through the multisig if still in control; warn users to revoke approvals to affected contracts.
3. **Coordinate:** notify exchanges, stablecoin issuers and integrators with attacker addresses; engage chain-analysis firms and law enforcement.
4. **Eradicate:** deploy a fixed implementation through the upgrade path (or a migration contract if upgrade control was lost); rotate any compromised keys.
5. **Recover:** reconcile balances, publish a post-mortem, and resume operations gradually.
6. **Lessons learned:** add unauthorized-caller tests for the missed function, extend the role matrix review, and shorten the gap between deployment and role migration.

## 10. Implementation checklist

- [ ] Access-control matrix maintained for every privileged function on every chain
- [ ] Every privileged function guarded by `onlyRole` or equivalent
- [ ] Implementation constructors call `_disableInitializers()`; proxies initialized atomically
- [ ] `_authorizeUpgrade` restricted to an upgrader role held by the timelock
- [ ] Admin, upgrader and treasury roles held by a timelock controlled by a Safe multisig
- [ ] Deployer and former-team addresses hold no roles
- [ ] No `tx.origin` auth, arbitrary `delegatecall`, or `selfdestruct`
- [ ] Unauthorized-caller fuzz tests for every privileged function in CI
- [ ] Slither high-severity findings block merges
- [ ] Alerts on role, ownership, upgrade and initialize events outside the timelock
- [ ] Guardian pause role tested in a drill
- [ ] Quarterly on-chain role review

## 11. References

- OWASP Smart Contract Top 10 — Access Control Vulnerabilities
- SWC Registry — SWC-105 Unprotected Ether Withdrawal, SWC-106 Unprotected SELFDESTRUCT Instruction, SWC-115 Authorization through tx.origin
- OpenZeppelin Contracts documentation — Access Control, AccessManager, Ownable2Step, TimelockController, Proxy Upgrade Pattern
- OpenZeppelin Upgrades Plugins documentation
- Slither detector documentation (Trail of Bits / Crytic)
- Safe (formerly Gnosis Safe) documentation
- MITRE CWE-284: Improper Access Control; CWE-862: Missing Authorization
