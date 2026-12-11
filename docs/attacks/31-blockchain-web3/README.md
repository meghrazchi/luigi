# Blockchain & Web3

[← All categories](../README.md) · Part III — Specialized domains · 7 attacks

Blockchain and Web3 systems hold value directly in public, programmable contracts and in keys controlled by users, so a single bug or stolen key can move large sums in one transaction with no chargeback, central reversal or fraud desk. Contract code is public and usually immutable, transactions are visible before they settle, and bridges and DeFi protocols pool assets from many users behind one verification path. The common root cause is that authority is defined entirely by code and keys: any flaw in contract logic, price inputs, authorization or key custody — or any trick that gets a user to sign the wrong thing — is directly and irreversibly exploitable.

```mermaid
flowchart TB
    W3["Blockchain and Web3 attacks"]
    W3 --> SC["Smart contract logic"]
    W3 --> MK["Market and protocol mechanics"]
    W3 --> KY["Keys, wallets and users"]
    W3 --> IN["Cross-chain infrastructure"]
    SC --> S1["Smart contract reentrancy"]
    SC --> S2["Smart contract access control flaws"]
    MK --> M1["Oracle manipulation and flash loan attacks"]
    MK --> M2["Front-running and MEV extraction"]
    KY --> K1["Wallet private key and seed phrase theft"]
    KY --> K2["Wallet drainer phishing"]
    IN --> B1["Cross-chain bridge compromise"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Smart contract reentrancy](01-smart-contract-reentrancy.md) | Critical | Reentrancy happens when a contract hands control to an external address (an ETH transfer, a token callback, a call to another protocol) before it has finished updating its own state, so the callee can call back in and act on stale balances or invariants. |
| [Oracle manipulation and flash loan attacks](02-oracle-manipulation-and-flash-loan-attacks.md) | Critical | Oracle manipulation happens when a protocol prices collateral, shares or swaps from a source an attacker can move, typically the instantaneous spot reserves of a single AMM pool. |
| [Wallet private key and seed phrase theft](03-wallet-private-key-and-seed-phrase-theft.md) | Critical | A blockchain private key or the seed phrase (BIP-39 mnemonic) it is derived from is the asset itself: whoever holds it can sign transfers, and there is no bank, password reset or chargeback. |
| [Wallet drainer phishing](04-wallet-drainer-phishing.md) | High | Wallet drainers are phishing kits, often sold as drainer-as-a-service, that trick a user into connecting a wallet to a fake or compromised dApp and signing a transaction or off-chain message that grants the attacker control of the user's assets. |
| [Cross-chain bridge compromise](05-cross-chain-bridge-compromise.md) | Critical | A cross-chain bridge locks or burns assets on one chain and releases or mints matching assets on another, based on a message that a set of validators, a light client or an optimistic verifier attests to. |
| [Front-running and MEV extraction](06-front-running-and-mev-extraction.md) | High | On public blockchains, pending transactions are visible before they are included in a block, and block builders choose their order. |
| [Smart contract access control flaws](07-smart-contract-access-control-flaws.md) | Critical | Smart contract access control flaws are missing, wrong or bypassable checks on who may call privileged functions — minting, withdrawing, upgrading, pausing, changing oracles or owners. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
