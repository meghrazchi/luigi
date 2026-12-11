# ADR-0038: MIT license and terms of use

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner chose the MIT license and wants terms and conditions.

## Decision

- The whole repository (engine code and the knowledge base) is licensed under the **MIT License** (`LICENSE`).
- `TERMS.md` sets out the **terms of use**: authorized use only, the user's responsibility for authorization and for following cloud provider rules, prohibited uses, live-mode warnings, no warranty, limitation of liability, and data handling.
- **Legal note:** the MIT License grants broad rights and cannot be restricted by a separate document. `TERMS.md` therefore works as an acceptable-use policy and disclaimer: it binds use of official builds and team deployments, and documents expectations. It does not change the license. A lawyer should review both before the first public release.
- On first run, `luigi init` and the UI show the terms. An `admin` must accept them for the deployment, and the acceptance (who, when, terms version) is audited.

## Alternatives considered

Apache-2.0 (explicit patent grant, more text); a custom license that restricts use (not open source, and hard to enforce).

## Consequences

Anyone can fork and change Luigi, including removing guardrails. The terms and the safety design protect official builds and honest users. They cannot stop a determined fork.

## History

- 2026-12-11: Created.
