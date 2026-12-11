# ADR-0006: Network isolation model

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

Some scenarios need several hosts (e.g. a client and a server). No traffic may ever reach the real network.

## Decision

- Default sandbox: **no network interface**.
- Multi-guest scenarios: a dedicated Linux bridge per attempt, members only, no default route, no NAT, no DNS forwarding, nftables drop-all on the host side.
- Before each attempt the supervisor checks egress-deny from inside the guest (canary to a reserved address, `192.0.2.0/24`, must fail).
- The bridge is created and destroyed with the attempt.

## Alternatives considered

Shared bridge across attempts (cross-contamination); userspace network stack (complex).

## Consequences

Supervisor needs `CAP_NET_ADMIN` in its own network namespace only, not on the host namespace.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
