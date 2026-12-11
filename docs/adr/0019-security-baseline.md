# ADR-0019: Security baseline

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner requires security best practices throughout.

## Decision

- `forbid(unsafe_code)`; no panics in non-test code; input validation at every boundary; parameterized SQL.
- Local-only binding plus token auth for API and MCP HTTP; strict CORS, CSP and security headers.
- Secrets via env/keychain, wrapped in `secrecy`; never logged; redacted before any AI call.
- STRIDE threat model per release; hash-chained audit log; least-privilege supervisor.

- Team authentication and roles: [ADR-0027](0027-team-deployment-and-access-control.md). Untrusted content: [ADR-0029](0029-untrusted-content-and-prompt-injection.md). Evidence protection: [ADR-0033](0033-evidence-data-protection.md). Vulnerability reporting: [ADR-0040](0040-vulnerability-disclosure-policy.md). Cloud rules: [ADR-0039](0039-cloud-provider-testing-rules.md).
- The binding defaults above (localhost only, random token) apply to local mode. Team mode requires TLS and OIDC.

## Alternatives considered

—

## Consequences

Defines the minimum for every PR's security checklist.

## History

- 2026-12-11: Linked the new security ADRs and split local and team defaults.
- 2026-12-11: Created.
