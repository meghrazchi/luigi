# ADR-0042: First-run setup wizard and demo mode

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants a good first-use experience and a demo. Without them the UI is empty on day one and setup is error-prone.

## Decision

- **`luigi init`** (CLI) and a matching UI wizard. Both show and record acceptance of the terms ([ADR-0038](0038-license-and-terms.md)), check the database and run migrations, configure OIDC and map groups to roles, run `doctor` checks on sandbox workers, set the deployment's default time zone ([ADR-0043](0043-time-zones.md)), and optionally create a first scope file (empty, so live mode is off).
- Every step can be re-run, explains what it will change, and can be done non-interactively (`luigi init --config init.toml`) for automated deployments.
- **Demo mode** (`luigi demo`, or a separate demo deployment): local mode with a seeded, clearly labeled **synthetic** dataset of runs, findings, regressions and stats over 90 days, plus a guided tour of the four primary journeys. Demo data is fake, uses reserved names (`example.com`, `192.0.2.0/24`), cannot be mixed with real data, and live mode is disabled.
- **Empty states** in the UI point to the next step (e.g. "No runs yet → Run the sample scenario in the sandbox").

## Alternatives considered

Docs-only setup (high drop-off); demo with real data (privacy).

## Consequences

Seed data and the tour must be maintained as the UI evolves. They are covered by E2E tests.

## History

- 2026-12-11: Created.
