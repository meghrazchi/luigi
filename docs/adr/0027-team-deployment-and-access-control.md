# ADR-0027: Team deployment, SSO and role-based access control

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner decided that a team will use Luigi. Several people will share one set of runs, findings and stats, and live runs on real systems need accountability.

## Decision

### Deployment model

- **Team server mode is the primary mode.** One `luigi serve` deployment (container image or Helm chart, [ADR-0036](0036-distribution-and-upgrades.md)) backed by a shared PostgreSQL ([ADR-0012](0012-postgresql-storage.md)) serves the web UI, the HTTP API and MCP over HTTP.
- Sandbox workers can run on separate KVM hosts. They register with the server over mutual TLS and only receive attempt jobs.
- The CLI talks to the server's API (`luigi login`, then the same commands). It does not need direct database access.
- **Local mode** (`luigi serve --local`) is single-user on `127.0.0.1` with a random token. It is for development, testing, the demo ([ADR-0042](0042-first-run-setup-and-demo.md)) and the MVP. In the MVP, local mode may run live tests against `llm-app` targets with operator confirmation and an authorization reference ([ADR-0048](0048-real-llm-app-targets.md)). Once a team server is deployed, live mode in local mode is disabled for that team, and four-eyes approval applies.

### Identity

- Sign-in through the organization's identity provider with **OIDC** (Authorization Code + PKCE). Groups from the identity provider map to Luigi roles.
- The CLI uses the OAuth device flow. MCP over HTTP uses OAuth 2.1 bearer tokens, as described in the MCP authorization specification. Every MCP client acts **as a user**, with that user's role.
- Service accounts for schedules and CI have scoped tokens that expire. There are no shared passwords.
- Sessions use HttpOnly, Secure, SameSite=Strict cookies, idle and absolute timeouts, and CSRF protection.

### Roles (least privilege)

| Role | Can |
| --- | --- |
| `viewer` | Read catalog, runs, stats, findings (evidence is redacted) |
| `analyst` | `viewer` + triage findings, view full evidence, export reports |
| `runner` | `analyst` + run scenarios in **sandbox** mode, manage schedules |
| `live-requester` | `runner` + request **live** runs (dry run and plan) |
| `live-approver` | Approve or reject live run plans |
| `admin` | Users and roles, scope files, integrations, retention, settings |

- **Four-eyes rule for live runs:** the approver must be a different person from the requester. A user cannot approve their own run, even if they hold both roles. `read-only` live scenarios need one approval. `reversible` ones need one approval plus re-authentication of the approver.
- Scope files ([ADR-0004](0004-execution-modes.md)) can only be changed by `admin`, and each change is audited.
- Every API, CLI and MCP action is authorized on the server. The UI only hides controls a user can't use; it never enforces access itself.

## Alternatives considered

Single-user local tool only (no accountability for live runs, no shared stats). A team server with no SSO, using local passwords (weaker, and the team has to manage another set of credentials).

## Consequences

Authentication, roles and approvals are needed before the UI and live mode ship, which adds about one roadmap phase. Luigi needs an identity provider. A small built-in admin account exists only to set up OIDC on first run.

## History

- 2026-12-11: Allowed MVP live testing of LLM apps in local mode until the team server ships.
- 2026-12-11: Created.
