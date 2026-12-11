# ADR-0031: Scheduled runs, regression alerts and integrations

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The most valuable signal is a control that used to pass and now fails (drift). The team also needs findings in its existing tools.

## Decision

- **Schedules:** cron expressions with an explicit IANA time zone ([ADR-0043](0043-time-zones.md)), owned by a user or service account. Live schedules need a pre-approved plan hash and stop automatically if the plan changes.
- **Regression detection:** an attempt whose outcome goes from `ControlHeld` to `ControlFailed` for the same scenario and target creates a `Regression` event and a High-priority notification.
- **Notifications:** signed webhooks (HMAC) plus the team's chat tool (Slack or Microsoft Teams) for v1.0; email later. They contain no evidence content, only links.
- **Ticketing:** for v1.0, Jira integration is **one-way**: it creates and updates issues for findings. A two-way state sync (resolved in Jira → `resolved` in Luigi, after re-verification) comes after v1.0.
- Every integration is a port with a fake and contract tests, and each one is configured by `admin`.

## Alternatives considered

Manual runs only (drift goes unnoticed); email only.

## Consequences

More external dependencies and credentials to manage.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Trimmed v1.0 to webhooks plus one chat tool, and one-way Jira.
- 2026-12-11: Created.
