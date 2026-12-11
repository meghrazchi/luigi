# ADR-0030: Detection verification through SIEM connectors

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

Many plans have detection rules (section 8). To prove a detection works, Luigi must see that the alert fired in the team's SIEM, not just that the event occurred.

## Decision

- A `SiemPort` with read-only adapters. **v1.0 builds one adapter: for the SIEM the team uses.** Others (Splunk, Microsoft Sentinel, Elastic) are added only when someone needs them.
- A detection scenario emits a synthetic, uniquely tagged event, either in the sandbox or in live mode as `reversible`. It then polls the SIEM, read-only and with a timeout, for an alert carrying the tag.
- The outcome is `ControlHeld` if the alert fired within the expected time, and `ControlFailed` otherwise. The detection latency is recorded as a metric.
- Connector credentials are read-only, stored per integration by `admin` and never logged.
- In sandbox mode, a bundled open-source SIEM stand-in (e.g. OpenSearch with its alerting plugin) is used for tests.

## Alternatives considered

Checking only that the event was produced (does not prove the rule works); writing rules into the SIEM (Luigi must not change detections).

## Consequences

Each SIEM needs its own adapter and contract tests. Without a connector, detection controls can only be reported as `Inconclusive`.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Trimmed to one SIEM connector for v1.0.
- 2026-12-11: Created.
