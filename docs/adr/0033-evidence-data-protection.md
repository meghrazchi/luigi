# ADR-0033: Evidence data protection: encryption, redaction, retention

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

Evidence from live systems can contain secrets, configuration and personal data. A team deployment means many people can access it.

## Decision

- **Redaction** runs before storage: a secrets scanner (gitleaks rules), plus patterns for personal data (emails, IPs if configured, tokens). The original value is never stored; redactions are marked.
- **Encryption at rest:** evidence content from **live** runs is encrypted in its database column with per-run data keys (AES-256-GCM), wrapped by a key from a KMS or Vault (`KeyPort`). Evidence from **sandbox** runs contains only synthetic fixture data and is stored unencrypted, so it can be searched. Structured metadata (outcome, tokens, latency, technique) is never encrypted, so stats work in both modes. PostgreSQL storage encryption and backups follow the deployment's standard, and TLS is used everywhere in transit.
- **Access:** full evidence is visible only to `analyst` and above ([ADR-0027](0027-team-deployment-and-access-control.md)), and every evidence view is audited.
- **Retention:** default 90 days for evidence and 2 years for findings and stats. These are configurable by `admin`, and expiry crypto-shreds the data key.
- **Data-subject requests:** export and delete by identifier, documented for GDPR.

## Alternatives considered

Store raw evidence (privacy and breach risk); no evidence at all (verdicts can't be audited or re-judged).

## Consequences

Key management becomes a deployment requirement. Redaction may hide useful detail, so the redaction rules are tunable and tested.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Evidence now lives in PostgreSQL. Encryption applies to live-mode content columns; sandbox evidence is synthetic and stored unencrypted.
- 2026-12-11: Created.
