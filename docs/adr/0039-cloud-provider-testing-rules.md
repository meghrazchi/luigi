# ADR-0039: Cloud provider penetration-testing rules

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants cloud provider penetration-testing rules followed. AWS, Azure and GCP each limit what customers may test, even in their own accounts. The enforcement design is an engineering proposal.

## Decision

- [cloud-provider-testing-rules.md](../engineering/cloud-provider-testing-rules.md) summarizes each provider's policy, with its source link and a `last_reviewed` date. It is reviewed every release during docs sync.
- **Scope file:** each cloud target declares `provider` (aws/azure/gcp/other), `account_id` or `subscription_id` or `project_id`, `policy_acknowledged` (the version of the rules doc), and optionally `provider_approval_reference` for activities that need prior approval.
- **Scenarios** declare `cloud_activity` classes (`config-read`, `api-probe`, `synthetic-event`, `test-artifact`). The safety policy blocks any class the provider forbids, and any service that isn't on the provider's permitted list unless there is an approval reference. Denial-of-service, flooding, DNS zone walking and anything against provider-owned or other customers' resources are always blocked.
- Targets with `provider = other` (other clouds and SaaS) are blocked until an `admin` records that provider's policy in the scope file.
- Each live cloud attempt is audited with the policy version it was checked against.

## Alternatives considered

Leave it to users (easy to break a provider's terms by accident).

## Consequences

Provider policies change, so the rules doc needs regular review and the permitted-service lists need updating.

## History

- 2026-12-11: Created.
