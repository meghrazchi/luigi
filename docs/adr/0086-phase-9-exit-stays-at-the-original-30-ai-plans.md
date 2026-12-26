# ADR-0086: The Phase 9 exit stays at the original 30 AI plans

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-26
- **Decider:** Project owner

## Context

Phase 9 of the [roadmap](../engineering/roadmap.md) covers the AI plans that are not in the MVP. Its exit criterion
reads "all 30 AI plans have a scenario or a documented reason why not". When it was written, category 21
(`docs/attacks/21-ai-ml-llm/`) held 30 plans, 21-01 to 21-30.

The knowledge-base expansion adds 23 defensive plans, 21-31 to 21-53, so the category now holds 53 plans and the
catalog 481. Without a decision, "all 30" becomes ambiguous: it could mean the original 30 or every AI plan. Read as
every plan, it would grow Phase 9 by more than 75% after the phase was planned and after
[ADR-0081](0081-remaining-ai-plans-before-the-team-run-checks.md) fixed its order. The MVP gate is not affected: it
covers the 12 MVP plans of [ADR-0044](0044-mvp-ai-security-testing.md).

## Decision

1. The Phase 9 exit criterion covers exactly the original 30 AI plans, 21-01 to 21-30. Phase 9 is done when each of
   them has a scenario or a documented reason why not.
2. Plans 21-31 to 21-53 are not part of Phase 9's scope or exit. They do not block `v0.10.0`.
3. The order of the Phase 9 plans stays as ADR-0081 set it.
4. When and in what order plans 21-31 to 21-53 get scenarios is decided in a later ADR, at the latest when Phase 9
   exits. Until then the roadmap lists them as a follow-up outside Phase 9.
5. The MVP gate (the 12 MVP plans) is unchanged.

## Alternatives considered

- **Make the exit cover all 53 AI plans.** Rejected by the owner: it grows the phase after planning, and it delays
  `v0.10.0` and the other categories of Phase 10.
- **Leave "30" unchanged without a decision.** Rejected: after the expansion, the line can be read either way.

## Consequences

- Phase 9 keeps its planned size, and `v0.10.0` can ship without scenarios for the new plans.
- Plans 21-31 to 21-53 exist as defensive guidance in the knowledge base, but Luigi does not verify them yet.
- Follow-up: an ADR that schedules plans 21-31 to 21-53, at the latest when Phase 9 exits.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-26: Created. Decided by the project owner.
