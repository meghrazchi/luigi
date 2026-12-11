# ADR-0022: Prepare for an AI judge from day one

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner plans to add AI as a judge later. Retro-fitting that is costly unless evidence and verdicts are designed for it now.

## Decision

- `JudgePort` trait. The MVP ships a deterministic rule judge: canary detection, tool-call log checks, output-encoding checks and patterns ([ADR-0045](0045-ai-probe-design.md)).
- **Timing:** the AI judge is the **first phase after the MVP**. LLM testing benefits from rubric judging of open-ended answers (e.g. topic drift, misinformation), and the MVP runs provide the labeled golden set.
- Evidence is immutable and content-addressed; verdicts are stored separately with `judge_kind` and `judge_version`, so any judge can re-judge history.
- `VerdictPolicy` combines verdicts: human override > agreement; disagreement → `Inconclusive` + review queue.
- The future AI adapter (a Claude model) sits behind a cargo feature, with redaction, cost and timeout limits, caching by evidence hash and a labeled golden set for evaluation.

- The AI judge treats evidence as untrusted data and returns schema-validated verdicts. An injection test corpus runs in CI ([ADR-0029](0029-untrusted-content-and-prompt-injection.md)).

## Alternatives considered

Build the AI judge first (unverifiable without a baseline); add it later without preparation (schema migrations, lost evidence).

## Consequences

Slightly richer data model in v1.

## History

- 2026-12-11: Moved the AI judge to the first phase after the MVP, and defined the MVP rule judge checks.
- 2026-12-11: Added prompt-injection defences.
- 2026-12-11: Created.
