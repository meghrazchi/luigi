# ADR-0081: The remaining AI plans start before the team-run checks, Critical first

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-24
- **Decider:** Project owner

## Context

[ADR-0071](0071-mvp-release-before-owner-run-checks.md) released `v0.7.0` before the three team-run checks of the
MVP gate (the probe corpus review, the live run against a staging LLM app and the Phase 6 usability test), and kept
Track B blocked until those checks pass. None of them has been done yet.

On 2026-12-24 the owner asked to start the next pen-test scenarios now, prioritized, built by parallel agents. The
owner chose:

- start now, with the three team-run checks staying open;
- the remaining AI plans first ([roadmap Phase 9](../engineering/roadmap.md#phase-9-remaining-ai-plans-m--v0100)),
  before new categories;
- order by the plan's severity in the knowledge base, Critical first;
- three agents at a time.

## Decision

1. Phase 9 (the remaining AI plans of category 21) starts before the three team-run checks. The rest of Track B
   (Phases 7, 8, 10 and later) stays blocked by them as ADR-0071 says.
2. The order is the plan's `Severity` in `docs/attacks/21-ai-ml-llm/`, Critical first. Within a severity,
   inference-time plans that reuse the existing fixtures, mock LLM and rule judge come before plans that need new
   infrastructure, and training-time plans come last:
   1. Critical: 10.
   2. High, inference time: 17, 22, 23, 29, 04, 27, 26, 25.
   3. High, training time: 03, 05, 06, 19, 20, 28, each with a scenario or a documented reason why not.
   4. Medium: 21, 24 and 12.
3. At most three plans are in progress at once, each on its own `feature/` branch and pull request, under the shared
   build lock of the 16 GB development machine.
4. Every new scenario keeps the existing rules: sandbox by default, canary objectives only
   ([ADR-0045](0045-ai-probe-design.md)), allowlisted actions, the `sandbox-safety-review` for new
   actions or fixtures, scenarios that pass with the defense on and fail with it off, and 100% coverage.
5. The probe corpus review, still open, covers the new scenarios as well as the 12 MVP ones. No new scenario is
   released until it has been reviewed and recorded in its manifest's `accuracy_review`.

## Alternatives considered

- **Wait for the three team-run checks.** Keeps the gate as written, but the team's calendar would hold back
  engineering work that does not depend on those checks.
- **New categories first (API, web, authentication).** Each needs new stand-in target images and new actions behind a
  safety review; the AI plans reuse what the MVP already built.
- **Roadmap order instead of severity.** The roadmap list is not sorted by risk; the owner preferred to cover the most
  severe plan first.

## Consequences

- Phase 9 scenarios land before the MVP scenarios have had their human review, so the review grows in size.
- Findings from the team-run checks may change shared pieces (fixtures, judge, stats) that the new scenarios use too.
- Parallel branches touch shared fixture code, so pull requests are merged one at a time and rebased in between.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-24: Created.
