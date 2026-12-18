# ADR-0071: The MVP is released when the engineering checks pass

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decider:** Project owner

## Context

The MVP gate in the [roadmap](../engineering/roadmap.md#mvp-gate--release-v070-as-mvp) (release `v0.7.0`) mixes two
kinds of checks:

- **Engineering checks** that the project can finish on its own: scenarios that pass with the defense on and fail with
  it off, a full category run with the mock LLM and the local model ([ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md)),
  100% coverage, mutation testing and 24-hour fuzzing ([ADR-0067](0067-nightly-mutation-testing-and-fuzzing.md)),
  escape canaries, docs sync and a demo dataset.
- **Checks that need the owner's team:** a human review of the probe corpora of the 12 MVP plans, a live run against a
  real staging LLM app of the team ([ADR-0004](0004-execution-modes.md) guardrails), and the Phase 6
  usability test.

On 2026-12-18 the owner asked for the MVP release "when it is possible" and chose not to wait for the second kind.

## Decision

1. `v0.7.0` ("MVP") is released when every engineering check of the MVP gate passes on `develop`. The three
   team-run checks do not block it.
2. The release notes and the roadmap list the three team-run checks as open, under "Still to do after the MVP
   release", with what each needs from the team.
3. When the team runs them, any fix they need ships in a patch release (`v0.7.x`). The roadmap item is ticked only
   when the check itself has been done.
4. The release still follows the `git-flow-release` skill: release branch, docs sync, green CI, no open
   `nightly-failure` issue (ADR-0067). The owner gives a final go once more just before the merge to `main` and the
   tag.
5. Track B (the categories after the MVP) still starts only after the full MVP gate, including the three team-run
   checks, has passed.

## Alternatives considered

- **Wait for all three team-run checks.** Matches the gate as written, but the release date would depend on the
  team's calendar, not on the software.
- **A release candidate first (`v0.7.0-rc.1`) and the final `v0.7.0` after the team-run checks.** Keeps the version
  number honest, but adds a second release and the owner preferred one release now.

## Consequences

- The MVP ships days earlier; the team can use the release to do the probe review, the live run and the usability
  test.
- `v0.7.0` is not yet validated against a real staging app or by users. The release notes say so plainly.
- Findings from the team-run checks may need a `v0.7.x` patch.
- Track B stays blocked until the team-run checks are done, so this does not lower the bar for the next phase.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-18: The owner deferred the demo dataset past the MVP: the gate item "demo dataset regenerated from a
  real MVP run" moves to a post-MVP roadmap item, a synthetic seeded dataset per
  [ADR-0042](0042-first-run-setup-and-demo.md) (never real data). `luigi demo` keeps its live sample run.
- 2026-12-18: Created.
