---
name: implement-feature
description: End-to-end workflow for implementing any Luigi engine feature or roadmap task, covering git flow branch, ADR check, test-first Rust code at 100% coverage, CLI/MCP/UI parity, telemetry, docs and hooks. Use whenever starting work on a roadmap item, issue, bug fix or "implement X" request in this repository.
---

# Implement a feature

Read first: `docs/engineering/implementation-plan.md`, `docs/engineering/roadmap.md`, `docs/engineering/engineering-standards.md` and the ADRs the task touches (`docs/adr/README.md`).

## Steps

1. **Locate the task** in the roadmap phase. If it is not there, add it to the roadmap in the same PR.
2. **Branch (git flow):** `git switch develop && git pull && git switch -c feature/<issue>-<kebab-slug>`. Hotfixes start from `main` as `hotfix/<semver>` (see the `git-flow-release` skill).
3. **Decisions:** if the work picks a library, pattern, format, limit or behavior not covered by an ADR, or contradicts one, write an ADR first using the `write-adr` skill. Owner instructions count as decisions too.
4. **Design the seam:** domain logic goes in `luigi-core` (sync, no I/O). Any I/O goes behind a port trait with a fake in `luigi-test-support`. Dependencies only point inward.
5. **Test first:** write failing tests named `<unit>_<condition>_<expected>`. Add property tests for parsers and aggregations and snapshot tests for output. For a new port, also add contract tests.
6. **Implement** following the standards: descriptive names of 3 or more characters, no `unwrap`/`expect`/`panic` outside tests, `thiserror` errors with a "what to do next" hint, newtype IDs, bounded concurrency.
7. **Safety:** if the feature touches scenarios, actions, the sandbox or the network, run the `sandbox-safety-review` skill before opening the PR.
8. **Interfaces:** expose the use case on CLI and MCP, and on the UI where it makes sense (`add-interface-feature` skill). Use the same vocabulary everywhere.
9. **Observability:** add `tracing` spans with domain fields, metrics for new counters or durations, and audit records for state changes.
10. **Performance:** if the change is on a hot path or has an ADR-0020 budget, add or update a Criterion benchmark.
11. **Docs:** update the docs the change affects. Regenerate references if CLI, MCP or API changed.
12. **Gate locally:** run the `rust-quality-gate` skill (fmt, clippy, deny, tests, 100% coverage, docs validation). Fix everything; never weaken a lint or threshold to pass.
13. **Commit** with Conventional Commits (`feat(sandbox): add warm pool`). Open a PR to `develop` with the definition-of-done checklist ticked.

## Definition of done

- [ ] ADR added/updated if a decision was made
- [ ] 100% lines, functions and regions coverage; no new exclusions without a reason
- [ ] CLI + MCP (+ UI) parity, or a written reason for the gap
- [ ] Telemetry and audit added
- [ ] Required role declared and covered by the authorization matrix test (ADR-0027)
- [ ] Times stored in UTC and shown in the user's zone; target content handled as untrusted (ADR-0043, ADR-0029)
- [ ] Version and compatibility rules followed for manifest, API, MCP and schema changes (ADR-0035)
- [ ] Docs and generated references updated; `python3 scripts/validate_docs.py` passes
- [ ] Hooks and CI green
