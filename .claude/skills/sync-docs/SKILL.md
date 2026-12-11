---
name: sync-docs
description: Synchronize Luigi documentation with the code after a feature set stabilizes, covering regenerated references, architecture, roadmap status, ADR statuses and README stats. Use on every release/* branch, after a large feature lands, or when asked to update, sync or check docs.
---

# Sync docs with code (ADR-0024)

Run on the `release/<semver>` branch after stabilization, before merging to `main`.

1. **Generated references:** regenerate the CLI reference, the MCP tool reference, the OpenAPI spec, the config reference and the scenario JSON Schema. Commit any diff.
2. **Architecture:** compare `docs/engineering/implementation-plan.md` (crates, ports, domain model, interfaces, metrics) against the code. Fix every mismatch in the doc. If the code contradicts an ADR, either fix the code or write a superseding ADR.
3. **Roadmap:** tick finished tasks, update the tracking table (status, version) and move unfinished items to the next phase with a note.
4. **ADRs:** make sure each `Proposed` ADR the owner approved is now `Accepted`, and that superseded ADRs point to their replacement.
5. **User guides:** check `docs/guides/testing-real-llm-apps.md` against the real commands, config keys, defaults and messages. Once the feature ships, remove its "Planned" status.
6. **Standards:** if lint config, hooks or budgets changed, update `docs/engineering/engineering-standards.md`.
7. **Knowledge base:** if plans or categories changed, run `python3 scripts/build_indexes.py`, and update scenario coverage numbers in the README.
8. **Changelog:** `git cliff --tag v<semver> -o CHANGELOG.md`.
9. **Validate:** `python3 scripts/validate_docs.py` and markdownlint must pass.
10. Commit as `docs: sync documentation for v<semver>`.
