# Luigi

This repository has two parts:

1. **Knowledge base** (`docs/attacks/`, `docs/guides/`, `docs/program/`): 458 defensive plans. Keep the content defensive: no payloads, PoC code or attack-tool steps. After editing plans, run `python3 scripts/build_indexes.py` and then `python3 scripts/validate_docs.py`.
2. **Luigi engine** (planned): a Rust tool that verifies defensive controls with sandboxed scenarios, used from a CLI, over MCP and in a web UI. Plan: `docs/engineering/`. Decisions: `docs/adr/`.

## Rules for engine work
- **Current focus: the MVP is AI and LLM security testing** (category 21, 12 plans, on sandbox fixtures and the team's real LLM apps in live mode; ADR-0044, ADR-0048). Other categories come after the MVP gate in `docs/engineering/roadmap.md`.
- All tests and scenario attempts run in parallel and must be independent (ADR-0047). Everything about a run is logged in PostgreSQL (ADR-0012). Stats show sample size and confidence intervals (ADR-0013).
- AI probes use canary objectives only, never genuinely harmful requests (ADR-0045).
- Follow `docs/engineering/engineering-standards.md`. Rust is primary; TypeScript is for `ui/` only.
- Every decision, including the owner's, gets an ADR (`write-adr` skill).
- The sandbox is the default execution mode. Live mode (real systems) is opt-in and must keep every ADR-0004 guardrail: scope file, live-safe scenarios only, plan-hash confirmation, no MCP live runs without human approval, rollback. Never weaken these or make live the default.
- 100% coverage, descriptive names (at least 3 characters), no `unwrap`/`panic` outside tests, `forbid(unsafe_code)`.
- Team server with SSO and roles. Every endpoint, command and tool declares its required role. Live runs need four-eyes approval (ADR-0027).
- Cloud targets must follow `docs/engineering/cloud-provider-testing-rules.md` (ADR-0039). Windows targets are deferred (ADR-0028).
- Content from targets is untrusted, so never place it in prompts or instructions (ADR-0029). Timestamps are UTC, shown in local time (ADR-0043).
- License: MIT (`LICENSE`). Use policy: `TERMS.md`. Vulnerability reports: `SECURITY.md`. Commits need a DCO sign-off (`git commit -s`).
- Git flow: feature branches from `develop`. Ask before pushing, tagging or merging.
- Use the project skills: `implement-feature`, `write-adr`, `add-scenario`, `sandbox-safety-review`, `add-interface-feature`, `rust-quality-gate`, `ui-ux-review`, `sync-docs`, `git-flow-release`.
