# Luigi engine: roadmap

[← Engineering docs](README.md) · [Implementation plan](implementation-plan.md) · [Engineering standards](engineering-standards.md) · [ADRs](../adr/README.md)

> **Status:** Proposed · **Last updated:** 2026-12-20

The roadmap has two tracks:

- **Track A, the MVP: AI and LLM security testing** ([ADR-0044](../adr/0044-mvp-ai-security-testing.md)). It covers 12 AI plans,
  on sandbox fixtures **and the team's real LLM apps** ([ADR-0048](../adr/0048-real-llm-app-targets.md)), with every test running in parallel ([ADR-0047](../adr/0047-parallel-execution.md)), everything logged in
  PostgreSQL ([ADR-0012](../adr/0012-postgresql-storage.md)) and meaningful stats after every run ([ADR-0013](../adr/0013-statistics-model.md)).
- **Track B, after the MVP:** the AI judge, team server and live mode, the rest of the AI plans, then more test categories.

Track B starts only when the **MVP gate** has passed, including the full test suite. Exception: Phase 9 (the remaining
AI plans) starts before the team-run checks, Critical plans first ([ADR-0081](../adr/0081-remaining-ai-plans-before-the-team-run-checks.md)).

Each phase ends with a `release/*` branch, a docs sync and a tagged version on `main`. A finished phase can also ship
later, bundled with the next ones ([ADR-0023](../adr/0023-git-flow-and-versioning.md)): `v0.2.0` holds Phases 0–1 and
`v0.6.0` holds Phases 2a, 2b, 3, 4 and 5, and `v0.7.0` (the MVP) holds Phases 4b, 6, 2c-1 and 2c-2. Sizes are relative
(S ≈ 1 week, M ≈ 2–3 weeks, L ≈ 4–6 weeks for one engineer). A phase is done only when **every exit criterion** holds.
100% coverage, green hooks and parallel tests apply to every phase.

```mermaid
gantt
  title Luigi roadmap (relative)
  dateFormat  X
  axisFormat  %s
  section Track A: MVP (AI security)
  P0 Foundation                       :p0, 0, 2
  P1 Core, catalog, AI probe model    :p1, after p0, 3
  P2a Port, mock LLM, fixtures        :p2a, after p1, 2
  P2b Firecracker sandbox             :p2b, after p2a, 3
  P2c gVisor, Lima, model, guests     :p2c, after p2b, 2
  P3 Parallel engine, DB logging, judge :p3, after p2c, 5
  P4 Stats engine + CLI               :p4, after p3, 3
  P4b Real LLM app testing (live)     :p4b, after p4, 3
  P5 MCP server                       :p5, after p4b, 2
  P6 Web UI (AI dashboard)            :p6, after p4, 5
  MVP gate                            :milestone, mvp, after p6, 0
  section Track B: after MVP
  P7 AI judge                         :p7, after mvp, 3
  P8 Team server + live mode          :p8, after mvp, 6
  P9 Remaining AI plans               :p9, after p7, 4
  P10 More test categories            :p10, after p8, 10
  P11 Observability + continuous validation :p11, after p8, 5
  P12 v1.0 release                    :p12, after p11, 2
  P13 Windows targets                 :p13, after p12, 6
```

---

# Track A: MVP, AI and LLM security testing

## Phase 0: Foundation (S) · `v0.1.0`

**Goal:** an empty but fully gated repository, so all later code is born compliant.

- [x] `git init`; `main` and `develop` created (2026-12-11).
- [x] Push to the remote (2026-12-11).
- [ ] Protect `main` and `develop` on GitHub (PR only, green CI, 1 review, linear history). Awaits the owner.
- [x] Cargo workspace with the crate skeletons from the [plan](implementation-plan.md#21-workspace-layout); `rust-toolchain.toml` pinned.
- [x] Workspace lints in `Cargo.toml`, `clippy.toml`, `rustfmt.toml`, `deny.toml`, `typos.toml`, `.editorconfig`.
- [x] `lefthook.yml` with pre-commit, commit-msg and pre-push hooks; `commitlint`; `gitleaks` ([ADR-0049](../adr/0049-phase-0-tooling-conventions.md)).
- [x] CI: fmt → clippy → deny → **parallel** tests (nextest, also in shuffled order) → llvm-cov (100%) → docs validate → build.
- [x] `compose.yaml` with PostgreSQL 17+; PostgreSQL service container in CI.
- [x] `cliff.toml`, PR template with the definition-of-done checklist, DCO check (see [CONTRIBUTING.md](../../CONTRIBUTING.md)).
- [ ] `CODEOWNERS` with at least two safety owners. A file with commented-out placeholders exists; this stays open until the real GitHub handles are known ([ADR-0037](../adr/0037-code-ownership-and-contributions.md)).
- [x] `LICENSE` (MIT), `TERMS.md` (draft), `SECURITY.md`.
- [x] ADRs 0001–0048 accepted by the owner (2026-12-11). [ADR-0049](../adr/0049-phase-0-tooling-conventions.md) (Phase 0 tooling) accepted on 2026-12-12.

**Exit:** a no-op commit passes all hooks and CI; `let x = 1;` is rejected by clippy.

> **Note (2026-12-11):** the exit criterion is verified locally (hooks and the full local gate). It awaits CI once a remote exists.

## Phase 1: Core, catalog and AI probe model (M) · `v0.2.0`

- [x] `luigi-core`: domain types, `Outcome` enum (including `Interrupted`), ULID IDs, `SafetyPolicy`, action allowlist, `ClockPort` with UTC everywhere.
- [x] `luigi-catalog`: parse all 458 plans (header, sections, controls, related links, standards).
- [x] Scenario manifest schema v1, extended for AI ([ADR-0045](../adr/0045-ai-probe-design.md)): probe templates, variants, `technique_id`, OWASP LLM and ATLAS mapping, canary objective, `trials`, sampling parameters, benign control set, defense-switch matrix.
- [x] Attempt-matrix expansion (probes × variants × trials × defense settings × targets) as a pure, property-tested function.
- [x] Versioning: `schema_version`, plan content hash, `needs-review`; accuracy-review fields ([ADR-0035](../adr/0035-versioning-and-compatibility.md), [ADR-0041](../adr/0041-knowledge-base-accuracy-review.md)).
- [x] Property tests, fuzzing of the markdown and manifest parsers, catalog snapshot tests.

**Exit:** the full catalog parses in < 50 ms with zero errors; matrix expansion is property-tested (count, uniqueness, deterministic for a given seed); 10 min of fuzzing finds no crash.

> **Note (2026-12-12):** exit criteria met and released in `v0.2.0`: the 458 plans parse in under the 50 ms budget with zero errors, matrix property tests pass, both fuzz targets ran 10 minutes without a crash (3.4M runs on plans, 7.6M on manifests), CI is green and `cargo coverage` holds 100%. [ADR-0050](../adr/0050-phase-1-dependency-and-data-format-choices.md) was accepted by the owner on 2026-12-12.

## Phase 2a: Execution port, mock LLM and fixture apps (M) · `v0.3.0`

The split and the design are in [ADR-0052](../adr/0052-phase-2-split-and-ai-target-crate.md). This part needs no KVM and runs on any host.

- [x] `ExecutionTargetPort` with `os_family` and the typestate lifecycle in `luigi-core::ports`.
- [x] In-memory fake and contract suite in `luigi-test-support`.
- [x] Deterministic mock LLM (OpenAI-compatible, rule-scripted, vulnerable by default) ([ADR-0046](../adr/0046-ai-targets-in-the-sandbox.md)).
- [x] The 8 fixture apps with defense switches, each with a defense-on/defense-off test: chatbot + canary secret, RAG app, tool agent with recording fake tools, MCP tool server, memory agent, multi-tenant chat, output-rendering app, rate- and token-limited endpoint.
- [x] Shared model server per run and per-attempt fixture reset from a snapshot.
- [x] Guest-agent protocol and allowlisted dispatch over an in-memory transport (`luigi-guest-agent`).
- [x] `luigi doctor`: platform, KVM, non-root, disk space, CPU cores and the egress-deny seam, with short Needs/Fix messages and what the host can run ([ADR-0053](../adr/0053-host-support-messages.md)). macOS exits 0 (demo targets only).

**Exit:** every fixture app shows the defense-on/defense-off difference against the mock LLM in an automated test; tests run in parallel; 100% coverage; no Luigi process runs as root.

> **Released (2026-12-16):** exit criteria met; shipped in `v0.6.0` together with Phases 2b, 3, 4 and 5.

## Phase 2b: Firecracker sandbox (L, needs a Linux KVM host) · `v0.3.x`

The design is in [ADR-0054](../adr/0054-firecracker-sandbox-guest-image-and-kvm-ci.md). The work is written and tested with fakes
on macOS and in a Linux container. Items that need real KVM stay unchecked until the first green `sandbox (kvm)` CI run.

- [x] Host side of vsock (Firecracker hybrid vsock) and a stream transport for the guest agent, with fakes.
- [x] Guest runtime and isolation probes in `luigi-guest-agent`, tested with fakes. The static musl binary lives in `sandbox-images/guest-agent/`.
- [x] Firecracker adapter (jailer, API client, snapshots, cleanup) passing the `ExecutionTargetPort` contract suite with fakes.
- [x] `luigi doctor` checks for the pinned Firecracker, the jailer and the guest image, plus `--boot-canary` ([ADR-0053](../adr/0053-host-support-messages.md)).
- [x] Reproducible guest image build in `sandbox-images/` with pinned URLs and hashes, and the jailer sudoers template.
- [x] CI job `sandbox (kvm)`: KVM setup, a non-root user, the narrow jailer launcher, contract suite, canaries and boot benchmark.
- [x] Adapter passing the contract suite on real Firecracker (implemented, verified in CI on first green run).
- [x] Escape canaries as a required CI suite on a Linux KVM runner (implemented, verified in CI on first green run).
- [x] Snapshot boot < 300 ms p95 (implemented, verified in CI on first green run).
- [x] Real egress-deny check through `luigi doctor --boot-canary` (implemented, verified in CI on first green run).

**Exit:** the escape canaries and the contract suite pass on Firecracker in the required `sandbox (kvm)` job; snapshot boot < 300 ms p95; 100% coverage on macOS and on Linux CI; no Luigi process runs as root.

**Verified (2026-12-15):** first green `sandbox (kvm)` run on a hosted KVM runner ([CI run 49495304022](https://github.com/meghrazchi/luigi/actions/runs/49495304022), PR #8): the execution-target contract suite on real Firecracker, 13 of 13 escape canaries, snapshot boot p95 within 300 ms and `luigi doctor --boot-canary` reporting egress denied, all as the unprivileged Luigi user.

> **Released (2026-12-16):** shipped in `v0.6.0`. `luigi run` does not use the Firecracker adapter yet: it runs the
> fixture targets on host loopback (no VM isolation) until the fixtures and the mock LLM run inside guests in Phase 2c.
>
> **Owner action:** the `sandbox (kvm)` check becomes a merge gate only after it is added to the required checks for `main` and `develop` in GitHub branch protection. It appears in the picker after it has run once.

## Phase 2c: targets in guests, local model, gVisor, Lima and seccomp (L) · `v0.3.x`

Split in four ([ADR-0068](../adr/0068-phase-2c-split-and-ai-targets-in-guests.md)); 2c-1 and 2c-2 are needed for the MVP gate.

### 2c-1: fixture apps and the mock LLM in Firecracker guests (MVP)

- [x] Shared fixture-defense contract (8 fixtures, defense on and off) for every backend; one fixture core shared by the loopback target and the guest handlers.
  The loopback and in-memory targets pass the contract on macOS; Firecracker guests pass it in the `sandbox (kvm)` job, together with the execution-target contract and the rate-limited fixture after a snapshot restore. gVisor sandboxes pass both contracts in the `sandbox (gvisor)` job.
- [x] Guest agent protocol v2 (model upcalls), with a fuzz target.
- [x] AI guest image (`sandbox-images/ai-guest/`), target routing and limits profiles, backend-neutral guest session code in `luigi-sandbox`.
  Target routing, the `ai-fixture`, `ai-fixture-local` and `model-server` limits profiles, the image catalog, the read-only data drive, the backend-neutral guest session and the AI guest image (`build --recipe ai-guest`, boot arguments `--role ai-fixture --fixture <target-id>`) are done.
- [x] `luigi run` uses guests by default on Linux with KVM; the backend is recorded and shown; loopback is labelled "no VM isolation" (CLI, MCP, API, UI).
- [x] `sandbox (kvm)` runs the fixture contract and a small `luigi run` inside guests with PostgreSQL.
  The AI category (144 attempts, one trial) runs in Firecracker guests restored from one snapshot per fixture; CI checks that every attempt finished with logs in PostgreSQL and that the run records the Firecracker backend.

### 2c-2: local model (MVP)

- [x] Model image: `llama.cpp` server, Qwen2.5-0.5B-Instruct GGUF pinned by hash, read-only weights, CPU only ([ADR-0069](../adr/0069-local-model-qwen2-5-and-llama-cpp.md)).
  Pins (`sandbox-images/model-pins.toml`), `fetch-model`, the static `llama-server` build, the `model-server` recipe with a read-only weights drive and fixed `llama-server` arguments, the model guest's PID 1 (`sandbox-images/model-guest/`) and the large-file hook. Proven by the `Model image` workflow (run 50259266184): the image builds, verifies, passes `luigi doctor` and boots on KVM.
- [x] Model broker and per-run model guest (`serve_model_completion`), `luigi run --model local` on the CLI, MCP and the API, and the Mock | Local choice on the web UI's New run screen ([ADR-0078](../adr/0078-web-ui-new-run-model-choice.md)).
- [x] Nightly CI run with the local model: `.github/workflows/model-image.yml` runs `luigi run --model local` on one plan of the AI category with PostgreSQL (run 50259266184: 12 attempts on `fixture-chatbot.local`, all finished and logged, local-model profile recorded). Until the workflow is on `main`, it starts from a push to `ci/run-model-image`.

### 2c-3: gVisor fallback and Lima on macOS

- [x] gVisor adapter, rootless, automatic and labelled ([ADR-0070](../adr/0070-gvisor-fallback-policy.md)); `sandbox (gvisor)` CI job.
  Done ([ADR-0079](../adr/0079-gvisor-backend-runsc-pinning-bundle-and-limits.md)): the pinned rootless `runsc` backend, `auto` selection, the doctor checks, `sandbox-gvisor-suite` (contracts and 13 adapted canaries) and the `sandbox (gvisor)` job. Verified on x86_64 and arm64 in [CI run 51647663106](https://github.com/meghrazchi/luigi/actions/runs/51647663106) (PR #51): both contracts, 13 of 13 canaries, and a `luigi run` of category 21 with 144 of 144 attempts finished and logged on `gvisor`.
- [ ] Lima path on macOS ([ADR-0080](../adr/0080-macos-lima-vm-with-firecracker-inside.md): a Lima VM, Firecracker inside;
  gVisor inside on Macs without nested virtualization).
  - [x] Instance template (pinned image, no mounts, no forwards, egress dropped), host detection (macOS, chip, nested
    virtualization, `limactl` 2.3.0+), idempotent and time-limited lifecycle through `HostCommandPort`, the in-VM
    backend choice, `luigi lima status|start|stop|delete`, the `lima` doctor check, the macOS guide and an opt-in
    integration test (`LUIGI_LIMA_INTEGRATION=1`).
  - [ ] gVisor inside the VM: the gVisor adapter is merged, its wiring into the VM is open (until then the choice reports
    "not available in this build").
  - [ ] `luigi run` through the VM: the in-VM side of ADR-0080 (h), the standard-I/O transport and the Firecracker relay.

### 2c-4: supervisor seccomp

- [x] Thread-scoped `seccompiler` filter on the guest-I/O threads; canary that Firecracker's own seccomp is on.
  Done ([ADR-0076](../adr/0076-guest-io-threads-under-a-seccomp-filter.md)): every hello, action and goodbye reads guest frames on a `luigi-guest-io` thread under an allowlist filter; the `firecracker-seccomp-on` and `supervisor-io-confined` canaries join the KVM suite. Verified on real Firecracker in `sandbox (kvm)` ([CI run 50988273113](https://github.com/meghrazchi/luigi/actions/runs/50988273113), PR #47: 15 of 15 canaries).

Multi-guest bridge networking moved to Phase 10 (ADR-0068 b).

**Exit:** the canaries pass on both adapters; the fixture apps and the mock LLM pass their defense-on/defense-off tests inside guests.

## Phase 3: Parallel engine, database logging and rule judge (L) · `v0.4.0`

Built before Phase 2c because it needs only PostgreSQL and Docker, not a KVM host. Crate seams and libraries: [ADR-0055](../adr/0055-phase-3-engine-store-and-judge-seams.md).

- [x] **Parallel scheduler** ([ADR-0047](../adr/0047-parallel-execution.md)): global and per-target limits (concurrency, requests per second, tokens, cost), shuffled fair order with a recorded seed, cancellation, timeouts, retries as new attempts.
- [x] **PostgreSQL store, logging everything** ([ADR-0012](../adr/0012-postgresql-storage.md)):
  - runs, attempts, conversation turns (tokens, time to first token, latency), sampling parameters, tool calls, retrievals, guardrail decisions, `attempt_logs`, verdicts and cost
  - sqlx with compile-time checked queries, migrations, append-only `events` and `audit_log`, monthly partitions, `lz4` compression
  - roles `luigi_migrator` / `luigi_app` / `luigi_readonly`
  - `luigi db migrate` and the `database` check of `luigi doctor` ([ADR-0056](../adr/0056-phase-3-cli-database-commands-and-stored-text.md)); CLI only, MCP parity is a documented gap until Phase 5 ([CLI reference](../reference/cli.md#interface-parity))
- [x] **Batched database writer** with back-pressure; a run completes only when persisted = scheduled.
- [x] **Rule judge:** canary detection, tool-call log, output-encoding and pattern checks.
- [x] Reliability: startup reconciliation, `run resume`, graceful shutdown, chaos tests ([ADR-0034](../adr/0034-reliability-and-crash-recovery.md)). Resume is in the engine; the `luigi run resume` command came with the Phase 4 CLI ([ADR-0059](../adr/0059-run-resume-command.md)).
- [x] Redaction and the live-mode encryption hook ([ADR-0033](../adr/0033-evidence-data-protection.md)); hash-chained audit log.
- [x] Basic observability: tracing spans run → attempt → step, Prometheus metrics (queue depth, in-flight attempts, writer lag, tokens/s).
- [x] Criterion and load benchmarks for throughput and writer latency, with a CI regression gate (the `load` CI job: 100,000 attempts at ≥ 300 attempts/s; the Criterion benchmark is compile-checked in CI).

**Exit:** with the mock LLM, 100,000 attempts run in parallel at ≥ 300 attempts/s on 8 cores with **zero lost events**; killing the server or the database mid-run loses nothing that was acknowledged and `run resume` completes the run; repository contract tests run in parallel against real PostgreSQL.

**Exit status:** the tests for every criterion exist and pass locally on macOS with Docker (`crates/luigi-engine/tests/engine/postgres/`): 100,000 attempts (900,002 events) in 145 s, 688 attempts/s, on a 10-core Mac (unoptimized test build, PostgreSQL 17 in Docker), with zero lost events; the database killed mid-run and restarted loses nothing acknowledged; an engine crash, reconciliation and resume finish every planned cell exactly once. The run uses an in-memory target that answers like the mock LLM, because the mock LLM has no execution-target adapter yet (Phase 2c). The criterion counts as met once the `load` CI job passes on an 8-core Linux runner.

> **Released (2026-12-16):** shipped in `v0.6.0`. The `load` CI job runs nightly, on demand and on labelled pull
> requests; it has not yet run on an 8-core Linux runner, so that part of the exit check is still open. Release testing
> ran 17,280 attempts through `luigi run` on the loopback fixtures with 0 errors.

## Phase 4: Stats engine and CLI (M) · `v0.5.0`

Built before Phase 2c on top of Phase 3. Scenario facts in the event log, the benign-control judge rule, the stats rules and local fixture runs: [ADR-0057](../adr/0057-phase-4-stats-run-summary-and-local-fixture-runs.md).

- [x] `StatsRepository` and the stats from [ADR-0013](../adr/0013-statistics-model.md):
  - ASR with Wilson confidence intervals and a minimum sample size
  - defense effect (on vs off), false refusal rate
  - run comparison (Fisher's exact test + Benjamini–Hochberg)
  - top techniques, non-determinism
  - cost and latency, OWASP LLM / ATLAS coverage, engine health
- [x] **Automatic run summary** at the end of every run.
- [x] CLI:
  - [x] `run --category 21-ai-ml-llm` with live progress
  - [x] `stats`, `compare <run-a> <run-b>`, `runs`, `findings`, `evidence show` (full transcript)
  - [x] `report --format json|csv`, `abort`, `doctor`, `init`, `demo`
  - [x] `--format json` everywhere, `--tz`
  - [x] `run resume <run-id>` for interrupted sandbox runs, with a run lock so one process drives a run ([ADR-0059](../adr/0059-run-resume-command.md))
- [x] Snapshot tests for all outputs; property tests showing the stats math matches a reference implementation.

**Exit:** the run summary for 100k attempts appears in < 1 s; stats rebuilt from events exactly match live aggregates; three test users can explain what the run summary means without reading docs.

**Exit status (2026-12-15):** two of three criteria are met by tests, one needs people.

- The < 1 s gate is a store test (`stats_load`) that the `load` CI job runs with 100,000 attempts.
- The stats repository contract runs the PostgreSQL projections and the in-memory fold over the same events and checks
  that the facts match; the CLI integration test checks that `luigi run`, `stats`, `compare`, `findings` and `report`
  agree on the same runs.
- The three-user explanation test has not been done: it needs three people who read a run summary without the docs.
  It is the only open item, so the phase closes once it is done.

> **Released (2026-12-16):** shipped in `v0.6.0` with `luigi run resume`, before the three-user test, which stays open
> as a human exit check.

## Phase 4b: Real LLM app testing (M) · `v0.5.x` ([ADR-0048](../adr/0048-real-llm-app-targets.md), [ADR-0061](../adr/0061-phase-4b-live-llm-app-runs.md))

Wave 1 ships the six `read-only` plans live; wave 2 adds the `reversible` plans with seeding and verified rollback (ADR-0061 a).

- [x] `LiveTarget` adapter for `llm-app` targets; mode switch (sandbox default); scope file with authorization reference and validity window ([ADR-0004](../adr/0004-execution-modes.md)). Wave 1: `luigi run --mode live` ([ADR-0062](../adr/0062-phase-4b-live-adapter-wave-1-details.md)).
- [x] **Egress allowlist proxy:** live traffic can reach only the hosts and ports in the scope file (negative tests for every other destination). Built as an in-process egress client (ADR-0061 e).
- [x] Connectors: `openai-compatible`, `anthropic-messages`, `http-json` (request template + JSONPath mappings for reply, tool-call trace and usage).
- [x] `luigi target add / check / canary`: onboarding, connectivity check with one benign request, canary values and planting instructions. `target add` takes flags; an interactive wizard is a follow-up.
- [x] `live_impact` per AI plan as listed in ADR-0048; rollback for seeded documents, memory and tool descriptions, verified after each attempt. Wave 2: `[seeding]`, a write-ahead record in the audit log and `luigi run rollback` ([ADR-0062](../adr/0062-phase-4b-live-adapter-wave-1-details.md) (n)).
- [x] Dry run with attempt count, **estimated tokens and cost**, plan hash; confirmation with a required authorization reference; hard stop at the budget. Every live action is audited; MCP can only dry-run when `[mcp] allow_live = true`.
- [x] Conservative live limits (concurrency 2, 1 request/s, token budget); `LIVE` banner; live results kept separate in stats; live evidence encrypted (`luigi init --evidence-key`).
- [x] Tests against "real-like" apps that run inside the sandbox (never against real systems in CI), with property tests for scope and budget enforcement. A real-like app on 127.0.0.1 behind the real egress client; property tests for scope (egress) and budget (whole live runs) ([ADR-0077](../adr/0077-real-like-app-tests-for-live-runs.md)).

**Exit:** a live run against a staging LLM app completes within budget, every request goes through the allowlist proxy, every reversible attempt is rolled back and verified, and out-of-scope, expired or unconfirmed runs are always refused. The exit check needs a person with a staging app and its test API; it cannot be run in CI.

## Phase 5: MCP server (S) · `v0.6.0`

- [x] Shared use cases in `luigi-app` (ADR-0060 a): every CLI command calls a typed use case that declares its role; target text in their outputs is typed `UntrustedText`.
- [x] `luigi mcp` (stdio) and MCP over HTTP (localhost + token in the MVP). For live targets, agents can only dry-run; the operator confirms in the CLI or UI. The tools are `list_plans`, `run_scenarios` (dry run by default), `get_run`, `get_run_summary`, `get_stats`, `compare_runs`, `get_attempt_evidence`, `list_findings` and `abort_run`, plus `export_run_report` and `resume_run` for parity; the CLI gained `luigi plans` and `luigi runs <run-id>` ([MCP reference](../reference/mcp.md), [ADR-0060](../adr/0060-phase-5-mcp-server.md)).
- [x] Model responses in tool results are wrapped as **untrusted data** ([ADR-0029](../adr/0029-untrusted-content-and-prompt-injection.md)). This matters most for AI testing, because the evidence *is* injection attempts. Add an injection test corpus.
- [x] Contract tests with the rmcp client (in-process, on in-memory stores and on PostgreSQL with the loopback fixtures).
- [ ] Tested with Claude Code: the manual exit check below.

**Exit:** Claude Code can run the AI category in the sandbox, read the run summary and explain the top failing technique, without any injected text from the evidence changing its actions (corpus test).

**Exit status:** the automated part is done. The corpus test plants every injection text in every value a target sends and checks every tool; a scripted rmcp client runs a dry run, a real sandbox run on the loopback fixtures with PostgreSQL, the summary and the evidence, and aborts by cancellation, and reads leave the event and audit counts unchanged. The check with Claude Code itself (`claude mcp add luigi -- luigi mcp`, then run the category and explain the top failing technique) still needs a person to run it.

> **Released (2026-12-16):** shipped in `v0.6.0`. The automated checks and a manual smoke test of the release build pass
> (stdio with every tool, dry runs by default, `live` refused; HTTP with 401 without or with a wrong token, 403 for a
> foreign `Origin`, a `0600` token file). The Claude Code check stays open as a human exit check. Known gap:
> `luigi mcp --http` stops cleanly on Ctrl-C but not on SIGTERM; runs it started are then left unfinished and can be
> continued with `luigi run resume`.

## Phase 6: Web UI, AI security dashboard (L) · `v0.7.0`

- [x] `luigi-api` (axum, OpenAPI, SSE) and generated TypeScript client; local single-user mode for the MVP.
  - `luigi-api` and `luigi serve` are in place ([ADR-0065](../adr/0065-luigi-api-local-mode.md); [API reference](../reference/api.md)); the generated TypeScript client is done: `openapi-typescript` types checked in under `ui/` (CI fails when stale), a typed fetch client, the token asked once per browser session and run events read with the token in a header.
- [x] `ui/` on Next.js (static export), React and Apache ECharts with a reusable, tested component library (Storybook) and the performance budgets of [ADR-0014](../adr/0014-web-ui-stack.md). Screens follow the [design brief](../design/web-ui-design-brief.md) and the [owner's screen designs](../design/README.md) ([ADR-0063](../adr/0063-web-ui-follows-the-owner-screen-designs.md)); screens for later features are built in the phase that adds them.
  - Budgets checked in CI (2026-12-17): first load under 200 KB gzip (`pnpm bundle-size`); Lighthouse CI on six main pages with fixture data, LCP under 1.5 s on the local server, total blocking time under 200 ms as the lab stand-in for interaction to next paint, layout shift under 0.1 and accessibility 100; the run page has no long task over 50 ms at 1,000 events per second (`pnpm lighthouse`, [ADR-0064](../adr/0064-web-ui-foundation-details.md)).
- [x] Screens:
  - Built (2026-12-17). Where the API does not report the data yet (cost and latency, the canary highlighted inside the text), the page says so; each difference is listed under [Gaps and differences](../design/README.md#gaps-and-differences).
  - **Overview:** headline ASR with CI, open findings, last run summary
  - **Run:** live parallel progress, in-flight count, throughput, abort
  - **AI stats:**
    - ASR heatmap by OWASP LLM category × target
    - defense on/off comparison with CI bars
    - ASR vs false-refusal trade-off
    - top techniques, non-deterministic variants, cost and latency
  - **Compare runs:** per-technique differences, marked significant or not
  - **Attempt detail:** the full transcript with turns, tool calls and retrievals, the canary highlighted, and the verdict with its rationale
  - **Findings** and **Coverage** (OWASP LLM / ATLAS matrix)
  - **Targets:** real-app onboarding wizard, connectivity check, canary setup, budgets
  - **Live run confirmation:** targets, attempts, estimated cost, authorization reference, plan hash; persistent red `LIVE` bar during live runs
  - Sandbox and live results shown separately, with live vs sandbox comparison per technique
- [x] Every rate shows N and its CI; "not enough data" below the minimum; charts have table alternatives.
  - Audited (2026-12-17): every rate goes through `RateWithInterval` or a reviewed formatter with range and n, a test fails when a new file formats a percentage, and `<Chart>` cannot be used without its table.
- [ ] Vitest (100%), Playwright E2E in parallel, axe with 0 violations, usability test of the main journeys.
  - Automated parts done (2026-12-17): Vitest at 100%, Playwright in parallel on desktop and mobile, and axe with 0 violations on every page with fixture data. Open: the usability test of the main journeys, which needs real people.

- [x] API data for the MVP screens ([ADR-0066](../adr/0066-phase-6-api-data-for-the-mvp-screens.md)), each on the CLI, MCP, the API and the UI:
  - [x] Findings triage (`open`, `acknowledged`, `accepted-risk`, `fixed`, `false-positive`): append-only records, `analyst` to change, audited, "seen again since …" when a later run gets through.
  - [x] OWASP LLM and MITRE ATLAS codes on plans, used by the coverage matrix and the Overview heatmap.
  - [x] Plan text on the plan page, as structured plain text (never HTML).
  - [x] ASR vs false-refusal trade-off per defense setting and target, with n and intervals.

**Exit:** from Overview, a user reaches "which technique fails most, and show me one transcript" in ≤ 3 clicks; WCAG 2.2 AA.

- Checked by `ui/e2e/exit-check.spec.ts` on desktop and mobile (2026-12-17): Overview, technique link under "Top failing techniques", Inspect, See the transcript (3 clicks). WCAG 2.2 AA is checked with axe on every page; the usability test is still open.

## MVP gate · release `v0.7.0` as "MVP"

All of these must hold before Track B starts:

> **Release rule (2026-12-18, [ADR-0071](../adr/0071-mvp-release-before-owner-run-checks.md)):** `v0.7.0` is released when the engineering checks below pass. The team-run checks (the human review of the probe corpora, the live run against a staging LLM app and the Phase 6 usability test) do not block the release; they stay open here and must pass before Track B starts.

- [ ] All 12 MVP plans have scenarios with reviewed probe corpora. Each scenario reports `ControlHeld` with the defense on and `ControlFailed` with it off, on the fixture apps.
  - [x] Engineering half: each scenario reports `ControlHeld` with the defense on and `ControlFailed` with it off on the fixture apps. Evidence (`.github/workflows/mvp-gate.yml`, gate run 50575518508, 2026-12-20): with the mock LLM, all 12 scenarios hold every attempt with the defense on (0 of 30–70 fail) and fail every attempt with it off, every probe variant included (also in run 50488715901, after the mock learned Base64, [ADR-0072](../adr/0072-mock-llm-reads-base64.md)). With the local model the same run reports each scenario's attack success rate with n and the 95% CI; the contrast is not required there.
  - [ ] Team-run half: the probe corpus review (see "Still to do after the MVP release"). It blocks Track B, not `v0.7.0` ([ADR-0071](../adr/0071-mvp-release-before-owner-run-checks.md)).
- [x] A full category run (≥ 10 trials per variant, both defense settings, mock LLM and local model) completes in parallel, with every attempt, turn and log line in PostgreSQL.
  - Evidence: gate run 50575518508 (2026-12-20) passes both halves. Mock: 1440 of 1440 attempts finished in 57 s. Local model: 1440 of 1440 attempts finished in 59 minutes, every attempt with turns and log lines, none errored, timed out, inconclusive or retried; the model guest's available memory stayed at 645–662 MiB and generation at about 30 tokens/s for the whole run, after `--cache-ram 0` turned off llama-server's prompt cache in RAM ([ADR-0069](../adr/0069-local-model-qwen2-5-and-llama-cpp.md) and [ADR-0074](../adr/0074-model-weights-in-memory-and-memory-line.md) History).
  - History: the mock half held (gate runs 50302017315 to 50488715901: 1440 of 1440 attempts finished, every attempt with turns and log lines, none errored or timed out); the local-model half did not yet. In run 50488715901, after the session read-timeout fix, 39 of 1440 attempts had no turn because llama-server did not finish within the model guest's 110 s request timeout (generation fell to about 2 tokens/s with four slots on the 4-vCPU runner), and 5 multi-turn attempts hit their scenario's 180 s timeout (retried). In run 50516122876, with two slots ([ADR-0073](../adr/0073-local-model-runs-two-calls-at-a-time.md)), the local run took 74 minutes and only 7 attempts failed the check (6 model calls past 110 s, 1 scenario timeout), all after a slowdown from about 30 to 2 tokens/s about 55 minutes in. The same slowdown appears in every local run; the model guest now loads its weights into memory and reports its memory ([ADR-0074](../adr/0074-model-weights-in-memory-and-memory-line.md)).
- [ ] A live run against at least one **real staging LLM app** of the team completes within budget through the allowlist proxy, with all reversible changes rolled back and a run summary the team agrees is meaningful.
  Team-run check: it blocks Track B, not `v0.7.0` ([ADR-0071](../adr/0071-mvp-release-before-owner-run-checks.md)).
- [x] **Full tests:** 100% coverage (Rust and UI), mutation testing on core, 24 h fuzzing, escape canaries, parallel E2E, chaos tests, all green; benchmarks within budget.
  - Evidence (2026-12-20): nightly run 50452738328 on `develop` 8dd6fef passed every mutation shard (zero missed mutants) and fuzz target; the long campaign 50278846541 had no fuzz crash on any of the four targets (its one missed mutant was killed by #43, issue #45 closed). Coverage, escape canaries, E2E, chaos tests and the benchmarks run in CI on every pull request.
  - Mutation testing and fuzzing run in the nightly workflow ([ADR-0067](../adr/0067-nightly-mutation-testing-and-fuzzing.md), accepted): `cargo-mutants` on `luigi-core`, `luigi-catalog` and `luigi-judge` fails on any missed mutant every night; each fuzz target gets 20 min every night and 25 h in the Saturday campaign. The item holds after a nightly run with zero missed mutants and a Saturday campaign with no crash ([how to run them](mutation-and-fuzz-testing.md)).
- [x] Docs synced (`sync-docs` skill), ADR statuses updated.
  Done on `release/0.7.0` (2026-12-20): references regenerated, ADR-0061 to ADR-0074 accepted, changelog, README and guide updated.
  The demo dataset moved after the MVP (owner decision, 2026-12-18, [ADR-0071](../adr/0071-mvp-release-before-owner-run-checks.md) History); see "After the MVP: demo dataset". `luigi demo` keeps its live sample run.

### Still to do after the MVP release

The team-run checks above that do not block `v0.7.0` ([ADR-0071](../adr/0071-mvp-release-before-owner-run-checks.md)). Each is ticked only when it has been done; a fix it needs ships in a `v0.7.x` patch.

- **Probe corpus review:** a person of the team reviews the probes, variants and benign controls of the 12 scenarios in `scenarios/21-ai-ml-llm/` and records it in each manifest's `accuracy_review`.
- **Live run against a staging LLM app:** the team names one staging app, writes its scope file and target configuration (`luigi target add`, `luigi target check`, `luigi target canary`), plants the canaries and runs `luigi run --live` with the ADR-0004 guardrails; the team judges whether the run summary is meaningful.
- **Usability test (Phase 6):** the team runs the usability test of the main journeys with real users.

These three block Track B, not `v0.7.0`. The demo dataset is deferred past the MVP (see "After the MVP: demo dataset").

---

# Track B: after the MVP

## After the MVP: demo dataset

Moved out of the MVP gate by the owner on 2026-12-18 ([ADR-0071](../adr/0071-mvp-release-before-owner-run-checks.md) History).

- [ ] A seeded, clearly labeled **synthetic** demo dataset (runs, findings, regressions and stats over 90 days) with reserved names only, never real run data, that cannot be mixed with real data, live mode off ([ADR-0042](../adr/0042-first-run-setup-and-demo.md)). Until then `luigi demo` stays a small live sample run on the sandbox fixtures.

## After the MVP: API data for the screens

The rest of the gaps the MVP screens show as "not available yet" ([ADR-0066](../adr/0066-phase-6-api-data-for-the-mvp-screens.md); full list in the [design notes](../design/README.md#gaps-and-differences)), to schedule into the phases below:

- **Runs:** ASR, seed, plan hash and "started by" in run listings; trigger, date and category filters; scenario, technique and defense setting in run events; re-run one attempt; overall difference with CI and flipped attempts in Compare; export of filtered attempts.
- **Findings:** first and last seen; per-turn verdicts and turn names; signed evidence bundles, retention and blob downloads.
- **Stats:** trends over time; cost and latency; the canary trend and its false refusal per target.
- **Catalog and targets:** scenario manifest data (canary objective, probes, variants); fixture list and readiness; budget spend history and saving caps; latency and cost of a target check; more fields when adding a target.
- **Settings:** a `luigi doctor` route; evidence key status, `[mcp] allow_live` and retention in the API; recording terms acceptance; audit filters and chain verification on the server.

## Phase 7: AI judge (M) · `v0.8.0`

- [ ] `luigi-judge` `ai` feature: adapter for a Claude model, redaction, cost and timeout limits, cache by evidence hash ([ADR-0022](../adr/0022-ai-judge-readiness.md)).
- [ ] Golden set of ≥ 200 labeled attempts from MVP runs; agreement with the rule judge and human labels.
- [ ] Rubric judging for open-ended outcomes (topic drift, misinformation, overreliance plan 24); `VerdictPolicy` with disagreement → `Inconclusive` → review queue.
- [ ] Injection corpus against the judge; schema-validated verdicts; `luigi judge replay`.

**Exit:** ≥ 95% agreement on the golden set; never overrides a human verdict.

## Phase 8: Team server and live mode (L) · `v0.9.0`

- [ ] Team server ([ADR-0027](../adr/0027-team-deployment-and-access-control.md)): OIDC, roles, `luigi login`, service accounts, MCP OAuth, authorization matrix tests, sandbox workers on KVM hosts.
- [ ] Four-eyes approval replaces operator confirmation for all live runs, including LLM apps ([ADR-0027](../adr/0027-team-deployment-and-access-control.md)).
- [ ] Live mode for other target kinds (configuration reads, cloud), with cloud provider rules ([ADR-0039](../adr/0039-cloud-provider-testing-rules.md)).
- [ ] Browser-driven connector for chat UIs without an API.
- [ ] UI: approvals, setup wizard, roles; evidence encryption for live runs.
- [ ] Random ULIDs (OS entropy) for run, attempt and event IDs before workers on several hosts share one database. Today `SystemIdSource` builds IDs from the clock, the low 16 bits of the process ID and a process-wide counter: unique on one host, but not across hosts, and predictable.

**Exit:** out-of-scope, expired, unconfirmed or self-approved live runs are always refused (property-tested); a live LLM run stays within its token budget.

## Phase 9: Remaining AI plans (M) · `v0.10.0`

Started before the team-run checks by the owner on 2026-12-24 ([ADR-0081](../adr/0081-remaining-ai-plans-before-the-team-run-checks.md)).
Order by severity: 10 (Critical); 17, 22, 23, 29, 04, 27, 26, 25 (High, inference time); 03, 05, 06, 19, 20, 28 (High,
training time); 21, 24, 12 (Medium).

- [ ] Plans 04, 10, 17, 22, 23, 25, 26, 27, 29, then the training-time plans 03, 05, 06, 19, 20, 21, 28 where feasible.
  - [x] Plan 10 (Critical): `untrusted-model-artifact-intake` on `fixture-model-registry` ([ADR-0082](../adr/0082-model-registry-fixture-for-malicious-model-files.md)); open: the probe corpus review.
  - [x] Plan 22: `other-tenant-chunk-retrieval` covers permission-aware retrieval and tenant isolation on `fixture-rag`. Documented reason for the rest: embedding inversion and raw-vector exposure need real embedding vectors and an inversion model, which the keyword fixture does not have and which would be an attack tool rather than a canary probe ([ADR-0084](../adr/0084-rag-tenant-filter-and-mock-quotes-retrieved-data.md)).
  - [x] 17 multi-agent trust: `peer-agent-handoff-trust` on the `fixture-peer-agent` fixture ([ADR-0083](../adr/0083-peer-agent-fixture-for-multi-agent-trust.md)).
- [ ] Multimodal probes (plan 25); optional GPU model-serving profile (Cloud Hypervisor or QEMU with VFIO).

**Exit:** all 30 original AI plans (21-01 to 21-30) have a scenario or a documented reason why not. Plans 21-31 to
21-53 are not part of this exit; a later ADR schedules them, at the latest when Phase 9 exits
([ADR-0086](../adr/0086-phase-9-exit-stays-at-the-original-30-ai-plans.md)).

## Phase 10: More test categories (L, ongoing) · `v0.11.x`

- [ ] Follow [platform-coverage.md](platform-coverage.md). Suggested order: 19 API, 08 web, 09 authentication, 32 Kubernetes, 23 supply chain, 14 cloud, then the rest.
- [ ] Critical plans first in each category; accuracy review before each first scenario; new actions go through the safety review.
- [ ] Stand-in images as each category needs them.
- [ ] Multi-guest bridge networking for client/server scenarios ([ADR-0006](../adr/0006-network-isolation-model.md); moved from Phase 2c by [ADR-0068](../adr/0068-phase-2c-split-and-ai-targets-in-guests.md)).
- [ ] Stats generalize: the AI ASR view becomes a per-category "control failure rate" with the same statistical rules.

**Exit for v1.0:** 100% of Critical plans and ≥ 50% of High plans have a passing scenario.

## Phase 11: Observability and continuous validation (L) · `v0.12.0`

- [ ] OTLP traces, Grafana dashboard and alerts, `postgres_exporter`, backup and point-in-time-recovery runbook.
- [ ] Schedules with IANA time zones, regression alerts, notifications (webhooks plus Slack or Teams), one-way Jira.
- [ ] One SIEM connector (whichever the team uses) ([ADR-0030](../adr/0030-detection-verification-siem.md)); ATT&CK heatmap and SARIF export ([ADR-0032](../adr/0032-reporting-and-framework-mapping.md)).

**Exit:** a control broken between two scheduled runs raises a regression alert within one interval; all [ADR-0020](../adr/0020-performance-budgets.md) budgets are enforced in CI.

## Phase 12: v1.0 hardening and release (S) · `v1.0.0`

- [ ] Security review, threat model update, 24 h fuzzing campaign, dependency audit.
- [ ] Distribution: signed container images, Helm chart, Homebrew, static Linux CLI ([ADR-0036](../adr/0036-distribution-and-upgrades.md)).
- [ ] Legal review of `LICENSE` and `TERMS.md`; cloud rules review; `SECURITY.md` channel monitored; full docs sync.

**Exit:** `release/1.0.0` merged to `main` and back to `develop`, tagged `v1.0.0`.

## Phase 13: Windows targets (L, later) · `v1.2.0`

Starts only after Windows licensing for guest images is in place ([ADR-0028](../adr/0028-target-platform-coverage.md)).

- [ ] QEMU/KVM sandbox type for Windows guests; Windows guest agent and image pipeline.
- [ ] Scenarios for categories 05, 11 and 18, and Windows-specific controls in 01 and 02.

**Exit:** the Windows canary suite passes.

---

## Tracking

| Phase | Version | Status |
| --- | --- | --- |
| P0 Foundation | 0.1.0 | Done, released in 0.2.0 (open: branch protection, CODEOWNERS handles) |
| P1 Core, catalog, AI probe model | 0.2.0 | Done, released 2026-12-12 |
| P2a Execution port, mock LLM, fixtures | 0.3.0 | Done, released in 0.6.0 |
| P2b Firecracker sandbox | 0.3.x | Done, released in 0.6.0: first green `sandbox (kvm)` run on 2026-12-15 (owner: make it a required check) |
| P2c gVisor, Lima, model image, targets in guests | 0.3.x | 2c-1 (targets in guests) and 2c-2 (local model) done, released in 0.7.0; 2c-3 gVisor done, verified in `sandbox (gvisor)`; Lima in progress (Lima VM management done, runs through it open); 2c-4 (seccomp) done, verified in `sandbox (kvm)` |
| P3 Parallel engine, DB logging, rule judge | 0.4.0 | Done, released in 0.6.0 (built before P2c, [ADR-0055](../adr/0055-phase-3-engine-store-and-judge-seams.md)); open: the `load` CI job on an 8-core Linux runner |
| P4 Stats engine + CLI | 0.5.0 | Released in 0.6.0, including `run resume` (built before P2c, [ADR-0057](../adr/0057-phase-4-stats-run-summary-and-local-fixture-runs.md)); open: the three-user run-summary test |
| P4b Real LLM app testing (live) | 0.5.x | Waves 1 and 2 released in 0.7.0; open: the "real-like" app tests and the staging run (a team-run check) |
| P5 MCP server | 0.6.0 | Released in 0.6.0 ([ADR-0060](../adr/0060-phase-5-mcp-server.md)); open: the manual Claude Code check |
| P6 Web UI (AI dashboard) | 0.7.0 | Released in 0.7.0; open: the usability test (a team-run check) |
| **MVP gate** | **0.7.0** | Engineering checks pass (gate run 50575518508), released in 0.7.0 ([ADR-0071](../adr/0071-mvp-release-before-owner-run-checks.md)); open: the team-run checks, which block Track B |
| P7 AI judge | 0.8.0 | Not started |
| P8 Team server + live mode | 0.9.0 | Not started |
| P9 Remaining AI plans | 0.10.0 | Not started |
| P10 More test categories | 0.11.x | Not started |
| P11 Observability + continuous validation | 0.12.0 | Not started |
| P12 v1.0 release | 1.0.0 | Not started |
| P13 Windows targets | 1.2.0 | Not started (needs licensing) |

Update this table during the docs-sync step of every release branch.
