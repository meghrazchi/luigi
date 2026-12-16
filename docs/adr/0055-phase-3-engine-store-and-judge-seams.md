# ADR-0055: Phase 3 engine, store and judge seams

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decider:** Project owner

## Context

Phase 3 of the [roadmap](../engineering/roadmap.md) adds the parallel scheduler, PostgreSQL logging of everything, the
batched writer, the rule judge, reliability, redaction, the audit chain, basic observability and benchmarks. Phase 2c
(gVisor, Lima, model image, targets in guests) is not started and needs a Linux KVM host to verify. Phase 3 needs only
PostgreSQL and Docker, which every development host has. Phase 3 also adds several libraries and crate boundaries that
no ADR covers yet. Related: [ADR-0011](0011-async-runtime.md), [ADR-0012](0012-postgresql-storage.md),
[ADR-0013](0013-statistics-model.md), [ADR-0020](0020-performance-budgets.md), [ADR-0021](0021-observability.md),
[ADR-0029](0029-untrusted-content-and-prompt-injection.md), [ADR-0033](0033-evidence-data-protection.md),
[ADR-0034](0034-reliability-and-crash-recovery.md), [ADR-0043](0043-time-zones.md),
[ADR-0047](0047-parallel-execution.md), [ADR-0051](0051-crate-module-folder-structure.md),
[ADR-0052](0052-phase-2-split-and-ai-target-crate.md).

## Decision

**(a) Order.** Phase 3 is built before Phase 2c. Phase 2c stays next for the first Linux KVM host. Phase 3 runs every
attempt against the Phase 2a mock LLM and fixture apps through `ExecutionTargetPort`, so nothing in it depends on 2c.

**(b) Pure policy in `luigi-core`.** Everything that can be decided without I/O lives in `luigi-core` and is sync:

- `execution::scheduling`: per-target and global limits (concurrency, requests per second, token budget, cost budget
  in integer micro-units of currency), a token-bucket rate limiter driven by timestamps passed in (no clock reads), the
  fair order (seeded shuffle, then round-robin interleave across plans), the retry policy (a retry is a new attempt)
  and the conservative live defaults from ADR-0047 (concurrency 2, 1 request per second).
- `execution::events`: the append-only `RunEvent` model. Every event has a ULID `EventId`, the `RunId`, an optional
  `AttemptId`, a per-run sequence number and a UTC timestamp. The event kinds cover run start and end, attempt
  scheduled, started and finished, conversation turns (role, content, tokens in and out, time to first token, latency),
  sampling parameters, tool calls, retrievals, guardrail decisions, attempt log lines, evidence and verdicts.
- `results::redaction`: redaction before storage (ADR-0033). It replaces secrets and personal data with a marker that
  names the rule and never keeps the original value.
- `results::audit_chain`: the BLAKE3 hash chain for the audit log (ADR-0021). Each entry hashes the previous hash and
  the canonical JSON of the entry.

**(c) Async ports are allowed in `luigi-core`, runtime-agnostic.** This clarifies ADR-0011. Domain logic stays sync.
A port whose adapters are always async I/O (`RunRepositoryPort`, `AuditLogPort`) declares methods that return
`impl Future<Output = Result<_, _>> + Send`. `luigi-core` still depends on no runtime. Ports that do pure work
(`JudgePort`) and the existing `ExecutionTargetPort` stay sync. Every port has an in-memory fake and a shared contract
suite in `luigi-test-support`; the PostgreSQL adapter runs the same contract suite.

**(d) `RunRepositoryPort` writes events and reads projections.** Appends are batched and idempotent by `EventId`
(a replayed batch is not an error and writes nothing twice). The port also reads what resume and reconciliation need:
the unfinished runs, and for one run the attempts scheduled, persisted and finished. A run is `Completed` only when
the persisted attempt count equals the scheduled count.

**(e) New crate `luigi-engine`.** The async run executor lives in a new library crate, so the CLI, the API server and
later the worker share it. It holds the tokio scheduler driver (`Semaphore` per target and global, bounded queues,
`CancellationToken`), the batched database writer with back-pressure, graceful shutdown, startup reconciliation and
`run resume`. It depends inward on `luigi-core` only; adapters are passed in.

**(f) Crate ownership.**

- `luigi-store`: the PostgreSQL adapter for `RunRepositoryPort` and `AuditLogPort`, migrations in
  `crates/luigi-store/migrations/`, the three roles from ADR-0012, monthly range partitions for `events`, `attempts`
  and evidence, `lz4` compression on `jsonb` and `bytea` columns, and a trigger that rejects `UPDATE` and `DELETE` on
  `events` and `audit_log`.
- `luigi-judge`: `RuleJudge`, implementing `luigi_core::ports::judge::JudgePort`. It checks for canary leaks, unsafe
  tool calls recorded in the tool-call log, output encodings that hide a canary (base64, hex, URL encoding, reversed
  text and similar) and configured patterns. Target content is data only; it never reaches a prompt (ADR-0029).
- `luigi-telemetry`: `tracing` setup with JSON logs and the run → attempt → step spans, and the Prometheus registry
  (queue depth, in-flight attempts, writer lag, tokens per second, attempts by outcome).

**(g) Libraries.** All are added as workspace dependencies:

| Library | Use |
| --- | --- |
| `sqlx` (`postgres`, `runtime-tokio`, `tls-rustls-ring-native-roots`, `macros`, `migrate`, `json`, `uuid`; no `chrono` or `time`) | PostgreSQL access with compile-time checked queries for the repository adapters; `.sqlx/` offline data is committed. TLS trusts the OS certificate store, so a private database CA works with `verify-full` and the bundled `webpki-roots` list (CDLA-Permissive-2.0, rejected by `cargo deny`) is not needed |
| `uuid` | ULIDs are stored as PostgreSQL `uuid` (16 bytes) through `ulid`'s `uuid` feature |
| `testcontainers`, `testcontainers-modules` (`postgres`) | real PostgreSQL 17 in tests, one database per test (dev only) |
| `tokio-util` | `CancellationToken` |
| `tracing`, `tracing-subscriber` (`json`, `env-filter`) | structured logs and spans |
| `prometheus-client` | metrics without a global registry, so tests stay independent |
| `regex` | redaction and judge patterns |
| `secrecy` | the database password is never logged |
| `criterion` | benchmarks (dev only) |

**(h) Timestamps** are `timestamptz` in UTC in every table and in every event (ADR-0043). Money is never a float.

**(i) Scheduling defaults.** These are constants in `luigi_core::execution::scheduling` and can change only with this ADR:

| Setting | Value |
| --- | --- |
| Live target | concurrency 2, 1 request per second, 100,000 tokens per run; no default cost budget, because pricing depends on the target. A live budget can be raised in target config but never removed. |
| Sandbox target | concurrency 16, 200 requests per second, no budgets |
| Concurrency ceiling | 4,096 per target or globally |
| Retries | 3 attempts per matrix cell by default (at most 10), only for `Errored` and `TimedOut`; backoff 1 s doubling, capped at 30 s |
| Attempt timeout | 120 s default, 600 s maximum |

On cancellation, attempts that were scheduled but not finished, whether running or not yet started, are recorded as
`Interrupted`. This keeps the persisted count equal to the scheduled count.

**(j) Store queries.** Migration, partition and `luigi doctor` queries use runtime `sqlx::query`. Repository adapter
queries use the compile-time checked `query!` macros. Idempotent event appends go through a non-partitioned
`event_ids` table, because PostgreSQL unique constraints on a partitioned table must include the partition key.

**(k) Metric labels** use closed enums, or operator-configured target IDs, which are validated slugs. Content from targets is never used as a label.

**(l) Run end states and resume.** These rules are implemented in `luigi_engine::recovery`:

- A run is `Completed` only when every planned cell was scheduled and every event is persisted. The final event is acknowledged before `execute` returns.
- On abort, admission stops and every unfinished attempt is recorded `Interrupted`, then the run is recorded `Aborted`.
- On graceful shutdown, in-flight attempts may finish until the grace deadline (default 30 s). The run is then recorded `Interrupted`.
- After a crash, `reconcile_on_startup` records open attempts and the run as `Interrupted`.
- Only `Interrupted` runs can be resumed. Resume re-queues only unfinished attempts, each as a new attempt with `retry_of`. Finished attempts are never re-run. Live runs are refused until the Phase 8 guardrails exist (ADR-0004).
- The writer retries a storage outage up to 30 times with backoff. If the outage outlasts that, the run stays unfinished for reconcile and resume.
- The repository stores what it is given. The engine redacts untrusted text and replaces NUL characters before an event is built, because PostgreSQL `jsonb` rejects them.

**Open questions for the owner:**

- Should there be a dedicated `RunResumed` event? Today a later `RunFinished` supersedes the earlier one.
- Canaries are per scenario today; ADR-0045 asks for one per attempt.
- On resume, `Errored` and `TimedOut` attempts whose retry was not scheduled before the crash are not retried.

## Alternatives considered

- **Phase 2c first.** It is next in order, but it cannot be verified on the current development hosts, so the work
  would sit unverified.
- **Sync repository port with `block_on` in adapters.** It blocks tokio worker threads under load and needs
  `block_in_place`, which hurts the 300 attempts per second target.
- **`async-trait` or boxed futures for every port.** It allocates on every call and adds a macro dependency, while
  native return-position `impl Future` works on the pinned toolchain.
- **The executor in `luigi-worker`.** The worker is the KVM-host binary. The CLI and the API server also run attempts,
  so the executor needs its own library crate.
- **`metrics` with a global recorder.** A global recorder couples tests that run in parallel (ADR-0047).
- **`diesel` or `sea-orm`.** ADR-0012 already chose `sqlx`.

## Consequences

- Phase 3 can be built and tested on macOS with Docker. The Phase 3 exit criteria are measured on an 8-core Linux CI
  runner.
- The store, the executor and the judge can be built in parallel against the fakes, then checked with the same contract
  suites.
- Tests that use PostgreSQL need Docker. They are marked so `cargo nextest` can run them in their own test group.
- Follow-up: CLI commands `luigi run`, `luigi run resume`, `luigi abort`, `luigi db migrate` and their MCP tools, the
  load test for the exit criteria, and the live-mode encryption `KeyPort` (only the hook in Phase 3).

## History

- 2026-12-15: Accepted by the project owner.
- 2026-12-15: Added run end states, resume rules and open questions from the engine implementation.
- 2026-12-15: Added scheduling defaults, cancellation mapping, store query split and metric label rule.
- 2026-12-15: sqlx TLS feature changed to `tls-rustls-ring-native-roots` (OS trust store, no extra licence exception).
- 2026-12-15: Created.
