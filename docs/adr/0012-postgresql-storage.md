# ADR-0012: Storage: PostgreSQL with an append-only event log

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner (the choice of PostgreSQL and the details below are an engineering proposal inside this decision)

## Context

Luigi needs reliable history, stats over many attempts and re-judging of old evidence. The owner wants a real database
server, not an embedded one. A server database also fits with live mode ([ADR-0004](0004-execution-modes.md)), several users and the UI,
the MCP server and scheduled runs all writing at the same time.

## Decision

### Engine

- **PostgreSQL**, version 17 or newer, is the only supported database.
- The Rust driver is `sqlx` (PostgreSQL feature) with compile-time checked queries. The `.sqlx/` offline query data is committed so builds do not need a live database.
- Migrations are in `crates/luigi-store/migrations/`. `luigi db migrate` applies them. Migrations only move forward, and every migration is tested on an empty database and on a copy of the previous schema with data.

### Data model

- An append-only `events` table is the source of truth. `runs`, `attempts`, `verdicts`, `findings` and the stats tables are projections that can be rebuilt (`luigi db rebuild-projections`).
- `events` and `attempts` are range-partitioned by month, with BRIN indexes on time and B-tree indexes for every stats filter (`execution_mode`, `category`, `severity`, `outcome`).
- Stats use materialized views refreshed incrementally after each run, so dashboard queries do not scan raw attempts.
- Append-only is enforced in the database: the application role has no `UPDATE`/`DELETE` on `events` and `audit_log`, and a trigger rejects changes. The audit log hash chain from [ADR-0021](0021-observability.md) is stored here.
### Log everything in the database (owner decision)

- **Everything about a run is stored in PostgreSQL:** runs, attempts, every conversation turn (role, content, tokens in and out, time to first token, total latency), sampling parameters, tool calls, retrieved documents, guardrail decisions, step logs from the orchestrator and guest agent, verdicts with rationale, and cost.
- Structured fields are real columns, indexed for stats. Transcripts and other evidence are `jsonb`, and binary evidence is `bytea`, using `lz4` column compression. Evidence is content-hashed (BLAKE3) for deduplication. The size cap is 16 MiB per item; anything larger is truncated with a marker and its full hash is recorded.
- `attempt_logs` holds every step log line for an attempt. General server logs still go to the log pipeline ([ADR-0021](0021-observability.md)).
- Evidence tables are partitioned by month like `attempts`, and retention ([ADR-0033](0033-evidence-data-protection.md)) drops old partitions.
- There is no external blob store in the MVP. If database size ever becomes a problem, an optional `BlobStorePort` offload can be added later behind the same repository interface.

### Connections and security

- Connection settings come from `LUIGI_DATABASE_URL` or the config file. The password comes from the OS keychain or the environment and is never logged (`secrecy`).
- There are three roles: `luigi_migrator` (DDL, used only by `luigi db migrate`), `luigi_app` (DML without update or delete on append-only tables), and `luigi_readonly` (stats, dashboards, MCP read tools).
- SCRAM-SHA-256 authentication. TLS is required (`sslmode=verify-full`) for any host that is not localhost.
- `sqlx` pool with explicit sizes, `statement_timeout` and `idle_in_transaction_session_timeout` set per role.

### Local development and CI

- `compose.yaml` starts PostgreSQL (and MinIO, optionally) for development. `luigi doctor` checks the database version, the roles, the migration level and TLS.
- Integration and repository contract tests run against a real PostgreSQL through `testcontainers`, so tests use the real database, not a mock. Each test gets its own schema or database, so tests can run in parallel.
- An in-memory fake of `RepositoryPort` stays in `luigi-test-support` for fast unit tests of the domain core.
- CI runs PostgreSQL as a service container.

### Operations

- Backups: documented `pg_dump` for single users, and WAL archiving with point-in-time recovery for team setups.
- Monitoring: `postgres_exporter` metrics, and `pg_stat_statements` for slow-query review, added to the sample Grafana dashboard.
- Retention: old partitions are detached and dropped by policy, while findings and audit records are kept.

### Stats engine and time

- All stats queries go through a `StatsRepository` port, so the stats engine can change without touching the rest of the code.
- **Upgrade trigger:** if the stats budget ([ADR-0020](0020-performance-budgets.md)) fails, or the data grows past about 50 million attempts, enable the **TimescaleDB** extension on the same database. The monthly partitions map onto hypertables, and continuous aggregates replace the materialized views. ClickHouse is considered only if Luigi becomes a shared service for many teams.
- All timestamps are `timestamptz` in UTC ([ADR-0043](0043-time-zones.md)). Evidence encryption and retention follow [ADR-0033](0033-evidence-data-protection.md).

## Alternatives considered

- **SQLite.** Simple, with nothing to install, but it has a single writer, weaker analytics, and no roles or network access. The owner rejected it.
- **MySQL/MariaDB.** Viable, but weaker for partitioned analytics, JSONB and materialized views, and `sqlx` support is less complete.
- **A time-series database (e.g. TimescaleDB as the only store).** Good for metrics, but it adds an extension dependency. It can be added later on top of PostgreSQL if stats volume needs it.
- **Supporting several databases.** Doubles the testing effort for no current need.

## Consequences

- Users must run a PostgreSQL server. `compose.yaml` and `luigi doctor` keep setup to one command, but Luigi is no longer a zero-dependency single binary.
- Concurrent writers, roles, partitioning and proper analytics come out of the box. The same deployment works for one person or a team.
- Tests need Docker (testcontainers) locally and in CI.
- Phase 0 adds `compose.yaml` and a CI database service. Phase 3 builds the PostgreSQL store. Phase 3 also logs everything per attempt; Phase 11 adds database monitoring.

## History

- 2026-12-11: Evidence is now stored in PostgreSQL instead of an external blob store (owner decision: log everything in the database).
- 2026-12-11: Added the `StatsRepository` port, the TimescaleDB upgrade trigger, UTC timestamps and the link to evidence protection.
- 2026-12-11: Changed from embedded SQLite to PostgreSQL (owner decision: a real database server).
- 2026-12-11: Created.
