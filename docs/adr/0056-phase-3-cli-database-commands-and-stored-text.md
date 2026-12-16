# ADR-0056: Phase 3 CLI database commands, role declarations and stored target text

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decider:** Project owner

## Context

Phase 3 ([ADR-0055](0055-phase-3-engine-store-and-judge-seams.md)) left four follow-ups for its exit: a way to migrate
the database from the CLI, the database part of `luigi doctor`, the load and chaos tests of the exit criteria, and a
role on every command ([ADR-0027](0027-team-deployment-and-access-control.md)). Building the load test also showed
that PostgreSQL `jsonb` rejects the escape `\u0000`, so a target reply with a NUL byte made the event append fail as
`Corrupted` and stopped the run.

## Decision

**(a) `luigi db migrate`.** A CLI command applies the embedded forward-only migrations
([ADR-0035](0035-versioning-and-compatibility.md)) with the database owner's credentials from `LUIGI_DATABASE_URL`
(and `LUIGI_DATABASE_PASSWORD`). It prints the applied versions and the schema level, supports `--format json`, writes
errors to standard error and exits `1` when it could not migrate. It calls `luigi-store` directly, not an application
service in `luigi-core`: schema upkeep is an operator task on the infrastructure, not a use case on runs or results.

**(b) The `database` check of `luigi doctor`.** `doctor` ends with a `database` check that reads the server version (17
or newer), the migration level, the three Luigi roles and the TLS state, with the messages of
[ADR-0053](0053-host-support-messages.md). No configured database is `warn`, not `fail`: the host itself is fine, and a
laptop without a database still exits `0`. Invalid settings, an unreachable server, an unreadable schema and an unready
database are `fail`, with the store's next step as the Fix line. The check is a new `CheckId::Database` in the shared
report, so scripts read it like any other check.

**(c) Role declarations.** Every CLI command declares its least-privileged ADR-0027 role in one exhaustive `match`
(`Command::required_role`), so a new command does not compile without one. A matrix test walks the clap command tree
and checks every command against the table in the [CLI reference](../reference/cli.md). `luigi doctor` needs `viewer`
(it now reads the database); `luigi db migrate` needs `admin`. The team server enforces the roles once the CLI talks to
it; until then the host account and the database credentials limit the local CLI.

**(d) Async runtime in the CLI.** The binary builds one current-thread tokio runtime in `main` and passes it to the
library, so the database work is testable and `main` stays the only untested line.

**(e) NUL characters in stored target text.** Where the engine redacts untrusted text before it becomes an event, it
also replaces every NUL character (U+0000) with U+FFFD, the Unicode replacement character. The judge still sees the
original bytes; only the stored copy changes, and the evidence hash is taken over the stored copy.

**(f) MCP parity gap.** Neither command has an MCP tool yet: the MCP server arrives in Phase 5, when `doctor` gets a
read-only tool. `db migrate` stays CLI only for good: changing the schema is not an agent's task.

**(g) Exit-criteria tests and the regression gate.** The load test and the chaos tests live in the `luigi-engine`
test suite and use real PostgreSQL through `testcontainers`. The load test runs 2,000 attempts in the normal suite and
100,000 attempts with a 300 attempts/s floor in a separate CI job (`load`, on schedule and on demand). That floor is
the throughput regression gate; the Criterion benchmark is compiled in CI so it cannot rot, and is run by hand for
writer latency.

## Alternatives considered

- **Strip NUL characters instead of replacing them.** It hides that the target sent something odd; U+FFFD keeps a
  visible trace.
- **Store target text as `bytea` or base64.** It makes every stored transcript unreadable to SQL and the UI for a rare
  case.
- **Fail `doctor` when no database is configured.** It would tell every new user their host is broken before they
  have chosen where results go.
- **Roles as clap attributes or a separate list.** A list can drift from the commands; an exhaustive `match` cannot.
- **A multi-threaded runtime per command.** More threads than a short sequential database call needs.

## Consequences

- A target cannot stop a run with a NUL byte; stored transcripts show U+FFFD where it was.
- `luigi doctor` makes one read-only database session when `LUIGI_DATABASE_URL` is set.
- The CLI reference documents every command with its role, and a test keeps the two in step.
- The full load test needs Docker and about a minute on an 8-core runner, so it is not in the default suite.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-15: Accepted by the project owner.
- 2026-12-15: Created.
