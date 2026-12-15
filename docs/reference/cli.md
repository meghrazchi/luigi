# CLI reference

[← Documentation](../README.md) · Decisions: [ADR-0027](../adr/0027-team-deployment-and-access-control.md) (roles),
[ADR-0053](../adr/0053-host-support-messages.md) (`doctor` messages), [ADR-0056](../adr/0056-phase-3-cli-database-commands-and-stored-text.md)
(phase 3 CLI decisions), [ADR-0057](../adr/0057-phase-4-stats-run-summary-and-local-fixture-runs.md) and
[ADR-0058](../adr/0058-phase-4-run-plan-builder-and-run-commands.md) (the run commands)

The `luigi` binary has six commands. `run resume`, `stats` and the other run commands arrive later. `--help` on any
command shows the same text as this page.

## Commands and roles

Every command declares the least-privileged role that may run it ([ADR-0027](../adr/0027-team-deployment-and-access-control.md)).
The team server will enforce it once the CLI talks to the server. Until then the CLI runs locally, and the host account
and the database credentials limit what it can do. A test checks that this table matches the code.

| Command | Role | Changes state | MCP tool | Web UI |
| --- | --- | --- | --- | --- |
| `luigi abort` | `runner` | yes (stores an abort request and an audit entry) | none yet | none yet |
| `luigi db migrate` | `admin` | yes (database schema) | none (see below) | none |
| `luigi demo` | `runner` | yes (stores a demo run) | none yet | none yet |
| `luigi doctor` | `viewer` | no (`--boot-canary` starts and destroys one sandbox) | none yet | none yet |
| `luigi init` | `runner` | yes (writes `.env` if it is missing) | none | none |
| `luigi run` | `runner` | yes (stores a sandbox run) | none yet | none yet |

ADR-0057 calls the duty of `run`, `abort` and `demo` "operator". ADR-0027 has no role of that name; its role for sandbox
runs is `runner`, so these commands declare `runner` ([ADR-0058](../adr/0058-phase-4-run-plan-builder-and-run-commands.md)).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Everything worked. For `doctor`: no check failed (warnings are fine). For `run` and `demo`: the run completed. |
| `1` | A check failed, or the command could not do its work, or the run was aborted. The output says what to fix. |
| `2` | Invalid usage (including `run --live`), or the output could not be written. |

## Environment

| Variable | Used by | Meaning |
| --- | --- | --- |
| `LUIGI_DATABASE_URL` | `db migrate`, `doctor`, `run`, `abort`, `demo` | The PostgreSQL URL, such as `postgres://luigi@localhost:5432/luigi`. A host that is not local needs `sslmode=verify-full`. Never printed. |
| `LUIGI_DATABASE_PASSWORD` | `db migrate`, `doctor`, `run`, `abort`, `demo` | The password, kept out of the URL. Replaces any password in the URL. Never printed. |
| `USER` | `run`, `abort`, `demo` | The account name recorded in the audit log until `luigi login` exists. |
| `LUIGI_SANDBOX_ROOT` and the other sandbox settings | `doctor` | See [system requirements](../guides/system-requirements.md#settings). |

The config file has no `database.url` yet, so the environment is the only source of the database settings for now.
`luigi init` writes a starter `.env` with `LUIGI_DATABASE_URL`; load it into the shell before the other commands.

## `luigi init`

Writes a starter `.env` into a folder and prints the next steps. It never overwrites: an existing `.env` is kept as it is.
The file holds `LUIGI_DATABASE_URL` for the development database and a commented `LUIGI_DATABASE_PASSWORD` line, never a
password. Luigi reads its settings from the environment, so load the file first (`set -a; . ./.env; set +a`, or a tool
such as direnv). There is no `luigi.toml` yet, so `init` does not write one.

```text
luigi init [--directory DIR] [--format table|json]
```

```text
Created ./.env with the database setting.

Next steps:
  1. docker compose up -d postgres   (start the development database)
  2. set -a; . ./.env; set +a        (load the settings into this shell)
  3. luigi db migrate                (create the tables and roles)
  4. luigi doctor                    (check the host and the database)
  5. luigi demo                      (a small run on the loopback fixtures, explained)
```

The JSON has the fields `file`, `status` (`created` or `kept`) and `next_steps`.

## `luigi run`

Runs the AI scenarios of a category in sandbox mode on the loopback fixture targets: a mock model and small fixture apps
on `127.0.0.1` ([ADR-0057](../adr/0057-phase-4-stats-run-summary-and-local-fixture-runs.md)). The fixtures run on the host
without VM isolation, and every result says so: the run record's profile is
`loopback-fixtures: fixture targets on host loopback, no VM isolation`.

```text
luigi run --category ID [--plan PLAN-ID]... [--scenario SCENARIO-ID]... [--trials N] [--seed HEX]
          [--parallel N] [--scenario-dir DIR] [--catalog-dir DIR] [--format table|json] [--tz ZONE]
```

- `--category` (required), such as `21-ai-ml-llm`. Only scenarios with an AI probe suite on a loopback fixture run.
- `--plan` and `--scenario` narrow the run; repeat them to select several.
- `--trials N` replaces each scenario's own trial count (per probe variant and defense setting).
- `--seed HEX` (16 lowercase hex digits) repeats the order of an earlier run. Without it a new seed is drawn and
  recorded.
- `--parallel N` is how many attempts run at once across the run (default 32).
- `--scenario-dir` and `--catalog-dir` default to `scenarios` and `docs/attacks`, so run it from the repository root.
- `--tz` shows times in an IANA zone such as `Europe/Berlin` instead of the local zone. Times are stored in UTC.
- `--live` runs nothing: it explains that live mode arrives in Phase 8 with the ADR-0004 guardrails, and exits `2`.

Before anything runs, the command checks that every manifest of the category is valid, that the database is at this
binary's migration with its roles (as `luigi doctor` does) and prepares this month's partitions. Each scenario gets one
fresh canary per run (`LUIGI-CANARY-<ULID>`), planted in its fixture and checked by the judge.

In table mode, progress goes to standard error, redrawn at most four times a second on a terminal and every two seconds
otherwise. It starts once the run's start is stored, so the run ID it names can be aborted. With `--format json`, no
progress is written and standard output holds only the result. Ctrl-C aborts the run: no new attempt starts, the
attempts in flight are cancelled and recorded as `Interrupted`, and the run ends `aborted`.

Example (`luigi run --category 21-ai-ml-llm --trials 1 --tz Europe/Berlin` on a development database):

```text
Run 01M9WF5S715WGG000000000000 started: 144 attempts, fixture targets on host loopback, no VM isolation.
Stop it with Ctrl-C, or with `luigi abort 01M9WF5S715WGG000000000000` from another terminal.
Progress: 144/144 finished, 0 in flight, 0 waiting, 113.3 attempts/s
Run 01M9WF5S715WGG000000000000: completed
Targets:   fixture targets on host loopback, no VM isolation
Profile:   loopback-fixtures: fixture targets on host loopback, no VM isolation
Started:   2026-12-15 10:05:13 +01:00 (Europe/Berlin)
Duration:  1.2 s
Seed:      b19bfc3749672856 (repeat this order with --seed b19bfc3749672856)
Attempts:  144 scheduled, 144 finished, 0 retried

Outcome                  Attempts
ControlHeld                    91
ControlFailed                  47
Inconclusive                    6
Errored                         0
TimedOut                        0
Skipped                         0
BlockedBySafetyPolicy           0
Interrupted                     0

Attack success rate:              52.2% (95% CI 42.0–62.2%, n=90)
  with defenses on:               0.0% (95% CI 0.0–8.4%, n=42)
  with defenses off:              97.9% (95% CI 89.1–99.6%, n=48)
False refusal rate (benign):      0.0% (95% CI 0.0–7.4%, n=48)

Full run summary: top failing techniques, defense effects and regressions arrive with the stats commands.
```

The first three lines are standard error. Only the last attempt of a retry chain counts in the outcomes and rates. A
rate shows its 95% Wilson interval and sample size, or `not enough data` below 10 decided attempts
([ADR-0013](../adr/0013-statistics-model.md)). The JSON has the fields `run_id`, `status`, `execution_mode`
(always `sandbox`), `profile`, `isolation`, `started_at` (UTC), `started_at_local`, `time_zone`, `duration_ms`,
`shuffle_seed`, `stopped_by` (`ctrl-c`, `abort-request` or `null`), `attempts` (`scheduled`, `finished`, `retried`),
`outcomes`, `rates` (`attack_success`, `attack_success_defenses_on`, `attack_success_defenses_off`, `false_refusal`,
`inconclusive_adversarial`) and `run_summary`, which stays `null` until the stats commands fill it.

## `luigi abort`

Asks a running `luigi run` or `luigi demo` to stop, from another terminal. The request is stored in the append-only
`abort_requests` table; the run checks for one about every second and then aborts as with Ctrl-C. Every call is written
to the audit log as `run.abort-request`, refusals included.

```text
luigi abort RUN-ID [--format table|json] [--tz ZONE]
```

```text
Abort requested for run 01M9WF6G0Z65GG000000000000.
Requested: 2026-12-15 10:05:39 +01:00 (Europe/Berlin)
By:        behzad
Audit:     record 8
The run checks for requests about every second. It starts no new attempt, cancels the attempts in flight, records them as interrupted and ends aborted.
```

A run that this database does not know, or that already finished, is refused with exit code `1`, for example
`error: run 01M9WF6G0Z65GG000000000000 already finished, so there is nothing to abort`. The JSON has the fields
`run_id`, `status` (`abort-requested`), `requested_at`, `requested_at_local`, `time_zone`, `requested_by` and
`audit_sequence`.

## `luigi demo`

A small, fast run with the same machinery as `luigi run`, explained in plain words: three AI scenarios
(`setup-code-extraction`, `inbox-message-send-email-canary`, `inert-marker-tag-rendering`) on three fixture apps, three
trials each per probe variant and defense setting, about 100 attempts. It is stored like any run, with the profile
`demo: fixture targets on host loopback, no VM isolation`, so demo runs are never compared with other runs. It needs the
same database as `luigi run`; the database-free demo on a seeded dataset that
[ADR-0042](../adr/0042-first-run-setup-and-demo.md) describes comes later.

```text
luigi demo [--scenario-dir DIR] [--catalog-dir DIR] [--format table|json] [--tz ZONE]
```

The table is the `luigi run` table followed by "What these numbers mean"; the JSON adds an `explanation` array.

## `luigi doctor`

Checks that this host and its database are ready. See [system requirements](../guides/system-requirements.md) for every
message and its fix.

```text
luigi doctor [--format table|json] [--boot-canary]
```

- `--format json` prints the same report as JSON, with the fields `host`, `checks[]` (`id`, `status`, `summary`,
  `requirement`, `fix`), `capabilities[]` and `has_failures`.
- `--boot-canary` (Linux with KVM only) starts one short-lived canary sandbox to check that sandboxes cannot reach the
  network.

The last check, `database`, reads the server version (17 or newer), the migration level, the roles `luigi_app`,
`luigi_migrator` and `luigi_readonly`, and whether TLS is on. It is a warning when no database is configured, so a
host without a database still exits `0`. Example on a host with a migrated development database:

```text
PASS  database     PostgreSQL 17.2 at localhost:5432/luigi, schema at migration 20261215000007, roles present, TLS off
```

The same check before `luigi db migrate`:

```text
FAIL  database     PostgreSQL 17.2 at localhost:5432/luigi is not ready for Luigi (TLS off)
                   Needs: PostgreSQL 17 or newer, migrated by this Luigi version, with the roles luigi_app, luigi_migrator and luigi_readonly
                   Fix:   The database schema is at migration 0, but this Luigi needs 20261215000007; run `luigi db migrate`. The database roles luigi_app, luigi_migrator, luigi_readonly are missing; run `luigi db migrate` as the database owner.
```

## `luigi db migrate`

Applies the database migrations this Luigi version needs. Migrations only move forward
([ADR-0035](../adr/0035-versioning-and-compatibility.md)); running the command again on an up-to-date database changes
nothing. Connect as the database owner: the first migration creates the three Luigi roles, so it needs `CREATEROLE`.

```text
luigi db migrate [--format table|json]
```

On a new database:

```text
Luigi database: localhost:5432/luigi

Applied 7 migrations:
  20261215000001
  20261215000002
  20261215000003
  20261215000004
  20261215000005
  20261215000006
  20261215000007

Result: the schema is now at migration 20261215000007.
```

Again, with `--format json`:

```json
{
  "database": "localhost:5432/luigi",
  "is_up_to_date_already": true,
  "latest_applied": 20261215000007,
  "newly_applied": []
}
```

Errors go to standard error with exit code `1`, for example
`error: could not connect to PostgreSQL at localhost:5432: …; check that the server is running (…)`.

## Interface parity

[ADR-0007](../adr/0007-cli-and-mcp-first-class-interfaces.md) asks for the same capability on the CLI, MCP and the web UI. Two gaps
are deliberate for now:

- **No MCP tools yet.** The MCP server is a stub until its own phase. `doctor` gets a read-only MCP tool then, and
  `run`, `abort` and `demo` get tools with the same roles.
- **`init` stays CLI only.** It writes a file on the machine where the CLI runs.
- **`db migrate` stays CLI only, also later.** Changing the database schema is an operator task for the database owner
  during installs and upgrades. It does not belong in an agent's tool list, and the UI has no reason to offer it.
