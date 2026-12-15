# CLI reference

[← Documentation](../README.md) · Decisions: [ADR-0027](../adr/0027-team-deployment-and-access-control.md) (roles),
[ADR-0053](../adr/0053-host-support-messages.md) (`doctor` messages), [ADR-0056](../adr/0056-phase-3-cli-database-commands-and-stored-text.md)
(this phase's CLI decisions)

The `luigi` binary today has two commands. The run commands (`run`, `run resume`, `abort`, `stats` and others) arrive
in the next phase. `--help` on any command shows the same text as this page.

## Commands and roles

Every command declares the least-privileged role that may run it ([ADR-0027](../adr/0027-team-deployment-and-access-control.md)).
The team server will enforce it once the CLI talks to the server. Until then the CLI runs locally, and the host account
and the database credentials limit what it can do. A test checks that this table matches the code.

| Command | Role | Changes state | MCP tool | Web UI |
| --- | --- | --- | --- | --- |
| `luigi db migrate` | `admin` | yes (database schema) | none (see below) | none |
| `luigi doctor` | `viewer` | no (`--boot-canary` starts and destroys one sandbox) | none yet | none yet |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Everything worked. For `doctor`: no check failed (warnings are fine). |
| `1` | A check failed, or the command could not do its work. The output says what to fix. |
| `2` | Invalid usage, or the output could not be written. |

## Environment

| Variable | Used by | Meaning |
| --- | --- | --- |
| `LUIGI_DATABASE_URL` | `db migrate`, `doctor` | The PostgreSQL URL, such as `postgres://luigi@localhost:5432/luigi`. A host that is not local needs `sslmode=verify-full`. Never printed. |
| `LUIGI_DATABASE_PASSWORD` | `db migrate`, `doctor` | The password, kept out of the URL. Replaces any password in the URL. Never printed. |
| `LUIGI_SANDBOX_ROOT` and the other sandbox settings | `doctor` | See [system requirements](../guides/system-requirements.md#settings). |

The config file has no `database.url` yet, so the environment is the only source of the database settings for now.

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

- **No MCP tools yet.** The MCP server is a stub until its own phase. `doctor` gets a read-only MCP tool then.
- **`db migrate` stays CLI only, also later.** Changing the database schema is an operator task for the database owner
  during installs and upgrades. It does not belong in an agent's tool list, and the UI has no reason to offer it.
