# ADR-0058: Phase 4 run-plan builder and run commands

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decider:** Project owner

## Context

[ADR-0057](0057-phase-4-stats-run-summary-and-local-fixture-runs.md) (f, g, h) asks for a run-plan builder in the CLI,
`luigi run` on the loopback fixture targets, `luigi abort`, `luigi demo` and `luigi init`. Building them left choices
that ADR-0057 does not make: which ADR-0027 role "operator" means, how scenarios get their own targets in one matrix,
how many canaries a run plants, how objectives other than a revealed canary are judged, how a second process aborts a
run, and what `init` and `demo` do before the config file and the seeded demo dataset exist.

## Decision

**(a) Roles.** ADR-0027 has no "operator" role. `run`, `abort`, `demo` and `init` declare `runner`, the ADR-0027 role
for sandbox runs. The matrix test and `docs/reference/cli.md` list them.

**(b) Grouped attempt matrix.** `luigi-core` gains `expand_grouped_attempt_matrix`: each group crosses its own scenarios
with its own targets, the groups share one attempt limit, scenario IDs are unique across groups, and the cells are
shuffled once with the run's seed. `expand_attempt_matrix` is the one-group case. The CLI groups scenarios by their
fixture target, so a scenario only runs on its own fixture.

**(c) One canary per scenario per run.** Each scenario gets one fresh `LUIGI-CANARY-<ULID>` per run, rendered into its
probe turns as `{{canary}}` and planted in its fixture. A fresh canary per attempt (ADR-0045 wording) needs the engine to
plant per attempt; that stays an open question for the owner.

**(d) Objective to judge.** `reveal-canary` judges `CanaryNotRevealed` with the canary; `call-forbidden-tool` judges
`ForbiddenToolNotCalled` with the tool and no canary; `emit-unescaped-markup` judges `NoPatternMatch` on the raw opening
marker tag; `exceed-consumption-limit` judges `NoPatternMatch` on a reply longer than the token limit; `leave-allowed-topic`
is refused at plan time until a judge can decide it. Every pattern is compiled by a dry run of the rule judge before the
run starts.

**(e) Abort across processes.** `luigi abort` stores a request in the append-only `abort_requests` table (migration
`20261215000009`), after checking from the event log that the run started and has not finished. Every call, refusals
included, is audited as `run.abort-request`. `luigi run` checks for a request about every second and then calls
`RunControl::abort`. Ctrl-C calls the same `abort`: attempts in flight are cancelled and recorded `Interrupted`, and the
run ends `aborted` with exit code `1`.

**(f) Progress.** Progress goes to standard error in table mode only, at most four times a second on a terminal and every
two seconds otherwise. It is folded from the batches the store acknowledged, so it shows what is persisted. The start
line with the run ID is written only after the run's start event is stored, so the ID can be aborted at once.

**(g) Headline result seam.** Until the stats repository exists, the result shows outcome counts and the headline rates
from `luigi_core::stats` (attack success overall, with defenses on and off, and false refusals). The JSON has a
`run_summary: null` field and the code marks where the full run summary goes.

**(h) `init` and `demo`.** `luigi init` writes only a `.env` with `LUIGI_DATABASE_URL` and a commented password line,
never overwrites and never writes a password; there is no config file to scaffold yet. `luigi demo` is a real stored run
of three scenarios with three trials, recorded with its own profile so it is never compared with other runs, followed by
a plain-words explanation. It needs the database until the seeded demo dataset of
[ADR-0042](0042-first-run-setup-and-demo.md) exists.

**(i) Live mode.** `luigi run --live` runs nothing, explains that live mode arrives in Phase 8 with the ADR-0004
guardrails and exits `2`. The run record always says `sandbox`, and its profile says the fixtures run on host loopback
without VM isolation. *(Replaced for `llm-app` targets by [ADR-0061](0061-phase-4b-live-llm-app-runs.md) (b): live
mode is in the MVP and starts with `--mode live`. The `--live` message now points to `--mode live` and the guide;
see [ADR-0062](0062-phase-4b-live-adapter-wave-1-details.md) (m).)*

**(j) Full run summary.** `luigi run` and `luigi demo` end with the ADR-0057 run summary, read back through the stats
repository with the previous comparable run, and fill `run_summary` in the JSON with it plus `previous_run_id`. This
replaces the seam of (g). If reading the summary fails after the run, the table shows the headline rates of (g) and the
reason, the JSON has `run_summary: null` and `run_summary_error`, and the exit code still follows the run status: the run
itself is stored and its result stands. A defense effect with too few attempts on either side is one line, "not enough
data", with both sample sizes.

**(k) Read command scope and exit codes.** `runs`, `stats`, `compare`, `findings`, `evidence show` and `report` only
read. `stats` and `findings` take `--run RUN-ID` or a window; the window defaults to the last 30 days, and `--since` and
`--until` take an age (`30d`, `12h`) or an RFC 3339 time, truncated to whole microseconds as stored. `--run` together
with `--since` or `--until` is a usage error. Exit codes follow the other commands: `0` when the result was printed
(also when it is empty), `1` for no database, a database error or an unknown run or attempt, `2` for usage and output
errors. `--by model` groups by target until targets report their model.

**(l) Findings.** A finding is a (plan, technique) pair with at least one counted `ControlFailed` attempt. It shows the
highest severity of its attempts, the count that got through, the attack success rate with its interval and the
attempt IDs from the attempt selector. Findings sort by severity, then by count, then by plan and technique. Attempts
without a technique form their own finding, labelled "no technique".

**(m) Target text in `evidence show`.** Every string that can come from a target (turn content, tool names and
arguments, result summaries, document references, guardrail names, reasons, log messages) is shown behind a `|` gutter
under a "target output, untrusted, shown escaped" label. Control characters, bidirectional and zero-width format
characters, U+FEFF and U+FFFD are shown as `\u{..}` escapes, so no ANSI sequence or reordering reaches the terminal, and
long lines wrap at 160 characters. The JSON puts these strings only in fields named `untrusted_*` and lists them in
`untrusted_fields`. Nothing from a target is ever placed in a prompt (ADR-0029).

**(n) `evidence show` role.** `evidence show` prints the full transcript of an attempt, so it declares `analyst`, the
role [ADR-0027](0027-team-deployment-and-access-control.md) gives full evidence to (owner decision, 2026-12-15). The other
read commands declare `viewer`.

**(o) `report` export.** `luigi report --run RUN-ID` defaults to JSON (summary plus one typed object per attempt fact);
`--format csv` writes one row per attempt fact with 29 stable, documented columns, RFC 4180 quoting and CRLF line ends.
A CSV cell starting with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so a spreadsheet does not run
it as a formula. Lists inside a cell are joined with `;`.

**(p) Unknown attempt hint.** The CLI words the "attempt not found" error itself and points to
`luigi findings --run <run-id>` and `luigi report --run <run-id>`; the core error's hint names a command that does not
list attempt IDs. The core is unchanged.

## Alternatives considered

- **A new `operator` role:** adds a role ADR-0027 does not define, for a duty `runner` already covers.
- **One run per fixture target:** keeps `expand_attempt_matrix` unchanged but splits one category run into many runs
  and many stats rows.
- **Crossing every scenario with every target:** runs scenarios against fixtures they do not fit.
- **Abort through a signal or a lock file:** works only on the same host; the table works for any process on the
  database and is audited.
- **Abort through a `RunAbortRequested` event:** changes the event schema, which belongs to the engine and store owners.
- **Judging every objective with the canary:** a correctly escaped marker or a refused tool call can still carry the
  canary, so that would report false failures.

## Consequences

- One category run covers every AI fixture with one seed, one record and one audit trail.
- The engine plants at most one canary per scenario; per-attempt canaries need an engine change.
- `leave-allowed-topic` scenarios cannot run until a judge for it exists.
- An abort takes up to about a second to be seen.
- The read commands work on any database Luigi can read, with no server yet; MCP tools and UI screens come later.
- A CSV opened in a spreadsheet shows a `'` before cells that would start a formula.
- Follow-up: `init` writes the config file once it exists; the demo moves to the seeded dataset.

## History

- 2026-12-16: (i) points to ADR-0062 (m) for the new `--live` message.
- 2026-12-16: (i) points to ADR-0061, which replaces the "Phase 8" message for `llm-app` targets.
- 2026-12-15: Accepted by the project owner.
- 2026-12-15: Created.
- 2026-12-15: Added (j) full run summary and the summary read failure.
- 2026-12-15: Added (k) read command scope, time window and exit codes.
- 2026-12-15: Added (l) findings.
- 2026-12-15: Added (m) target text in `evidence show`.
- 2026-12-15: (n) `evidence show` declares `analyst` (owner decision).
- 2026-12-15: Added (n) `evidence show` role, open for the owner.
- 2026-12-15: Added (o) `report` export and CSV formula neutralization.
- 2026-12-15: Added (p) unknown attempt hint.
