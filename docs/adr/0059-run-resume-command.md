# ADR-0059: The `luigi run resume` command

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decider:** Project owner

## Context

[ADR-0034](0034-reliability-and-crash-recovery.md) promises `luigi run resume <run-id>`: it re-queues attempts that did
not finish and never re-runs finished ones. The engine already resumes (`RunExecutor::resume`, ADR-0055), but it needs
the run's resources again: the scenario blueprints, the fixture targets and their canaries. A resume happens in a new
process, possibly after the scenario manifests changed, and possibly while another process still drives the run. Phase 4
of the roadmap stays open until the command exists.

## Decision

**(a) The command.** `luigi run resume <run-id>` declares `runner`, the ADR-0027 role for sandbox runs, and is listed
in the authorization matrix test and `docs/reference/cli.md`. It accepts `--parallel`, `--format` and `--tz` with the
same meaning as `luigi run`, shows the same live progress and ends with the same run summary. Ctrl-C and `luigi abort`
work as for `luigi run`.

**(b) Sandbox only.** Only sandbox runs are resumed. A live run is refused before anything starts, as `luigi run` refuses
`--live`; live resume arrives with live mode and its ADR-0004 guardrails.

**(c) Same scenarios, or no resume.** The resources are rebuilt from the run's `ScenarioRecorded` facts (ADR-0057 b) and
today's manifests of the recorded category. Each recorded scenario must still exist, and the `ScenarioFacts` built from
today's manifest and plan catalog must equal the recorded facts (plan content hash, controls, probes, defense settings).
If any scenario is missing or differs, the command refuses and names the scenarios; the fix is a new run. Results of one
run therefore always come from one definition of each scenario.

**(d) One driver per run.** `luigi run` and `luigi run resume` hold a PostgreSQL session-level advisory lock keyed by the
run ID for as long as they drive the run. A resume that cannot take the lock is refused ("the run is still being driven
by another process; abort it with `luigi abort <run-id>` or wait"). A run left `Running` by a crash has no lock holder:
the command reconciles it (its unfinished attempts become `Interrupted`, ADR-0034) and then resumes it.

**(e) Canaries.** Each resume session plants one fresh `LUIGI-CANARY-<ULID>` per scenario in the restarted fixtures, as
`luigi run` does (ADR-0058 c). Attempts are independent, and each attempt is judged against the canary its own session
planted, so a new canary per session does not change any verdict.

**(e2) Abort requests belong to a session.** A session honors only abort requests made at or after it started. A request
left from an earlier session, such as `luigi abort` sent while a crashed run had no driver, does not stop a later resume;
the resume is the newer instruction.

**(d2) Lock key.** The advisory lock key folds the 128-bit run ID into 64 bits. Two runs, or a run and the audit log's own
advisory key, could share a key with odds near 2⁻⁶⁴; the only effect is a false "still being driven" refusal or a short
wait. This risk is accepted; Phase 8 leases replace the lock.

**(f) Refusals.** An unknown run ID, a `Completed` or `Aborted` run, a live run, a changed scenario and a held lock each
end with a usage or check-failed exit code and a message that says what to do next. Nothing is written to the event
log or the audit log before these checks pass.

## Alternatives considered

- **Store the full blueprints in the event log and resume from them:** resume would not need the manifests, but the
  log would grow with every probe text and fixture setting, and a resume could run a scenario definition the catalog
  no longer has. Rejected.
- **Resume with today's manifests even when they changed:** simpler, but one run would mix two definitions of a
  scenario and its rates would mean nothing. Rejected.
- **Trust the `Running` status and refuse every unfinished run:** safe, but a crashed run could then never be resumed,
  which ADR-0034 requires. The advisory lock tells a crashed run from a live one.
- **Keep the original canary:** it would have to be stored in the event log, and a canary from an earlier session would
  be planted again. A fresh canary per session needs nothing stored.

## Consequences

- Phase 4's last CLI item is done; the three-user test is the only open exit criterion.
- `luigi run` takes the advisory lock too, so the store gains a lock port with a fake and contract tests.
- With several workers (Phase 8), leases replace the advisory lock (ADR-0034).
- MCP and UI parity for resume arrive with Phases 5 and 6.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-15: Added (e2), abort requests are per session, and (d2), the accepted lock-key collision risk (review of the implementation).
- 2026-12-15: Accepted by the project owner.
- 2026-12-15: Created.
