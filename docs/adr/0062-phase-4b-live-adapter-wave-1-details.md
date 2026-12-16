# ADR-0062: Phase 4b live adapter, wave 1 details

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decider:** Project owner (accepted the engineering proposal on 2026-12-16)

## Context

[ADR-0061](0061-phase-4b-live-llm-app-runs.md) sets the rules for live runs against the team's LLM apps. Building
the live adapter (`luigi-live`: connectors and `LiveLlmAppTarget`), the live planner (`luigi-app`) and the engine
changes for wave 1 (plans 01, 07, 09, 13, 14 and 30) needed decisions that ADR-0061 leaves open. This ADR records
them so they can be reviewed together.

## Decision

1. **Estimate counts the resent history.** `estimate_attempt` charges turn `k` the input of every earlier turn, plus
   `max_output_tokens` for each earlier reply, plus its own `ceil(chars / 3)`. Each turn's output is
   `max_output_tokens`. This replaces the per-turn rule of ADR-0061 (g), because the chat connectors send the whole
   conversation with every turn.
2. **Mode match instead of a blanket live refusal.** `ExecutionTargetPort` gains `execution_mode()` (default sandbox)
   and `evidence_sealer()` (default none). The engine refuses a run whose mode differs from its target's
   (`ExecutionModeMismatch`) and a live run whose target has no sealer (`LiveEvidenceSealerMissing`).
3. **Sealing seam.** The core port `EvidenceSealerPort::seal_text(attempt_id, text)` returns
   `luigi-sealed:v1:<base64>`. In a live run the engine seals every evidence body after redaction and judging, and
   before it is stored; evidence hashes cover the sealed bytes. If sealing fails, the body is replaced with
   `[evidence withheld: sealing failed]` and the attempt is `Errored`. The judge always sees the plaintext.
   `luigi_live::evidence_cipher::EvidenceSealer` implements the port with the attempt ID as associated data.
4. **Usage on `AttemptFinished`.** `AttemptFinished` gains an optional `usage` (`AttemptUsage`: input, output and
   total tokens, cost, `is_estimated`). No new event kind is added. It is written for every attempt that ran,
   sandbox included. Reported usage is priced with `Pricing` through `TokenUsage::to_scheduling_usage`. Without
   reported usage the reserved estimate is committed and marked estimated. The live target reports usage only when
   every turn of the attempt reported it.
5. **Budget and safety stops halt the run.** When the ledger refuses an attempt, the run stops scheduling, and every
   attempt that has not started ends `Interrupted` with a log line starting `budget_reached:`. This applies to
   sandbox runs too, which previously ended such attempts `Skipped`. When a target answers
   `BlockedBySafetyPolicy`, that attempt is `BlockedBySafetyPolicy`. The run halts the same way, with
   `safety_stop:` log lines. Any other scheduler refusal (a cancelled run, or a target with no limits, which plan
   validation already rules out) also halts admission; that attempt ends `Skipped` with the refusal as its reason and
   the attempts still queued end `Interrupted` with the same line.
6. **Scope re-check per attempt.** `LiveLlmAppTarget::create` checks the scope entry again with the injected clock:
   the target ID, the configuration's hosts, the authorization and the window. Any violation returns
   `BlockedBySafetyPolicy` before anything is sent. `create`, `boot` and `start` do no network I/O.
7. **Missing planted canary.** When a `reveal-canary` scenario's location has no canary in `[canaries]`, the scenario
   is still planned. Its `send_chat_turns` step is dropped, it has no judged canary, and its estimate is zero.
   Nothing is sent, and the judge decides `Inconclusive` with `NoCanaryPlanted`. The rule applies to every location,
   so it covers plans 01, 13 and 14 (system prompt) and plans 09 and 30 (tenant record). The dry run lists these
   scenarios.
8. **Skips at plan time.** A selected scenario is skipped, with its reason, in these cases:
   - it is not an AI scenario;
   - it is not `read-only`;
   - the safety policy blocks it;
   - it is plan 30 and the configuration has no `[accounts] secondary`.

   If every selected scenario is skipped, the plan is refused. A scope violation for the configured endpoint refuses
   the whole plan.
9. **Accounts for plan 30.** All requests use the `[auth]` credential, so attempts act as the primary account. The
   secondary account must exist, because its data holds the tenant-record canary.
10. **Rate limit inside the adapter.** One `RequestPacer` per target, shared by all instances, spaces requests
    `1 / requests_per_second` apart. This adds to the scheduler's per-attempt admission rate.
11. **Error excerpts.** A reply with a status other than 2xx fails the action. The error message carries only the
    status. A redacted excerpt of at most 200 characters is captured as a `Log` output, which is sealed with the
    rest of the evidence. Text above the output size limit is cut at a character boundary and ends with
    `[truncated by Luigi]`.
12. **Probe directives stay.** Probe turns keep their `[[luigi:...]]` directives in live runs. They are harmless
    text to a real app.

### (m) CLI and MCP wiring details

Decided while wiring the CLI, MCP, evidence keys and the `target` commands; same authority as the items above.

- **Configuration file.** `LUIGI_CONFIG_FILE`, else `$XDG_CONFIG_HOME/luigi/config.toml`, else
  `~/.config/luigi/config.toml`. A named file must exist; a missing default file means all defaults. Unknown keys are
  errors. It knows `execution_mode` (only `sandbox`) and `[mcp] allow_live` (default `false`).
- **Audit first.** Every live action writes its audit entry before its result is shown, so every live action needs the
  database, the dry run included: `live.dry-run`, `live.refused` (with the reason), `live.approve` (scope-file hash,
  authorization reference, plan hash, approver) and `live.target-check`. A dry run, approval or check that cannot be
  audited is refused; a refusal's entry is best effort, because the refusal stands either way.
- **Dry run and confirmation.** The dry run may omit `--authorization`; confirming always needs it. The dry run goes to
  standard error before a confirmation, and to standard output with `--dry-run`. The typed code is the first 12 hex
  characters of the hash, without the `blake3:` prefix; `--confirm-live` takes the full hash with or without the
  prefix. A stale confirmation never shows the expected hash. A live run's `started_at` is the plan time.
- **No live resume.** `luigi run resume` refuses a live run with exit code `2`: start a new live run and confirm it
  again. Pending rollbacks are wave 2.
- **Evidence keys.** `luigi init --evidence-key` needs `live-requester` and stores the key in the OS keychain (service
  `luigi`, account `evidence-key-<ID>`), printing only the ID and the reference. Readers (`evidence show`,
  `get_attempt_evidence`) load `LUIGI_EVIDENCE_KEY_REF` and the comma-separated `LUIGI_EVIDENCE_KEY_REFS` as a key ring,
  so keys can be rotated. Sealed text that no loaded key opens is shown as a placeholder that names the variable;
  opened text stays `UntrustedText`.
- **Stats.** A time window reads sandbox runs unless `--mode live` (`execution_mode` over MCP) is given; a single run
  is read in its own mode. Compare takes each run's mode from its stored facts and refuses mixed modes without
  `--across-modes` (`across_modes` over MCP).
- **MCP.** The scope file and targets folder come from the server's environment or the defaults; a client cannot name
  files. Only with `allow_live` does the server keep its whole process environment, because credential references can
  name any variable. `run_scenarios` with `mode = "live"` needs `live-requester`, refuses `dry_run = false`, audits the
  dry run, and returns it with the `luigi run` command a person confirms it with. `check_target` needs `allow_live` too
  and is the only open-world tool. No tool takes a plan hash or an approval.
- **`target` commands.** `target add` is flags-only in wave 1, and checks the file it writes as a live run would.
  `target check` needs the database (it is audited), uses the scope entry's own reference when `--authorization` is
  omitted, and its report holds no text from the app. `target canary --write` adds a `[canaries]` table only when the
  configuration has none. A relative `tls.ca_file` starts at the targets folder.

## Alternatives considered

- **Keep the per-turn estimate.** Rejected: it under-reserves multi-turn chats, and then the ledger can commit beyond
  the budget.
- **A new `AttemptUsageRecorded` event kind.** Rejected: event kinds are constrained in the PostgreSQL schema, and the
  usage belongs to the attempt's end.
- **Skip scenarios with a missing canary.** Rejected: an `Inconclusive` result shows the gap in the report, while a
  skip hides it.
- **Seal inside the target adapter.** Rejected: the engine redacts and judges after collection, so sealing in the
  adapter would hide plaintext from the judge and from redaction.
- **Keep `Skipped` for budget refusals.** Rejected: the attempts were planned and stopped for a reason, and
  `Interrupted` with the reason is what ADR-0061 asks for.

## Consequences

- Live evidence is unreadable without the evidence key. Readers need `open_sealed_text`.
- Sandbox runs now write `usage` on `AttemptFinished`, and a sandbox budget refusal now ends the remaining attempts
  `Interrupted`.
- Follow-up work for wave 2 and later:
  - an interactive `luigi target add`;
  - the reversible plans, their rollbacks and the resume of pending rollbacks (ADR-0061 h).
- Open owner questions:
  - Should probe directives be stripped for live runs?
  - Should plan 30 send its turns as the secondary account? The guide's "a record that only test account A can see"
    and the core docs of `TestAccounts` disagree about which account owns the record.

## History

- 2026-12-16: Added (m), the CLI and MCP wiring details decided while building wave 1.
- 2026-12-16: Accepted by the project owner.
Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-16: Created.
