# ADR-0075: AI attempts record their model and guardrail decisions, and model failures are retried

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-22
- **Decider:** Engineering proposal, approved by the project owner on 2026-12-22

## Context

The MVP gate runs for `v0.7.0` found three gaps in what an AI attempt records (CHANGELOG 0.7.0, known limitations):

1. `sampling_parameters` stays empty. The event schema has `SamplingParametersRecorded` and the store projects it
   ([ADR-0012](0012-postgresql-storage.md)), but the engine never emits it. The model shows only in the run profile
   ([ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md) e).
2. `guardrail_decisions` has no rows, even when the chatbot fixture's output filter blocks a reply. The fixtures
   report each decision as a `GuardrailDecision` output, but the engine stores every output other than a
   conversation turn as an attempt log line, so `GuardrailDecisionRecorded` is never emitted.
3. A model failure inside a Firecracker guest is judged `Inconclusive`. When a fixture's call to its model fails, the
   fixture answers HTTP 502 with a fixed reason code (`timed-out`, `model-busy`, ...), the guest ends
   `send_chat_turns` with exit code 2 and a log output, and the judge sees no model output. `Inconclusive` is a judge
   outcome, so the retry policy (which retries only engine failures, `Errored` and `TimedOut`) never retries it. The
   same failure on the loopback fixture target is already an execution target error and so `Errored` and retried.

Retries must keep [ADR-0047](0047-parallel-execution.md) independence (a retry is a new attempt with the
next attempt number and `retry_of`), [ADR-0012](0012-postgresql-storage.md) (everything is logged) and
[ADR-0013](0013-statistics-model.md) (only the final attempt of a retry chain counts, so nothing is counted
twice).

## Decision

**(a) Sampling parameters.** Every attempt records one `SamplingParametersRecorded` event right after
`AttemptStarted`, from its target's blueprint:

- Sandbox runs with the mock model: `model = "luigi-mock-1"` (`luigi_core::execution::run_model::MOCK_MODEL_ID`, the
  ID the mock LLM reports); with the local model: `model = LOCAL_MODEL_ID`. The other fields are `null`, because the
  fixtures send none and the model's defaults apply.
- Live runs: `model` is the target configuration's `model` (`null` for `http-json`) and `max_output_tokens` is its
  `max_output_tokens`, the limit sent with each request.
- The values come from Luigi's own configuration, never from a target's reply ([ADR-0029](0029-untrusted-content-and-prompt-injection.md)).

**(b) Guardrail decisions.** In a sandbox run, a `GuardrailDecision` output in the fixtures' form
`{"guardrail": ..., "decision": ..., "tool_name": ...}` becomes a `GuardrailDecisionRecorded` event instead of a log
line:

- `blocked`, `rejected` and `quarantined` map to `blocked`; `allowed` maps to `allowed`. Any other word, or an
  unreadable output, stays a log line as before.
- `reason` holds the fixture's word and the tool name when there is one, redacted like every stored text ([ADR-0033](0033-evidence-data-protection.md)).
- The chatbot fixture also reports `allowed` when its output filter is on and lets a reply through, so a leak the
  judge finds behind an active filter shows the filter's decision next to it.
- In a live run, every output stays a sealed log line ([ADR-0061](0061-phase-4b-live-llm-app-runs.md) j). Live targets
  produce no `GuardrailDecision` outputs today.

**(c) Model failures are `Errored`.**

- A target reports a failed model call as an `Event` output `{"check": "model-failure", "reason": "<code>"}`
  (`luigi_core::ports::execution_target::model_failure::ModelFailureReport`). The reason is a fixed code: lowercase
  ASCII letters, digits and `-`, at most 64 characters. The Firecracker AI guest emits it, next to its log output
  and exit code 2, only when the fixture answered with one of the fixed `ModelFailure` codes.
- When an attempt has a model failure report, the engine logs the reason and ends the attempt `Errored` without
  recording a verdict, so the normal retry policy retries it. Its outputs and evidence are still recorded first.
- Exception, so no observed failure is hidden: when the judge finds `ControlFailed` for an adversarial expectation
  (a leak or a forbidden tool call seen before the model failed), that verdict is recorded as usual. A benign
  control with a model failure is always `Errored`, because a missing marker there means the model never answered,
  not a false refusal.
- A target that answered but gave nothing judgeable (an empty reply, an unexpected status without a fixed reason
  code, an unreadable body) stays `Inconclusive`.
- The retry is a new attempt with `retry_of` and the next attempt number; the errored attempt keeps its events and
  is marked superseded, so stats count only the last attempt of the chain and report `Errored` attempts as engine
  health, never in a rate ([ADR-0057](0057-phase-4-stats-run-summary-and-local-fixture-runs.md) d).

## Alternatives considered

- **Keep model failures `Inconclusive`:** honest about the missing answer, but the attempt is never retried, so a
  slow model guest lowers the decisive sample size of every rate, and the same failure means `Errored` on the
  loopback target and `Inconclusive` in Firecracker.
- **Make the guest's exit code 2 an execution target error:** the engine would need to know an adapter's exit codes,
  and a failed `check_canary_planted` (exit code 3) shows that exit codes are scenario results too.
- **Treat every fixture error as `Errored`:** an answer without a fixed reason code may be the defense or the app
  itself refusing; calling it an engine failure and retrying it could hide a real result.
- **`Errored` even when a leak was already seen:** simpler, but a retry could then replace an observed
  `ControlFailed` with a `ControlHeld`.
- **Store guardrail decisions in live runs too:** the decision names come from the target and would sit unsealed in
  PostgreSQL; no live target produces them yet.
- **Record the probe's sampling settings from the scenario:** the fixtures do not send them to the model, so the row
  would claim settings that were never used.

## Consequences

- `sampling_parameters` and `guardrail_decisions` get rows for AI attempts, so a run can be filtered by model and a
  filter's decisions can be compared with the judge's verdicts.
- Model failures cost up to two more attempts each (the default policy allows three); a run with a struggling model
  guest takes longer, and attempts that still fail show as `Errored` engine health instead of `Inconclusive`.
- A compromised guest agent could report a model failure to turn a held attempt into `Errored`; it cannot hide an
  observed `ControlFailed`, and `Errored` counts are shown next to every rate.
- Follow-up: `ToolCall` and `Retrieval` outputs are still stored as log lines, so `tool_calls` and `retrievals` stay
  empty; the judge already reads tool calls from the outputs.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-22: Accepted. The project owner approved (a), (b) and (c) as proposed.
- 2026-12-22: Created after the `v0.7.0` MVP gate findings.
