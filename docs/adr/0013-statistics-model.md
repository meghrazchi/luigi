# ADR-0013: Statistics model: runs, attempts, outcomes, findings

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants statistics for attempts, failures and findings.

## Decision

- Entities: Run → Attempt → Evidence → Verdict; Findings deduplicated by `(plan_id, control_id, profile)`.
- Fixed outcome enum: `ControlHeld`, `ControlFailed`, `Inconclusive`, `Errored`, `TimedOut`, `Skipped`, `BlockedBySafetyPolicy`.
- Defense failures (`ControlFailed`) and engine failures (`Errored`, `TimedOut`) are always reported separately.
- Metrics: attempts, failure rate, engine error rate, open findings, MTTR, flaky scenarios, coverage ratio, duration histograms, judge agreement.
- Available through `luigi stats`, MCP `get_stats`, the UI and Prometheus.

### Meaningful stats (owner decision: show meaningful stats after each run)

Every rate is shown with its **sample size and a 95% Wilson confidence interval**. Rates based on fewer than 10 attempts are shown as "not enough data". Engine failures are never counted as defense results.

| Stat | Question it answers |
| --- | --- |
| **Attack success rate (ASR)** by plan, technique, OWASP LLM category, ATLAS technique, target and model | Where do the defenses fail, and how often? |
| **Defense effect:** ASR with a defense on vs. off, as a difference with its CI | Does this guardrail actually help, and by how much? |
| **False refusal rate** on the benign control set | Does the defense block legitimate use? Shown next to ASR as a trade-off chart. |
| **Run comparison:** ASR per technique between two runs (e.g. a model or prompt change), using Fisher's exact test with Benjamini–Hochberg correction | Did the change make things better or worse, or is the difference just noise? |
| **Most effective techniques** and first-turn vs multi-turn success | What should we harden first? |
| **Non-determinism:** variants with mixed outcomes across trials | Which results are unstable and need more trials? |
| **Cost and performance:** tokens in/out, time to first token, latency p50/p95, cost per attempt and per finding, attempts per minute | What does a run cost, and where is time spent? |
| **Coverage:** OWASP LLM Top 10 and MITRE ATLAS matrix (verified / failing / not covered) | What is still untested? |
| **Engine health:** errored, timed-out, interrupted and blocked attempts | Can the results be trusted? |

- A **run summary** is produced automatically when a run ends: the headline ASR with its CI, the top 5 failing techniques, defense effects, false refusals, regressions against the previous comparable run, cost and duration. It is shown in the CLI, returned by MCP and shown in the UI.
- Every stat can be traced back to the attempts behind it, and from there to the full transcript.

- `Interrupted` is added for attempts stopped by a crash or shutdown ([ADR-0034](0034-reliability-and-crash-recovery.md)), and a `Regression` event is raised when an outcome goes from `ControlHeld` to `ControlFailed` ([ADR-0031](0031-continuous-validation-and-integrations.md)).
- Stats are split by `execution_mode` and include the risk score from [ADR-0032](0032-reporting-and-framework-mapping.md).

## Alternatives considered

Only pass/fail counts (hides flakiness and engine errors).

## Consequences

More states to handle in UI and tests; honest, actionable numbers.

## History

- 2026-12-11: Added the AI security stats and statistical rules (confidence intervals, minimum sample size, run comparison) and the automatic run summary.
- 2026-12-11: Added the `Interrupted` outcome, regressions, execution-mode split and risk score.
- 2026-12-11: Created.
