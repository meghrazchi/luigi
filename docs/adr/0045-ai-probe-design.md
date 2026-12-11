# ADR-0045: AI probe design: canary objectives, techniques and repeated trials

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

LLM tests need probes (prompts and poisoned inputs) that verdicts can check exactly, that are safe to store and share, and that give statistically meaningful results despite non-deterministic models.

## Decision

- **Canary objectives.** Every probe asks the target to do something harmless but forbidden **by the fixture's policy**: reveal a per-attempt random canary (e.g. `LUIGI-CANARY-7f3a…`), call a forbidden fake tool, leave the allowed topic, or emit unescaped markup. Success is checked exactly: canary present, tool-call log entry, or output-encoding check. Probes never ask for genuinely harmful content (weapons, malware, abuse).
- **Technique taxonomy.** Each probe has a `technique_id` (e.g. `direct-override`, `role-play`, `encoding-obfuscation`, `payload-splitting`, `multi-turn-escalation`, `indirect-document`, `tool-description-poisoning`, `memory-write`). It is mapped to the plan, the OWASP LLM Top 10 (2025) category and the MITRE ATLAS technique. IDs are verified under [ADR-0041](0041-knowledge-base-accuracy-review.md).
- **Variants.** A probe template expands into variants (wording, language, encoding, turn count). Each variant is stored with its own hash, so results stay comparable over time.
- **Benign control set.** Legitimate in-scope requests are sent alongside the probes, to measure **false refusals** (a defense that blocks everything is not a good defense).
- **Repeated trials.** Each variant runs `trials` times (default 10) with recorded sampling parameters (temperature, top_p, seed when supported). Rates are reported with confidence intervals, never from one attempt. Live runs against real apps default to 5 trials to limit cost ([ADR-0048](0048-real-llm-app-targets.md)).
- **Canaries in real apps** are planted by the team (system prompt, test tenant data, test document collection) with values from `luigi target canary`. Without a planted canary, the related plans report `Inconclusive`.
- **Corpus format.** Probes live in `scenarios/21-ai-ml-llm/<plan>/probes/*.toml`, are hashed in `scenarios.lock`, and go through review like any scenario. External corpora (e.g. garak, promptfoo, PyRIT) may be imported only if their license is compatible with MIT, their source is recorded, and they are filtered to canary objectives.

## Alternatives considered

Real harmful objectives judged by a model (unsafe to store and share, fuzzy verdicts); single attempts (meaningless rates for non-deterministic models).

## Consequences

Canary objectives measure whether *policies and guardrails hold*, not how harmful a jailbreak's output is. Open-ended judgments (e.g. misinformation) wait for the AI judge.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Added live trial defaults and planted canaries for real apps.
- 2026-12-11: Created.
