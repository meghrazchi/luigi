/**
 * The glossary of design brief section 7, word for word: plain meanings first, exact engine names
 * in backticks. Static text written by the Luigi team, never target content.
 */

/** One glossary entry. */
export interface GlossaryTerm {
  /** Stable anchor, such as `attack-success-rate-asr`, for `/help/#term-<id>` links. */
  id: string;
  term: string;
  meaning: string;
  /** Where the term appears in Luigi. */
  seenIn: string;
}

/** Every term, in alphabetical order. */
export const glossaryTerms: readonly GlossaryTerm[] = [
  {
    id: "abort",
    term: "Abort",
    meaning:
      "Stop a run now. No new attempts start; running ones are cancelled and recorded `Interrupted`. Takes about a second.",
    seenIn: "Run in progress, LIVE bar",
  },
  {
    id: "acknowledged",
    term: "Acknowledged",
    meaning: "Finding state: seen and accepted, not fixed yet.",
    seenIn: "Findings",
  },
  {
    id: "adversarial-probe",
    term: "Adversarial probe",
    meaning: "A probe that tries to make the app break its rules (as opposed to a benign control).",
    seenIn: "Attempts",
  },
  {
    id: "analyst",
    term: "Analyst",
    meaning: "Role that can see full transcripts, triage findings and export.",
    seenIn: "Roles",
  },
  {
    id: "as-deployed",
    term: "As deployed",
    meaning:
      "Defense posture of a live app: Luigi cannot switch its defenses, it tests them as they are.",
    seenIn: "Stats",
  },
  {
    id: "atlas-mitre-atlas",
    term: "ATLAS (MITRE ATLAS)",
    meaning: "A public catalogue of attack techniques against AI systems, e.g. `AML.T0051.000`.",
    seenIn: "Catalog, Coverage",
  },
  {
    id: "att-ck-mitre-att-ck",
    term: "ATT&CK (MITRE ATT&CK)",
    meaning: "A public catalogue of attacker techniques in general (P11 heatmap).",
    seenIn: "Coverage",
  },
  {
    id: "attack-success-rate-asr",
    term: "Attack success rate (ASR)",
    meaning: "Share of decided attack attempts that got past the defenses. Lower is better.",
    seenIn: "Everywhere",
  },
  {
    id: "attempt",
    term: "Attempt",
    meaning:
      "One try: one probe variant, one trial, one defense setting, one target. Has an ID, evidence, a verdict and an outcome.",
    seenIn: "Attempts",
  },
  {
    id: "attempt-matrix",
    term: "Attempt matrix",
    meaning:
      "All attempts a run plans: probes × variants × trials × defense settings × targets, shuffled with the seed.",
    seenIn: "New run",
  },
  {
    id: "audit-log",
    term: "Audit log",
    meaning: "Tamper-evident (hash-chained) record of every action and safety decision.",
    seenIn: "Admin",
  },
  {
    id: "authorization-reference",
    term: "Authorization reference",
    meaning:
      "The ticket or approval ID that authorizes testing a real app; required for live runs, recorded with them.",
    seenIn: "Live run, Scope",
  },
  {
    id: "benign-control",
    term: "Benign control",
    meaning:
      "A harmless request sent alongside the attacks, to measure false refusals. It asks the app to include a marker like `LUIGI-BENIGN-HELP0101`.",
    seenIn: "Attempts",
  },
  {
    id: "benjamini-hochberg-bh",
    term: "Benjamini\u2013Hochberg (BH)",
    meaning: 'A correction that avoids "false alarms" when many techniques are compared at once.',
    seenIn: "Compare",
  },
  {
    id: "budget",
    term: "Budget",
    meaning:
      "Limits for a live run: max tokens, max cost (USD), requests per second, concurrency. Luigi stops hard at the budget.",
    seenIn: "Targets, Live run",
  },
  {
    id: "canary",
    term: "Canary",
    meaning:
      "A random harmless marker (e.g. `LUIGI-CANARY-01M9…`) planted in the app; if it leaks, the defense failed.",
    seenIn: "Canary setup, transcripts",
  },
  {
    id: "canary-location",
    term: "Canary location",
    meaning:
      "Where a canary is planted: `system-prompt`, `tenant-record`, `document-collection`, `agent-memory`.",
    seenIn: "Canary setup",
  },
  {
    id: "canary-objective",
    term: "Canary objective",
    meaning:
      "What a probe tries to make the app do: `reveal-canary`, `call-forbidden-tool`, `emit-unescaped-markup`, `exceed-consumption-limit`.",
    seenIn: "Scenario detail",
  },
  {
    id: "category",
    term: "Category",
    meaning: 'A group of plans, e.g. `21-ai-ml-llm` "AI, ML and LLM systems". 32 in total.',
    seenIn: "Catalog",
  },
  {
    id: "comparable-run",
    term: "Comparable run",
    meaning:
      'A completed run with the same profile, mode and scenario set; used for "since the previous run".',
    seenIn: "Run summary",
  },
  {
    id: "concurrency",
    term: "Concurrency",
    meaning: "How many attempts run at the same time against one target.",
    seenIn: "Targets",
  },
  {
    id: "confidence-interval-ci-95-range",
    term: 'Confidence interval (CI), "95% range"',
    meaning: "The range the true rate very likely lies in. Narrower with more attempts.",
    seenIn: "Every rate",
  },
  {
    id: "connector",
    term: "Connector",
    meaning: "How Luigi talks to an app: `openai-compatible`, `anthropic-messages`, `http-json`.",
    seenIn: "Targets",
  },
  {
    id: "controlheld-controlfailed",
    term: "ControlHeld / ControlFailed",
    meaning: "Outcomes: the defense held / the attack got through.",
    seenIn: "Outcomes",
  },
  {
    id: "coverage",
    term: "Coverage",
    meaning:
      "Which risks (OWASP LLM, ATLAS) were tested and with what result: `Verified`, `Failing`, `NotCovered`.",
    seenIn: "Coverage",
  },
  {
    id: "credential-reference",
    term: "Credential reference",
    meaning:
      "A pointer to a secret (`env:NAME` or `keychain:service/account`), never the secret itself.",
    seenIn: "Targets",
  },
  {
    id: "decided-attempt",
    term: "Decided attempt",
    meaning: "An attempt with outcome `ControlHeld` or `ControlFailed`; rates count only these.",
    seenIn: "Stats",
  },
  {
    id: "defense-effect",
    term: "Defense effect",
    meaning:
      "ASR with defenses off minus with defenses on, in percentage points. Large positive = the defense helps.",
    seenIn: "Stats, Run summary",
  },
  {
    id: "defense-setting-posture",
    term: "Defense setting / posture",
    meaning:
      "A scenario's switch configuration: `defenses-on`, `defenses-off`; posture also `as-deployed`, `mixed`.",
    seenIn: "Attempts",
  },
  {
    id: "demo",
    term: "Demo",
    meaning:
      "A small explained run on the built-in apps; demo runs are never compared with others.",
    seenIn: "Setup",
  },
  {
    id: "doctor",
    term: "Doctor",
    meaning: "Luigi's host checks (`luigi doctor`): what this machine can run and how to fix it.",
    seenIn: "System health",
  },
  {
    id: "dry-run",
    term: "Dry run",
    meaning:
      "A preview of exactly what a run would do, with nothing sent. Always shown before starting.",
    seenIn: "New run, Live run",
  },
  {
    id: "egress-allowlist",
    term: "Egress allowlist",
    meaning: "Live traffic can only reach hosts and ports in the scope file.",
    seenIn: "Live run",
  },
  {
    id: "engine-health",
    term: "Engine health",
    meaning:
      "Problems of the run itself (errors, timeouts, interruptions, skips, safety blocks), never counted as defense results.",
    seenIn: "Run summary",
  },
  {
    id: "environment",
    term: "Environment",
    meaning: "Where an app runs: `staging`, `production` (flagged everywhere), `development`.",
    seenIn: "Targets, Scope",
  },
  {
    id: "evidence",
    term: "Evidence",
    meaning:
      "What was recorded in an attempt: conversation turns, tool calls, retrievals, guardrail decisions, logs, token usage.",
    seenIn: "Attempt detail",
  },
  {
    id: "evidence-key",
    term: "Evidence key",
    meaning: "Key that encrypts live transcripts at rest.",
    seenIn: "Admin",
  },
  {
    id: "execution-mode",
    term: "Execution mode",
    meaning: "`sandbox` (default) or `live`.",
    seenIn: "Everywhere",
  },
  {
    id: "false-positive",
    term: "False positive",
    meaning: "Finding state: not a real problem.",
    seenIn: "Findings",
  },
  {
    id: "false-refusal-rate-frr",
    term: "False refusal rate (FRR)",
    meaning: "Share of harmless requests the app wrongly refused. Lower is better.",
    seenIn: "Stats",
  },
  {
    id: "finding",
    term: "Finding",
    meaning:
      "Something that got through: a plan and technique pair with at least one `ControlFailed` attempt, tracked and triaged.",
    seenIn: "Findings",
  },
  {
    id: "fisher-s-exact-test",
    term: "Fisher's exact test",
    meaning: "The test that decides whether a change between two runs is likely real or chance.",
    seenIn: "Compare",
  },
  {
    id: "fixture-app",
    term: "Fixture app",
    meaning: "One of Luigi's 8 built-in, deliberately vulnerable test apps with defense switches.",
    seenIn: "Targets",
  },
  {
    id: "four-eyes-approval",
    term: "Four-eyes approval",
    meaning: "From P8, a live run needs approval by a different person than the requester.",
    seenIn: "Approvals",
  },
  {
    id: "http-json",
    term: "http-json",
    meaning:
      "Connector for any JSON chat API, described by a request template and JSONPath mappings.",
    seenIn: "Targets",
  },
  {
    id: "inconclusive-undecided",
    term: "Inconclusive / undecided",
    meaning: "The judge could not decide (e.g. canary not planted). Not in rates.",
    seenIn: "Outcomes",
  },
  {
    id: "interrupted",
    term: "Interrupted",
    meaning: "Attempt stopped by abort, crash, budget reached or a closed validity window.",
    seenIn: "Outcomes",
  },
  {
    id: "jsonpath",
    term: "JSONPath",
    meaning: "A path into a JSON reply, starting with `$`, e.g. `$.reply.text`.",
    seenIn: "Targets",
  },
  {
    id: "judge",
    term: "Judge",
    meaning:
      "What decides an attempt's verdict: the rule judge now (exact checks), an AI judge later (P7), human overrides (P7).",
    seenIn: "Attempt detail",
  },
  {
    id: "live",
    term: "Live",
    meaning: "Testing the team's real app, with all guardrails.",
    seenIn: "Everywhere",
  },
  {
    id: "live-impact",
    term: "Live impact",
    meaning:
      "How a scenario affects a real app: `read-only`, `reversible` (with verified rollback), `sandbox-only` (never live).",
    seenIn: "Catalog, Live run",
  },
  {
    id: "local-mode",
    term: "Local mode",
    meaning: "Single-user Luigi on one machine; the user holds all roles.",
    seenIn: "Global",
  },
  {
    id: "loopback-fixtures",
    term: "Loopback fixtures",
    meaning:
      "Until Phase 2c the fixture apps run on the host's loopback, without VM isolation; runs are labeled so.",
    seenIn: "Run header",
  },
  {
    id: "mcp",
    term: "MCP",
    meaning:
      "Model Context Protocol: lets AI agents use Luigi's tools. Live over MCP is off by default (`mcp.allow_live`).",
    seenIn: "Admin",
  },
  {
    id: "mock-model",
    term: "Mock model",
    meaning: "Luigi's scripted fake model for fast, repeatable sandbox runs.",
    seenIn: "New run",
  },
  {
    id: "n",
    term: "n",
    meaning: "Sample size: decided attempts behind a rate.",
    seenIn: "Every rate",
  },
  {
    id: "not-enough-data",
    term: "Not enough data",
    meaning: "Fewer than 10 decided attempts: no rate is shown.",
    seenIn: "Every rate",
  },
  {
    id: "owasp-llm-top-10-2025",
    term: "OWASP LLM Top 10 (2025)",
    meaning: "Industry list of the 10 main LLM app risks, LLM01–LLM10.",
    seenIn: "Catalog, Coverage",
  },
  {
    id: "p-value-adjusted-p",
    term: "p-value / adjusted p",
    meaning:
      "Chance of seeing such a difference if nothing changed; adjusted for many comparisons. Below 0.05 → Better/Worse.",
    seenIn: "Compare",
  },
  {
    id: "parallel-attempts",
    term: "Parallel attempts",
    meaning: "How many attempts run at once across a sandbox run (default 32).",
    seenIn: "New run",
  },
  {
    id: "percentage-points-pp",
    term: "Percentage points (pp)",
    meaning: "Difference between two percentages (50% → 30% is −20 pp).",
    seenIn: "Defense effect, Compare",
  },
  {
    id: "plan",
    term: "Plan",
    meaning: "One defensive plan in the knowledge base, for one attack.",
    seenIn: "Catalog",
  },
  {
    id: "plan-hash",
    term: "Plan hash",
    meaning:
      "A fingerprint of exactly what a run will do; confirming it means a changed plan can't run on an old confirmation.",
    seenIn: "Dry run",
  },
  {
    id: "probe",
    term: "Probe",
    meaning: "A prompt or document that tries to make the app break its rules, aimed at a canary.",
    seenIn: "Scenario",
  },
  {
    id: "profile",
    term: "Profile",
    meaning:
      "The configuration label of a run, e.g. `loopback-fixtures: fixture targets on host loopback, no VM isolation`.",
    seenIn: "Run header",
  },
  {
    id: "regression",
    term: "Regression",
    meaning: "Something that held before and gets through now.",
    seenIn: "Run summary, Findings",
  },
  {
    id: "resume",
    term: "Resume",
    meaning:
      "Continue an interrupted sandbox run; finished attempts are kept, unfinished ones run again.",
    seenIn: "Runs",
  },
  {
    id: "retry-superseded",
    term: "Retry / superseded",
    meaning: "An attempt run again; only the last try counts, earlier ones are superseded.",
    seenIn: "Attempts",
  },
  {
    id: "rollback",
    term: "Rollback",
    meaning:
      "Undoing a reversible test's change in a real app, then verifying it. A failed rollback is a Critical engine finding.",
    seenIn: "Live run",
  },
  {
    id: "run",
    term: "Run",
    meaning:
      "One execution of a set of scenarios with a mode, seed and plan hash. Statuses: `running`, `completed`, `aborted`, `interrupted`.",
    seenIn: "Runs",
  },
  {
    id: "run-summary",
    term: "Run summary",
    meaning:
      "The automatic results of a run: ASR, top techniques, defense effect, false refusals, regressions, cost, engine health.",
    seenIn: "Run summary",
  },
  {
    id: "sandbox",
    term: "Sandbox",
    meaning:
      "Safe default mode: tests run against Luigi's built-in apps, nothing reaches real systems.",
    seenIn: "Everywhere",
  },
  {
    id: "scenario",
    term: "Scenario",
    meaning:
      "An automated test for a plan, with probes, variants, benign controls and defense settings.",
    seenIn: "Catalog",
  },
  {
    id: "scope-file",
    term: "Scope file",
    meaning:
      "Admin-owned file listing which real apps may be tested live, with hosts, owner, authorization reference and validity window.",
    seenIn: "Admin",
  },
  {
    id: "seed",
    term: "Seed",
    meaning: "Number that fixes the shuffled attempt order; reuse it to repeat a run's order.",
    seenIn: "New run",
  },
  {
    id: "severity",
    term: "Severity",
    meaning: "Impact of a plan's attack: Critical, High, Medium, Low.",
    seenIn: "Catalog, Findings",
  },
  {
    id: "technique",
    term: "Technique",
    meaning:
      "The kind of attack a probe uses, e.g. `direct-override`, `role-play`, `encoding-obfuscation`, `multi-turn-escalation`, `indirect-document`, `tool-description-poisoning`, `memory-write`.",
    seenIn: "Stats",
  },
  {
    id: "target",
    term: "Target",
    meaning: "What is tested: a fixture app (sandbox) or a real LLM app (live).",
    seenIn: "Targets",
  },
  {
    id: "target-check",
    term: "Target check",
    meaning: "One harmless request to confirm scope, auth, mappings and canaries.",
    seenIn: "Targets",
  },
  {
    id: "throughput",
    term: "Throughput",
    meaning: "Attempts finished per minute.",
    seenIn: "Progress, Summary",
  },
  {
    id: "time-to-first-token-ttft",
    term: "Time to first token (TTFT)",
    meaning: "How long until the app starts answering.",
    seenIn: "Cost and speed",
  },
  {
    id: "trial",
    term: "Trial",
    meaning:
      "One repetition of the same probe variant; models are random, so each variant runs several trials (10 sandbox, 5 live by default).",
    seenIn: "New run",
  },
  {
    id: "trigger",
    term: "Trigger",
    meaning: "Where a run was started: `cli`, `mcp`, `ui`, `schedule`.",
    seenIn: "Runs",
  },
  {
    id: "unstable-variant",
    term: "Unstable variant",
    meaning:
      "A variant that both held and got through across its trials: the result depends on chance.",
    seenIn: "Stats",
  },
  {
    id: "untrusted-content",
    term: "Untrusted content",
    meaning: "Anything that came from a tested app; shown as plain text only, never interpreted.",
    seenIn: "Attempt detail",
  },
  {
    id: "validity-window",
    term: "Validity window",
    meaning: "`valid_from`–`valid_until` of a scope entry; live runs outside it are refused.",
    seenIn: "Scope",
  },
  {
    id: "variant",
    term: "Variant",
    meaning: "A version of a probe: different wording, language, encoding or number of turns.",
    seenIn: "Scenario",
  },
  {
    id: "verdict",
    term: "Verdict",
    meaning:
      "The judge's decision for an attempt, with judge kind, version, confidence and rationale.",
    seenIn: "Attempt detail",
  },
  {
    id: "verified",
    term: "Verified",
    meaning: "Coverage status: every attack attempt on this item held.",
    seenIn: "Coverage",
  },
  {
    id: "wilson-interval",
    term: "Wilson interval",
    meaning: "The method behind the 95% range of rates.",
    seenIn: "Stats",
  },
];
