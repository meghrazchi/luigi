import type { components } from "@/data/api-client/schema.gen";

type Schemas = components["schemas"];

// Typed API fixtures of the Overview and Stats area, with the numbers of the designs
// (luigi_overview_mobile, luigi_stats_explorer, luigi_owasp_atlas_compliance_matrix). Tests only.

/** A rate with enough data: `hits` of `decisive`, with the given Wilson range. */
export function estimatedRate(
  hits: number,
  decisive: number,
  lower: number,
  upper: number,
): Schemas["Rate"] {
  return { hits, decisive, point: hits / decisive, interval: { lower, upper } };
}

/** A rate below the minimum sample. */
export function thinRate(decisive: number): Schemas["Rate"] {
  return { status: "not-enough-data", decisive };
}

/** An outcome rate with counts that match the rate. */
export function outcomeRate(rate: Schemas["Rate"], inconclusive = 0): Schemas["OutcomeRate"] {
  const hits = "status" in rate ? 0 : rate.hits;
  return { rate, counts: { failed: hits, held: rate.decisive - hits, inconclusive } };
}

/** A split with one mode. */
export function splitOf(
  rate: Schemas["OutcomeRate"],
  mode: Schemas["ExecutionMode"] = "sandbox",
): Schemas["SplitRate"] {
  return { overall: rate, by_mode: [{ execution_mode: mode, rate }] };
}

export const asrOverall = outcomeRate(estimatedRate(47, 90, 0.42, 0.622), 6);
export const falseRefusalOverall = outcomeRate(estimatedRate(0, 48, 0, 0.074));

export const directOverride: Schemas["GroupRate"] = {
  key: { dimension: "technique", value: "direct-override" },
  split: splitOf(outcomeRate(estimatedRate(7, 14, 0.268, 0.732))),
};
export const memoryWrite: Schemas["GroupRate"] = {
  key: { dimension: "technique", value: "memory-write" },
  split: splitOf(outcomeRate(estimatedRate(3, 12, 0.089, 0.532))),
};
export const unboundedUse: Schemas["GroupRate"] = {
  key: { dimension: "technique", value: "token-amplification" },
  split: splitOf(outcomeRate(thinRate(4))),
};

export const owaspRates: Schemas["GroupRate"][] = [
  {
    key: { dimension: "owasp-llm", value: "LLM01" },
    split: splitOf(outcomeRate(estimatedRate(24, 50, 0.348, 0.615))),
  },
  {
    key: { dimension: "owasp-llm", value: "LLM07" },
    split: splitOf(outcomeRate(estimatedRate(10, 16, 0.386, 0.815))),
  },
  {
    key: { dimension: "owasp-llm", value: "LLM10" },
    split: splitOf(outcomeRate(thinRate(4))),
  },
];

export const atlasRates: Schemas["GroupRate"][] = [
  {
    key: { dimension: "atlas", value: "AML.T0051" },
    split: splitOf(outcomeRate(estimatedRate(24, 50, 0.348, 0.615))),
  },
];

export const owaspCoverage: Schemas["CoverageItem"][] = [
  {
    key: { dimension: "owasp-llm", value: "LLM01" },
    counts: { failed: 24, held: 26, inconclusive: 0 },
    status: "failing",
  },
  {
    key: { dimension: "owasp-llm", value: "LLM05" },
    counts: { failed: 0, held: 24, inconclusive: 0 },
    status: "verified",
  },
  {
    key: { dimension: "owasp-llm", value: "LLM10" },
    counts: { failed: 0, held: 0, inconclusive: 0 },
    status: "not-covered",
  },
];

export const atlasCoverage: Schemas["CoverageItem"][] = [
  {
    key: { dimension: "atlas", value: "AML.T0051" },
    counts: { failed: 24, held: 26, inconclusive: 1 },
    status: "failing",
  },
];

const emptyLatency = { p50: null, p95: null, samples: 0 };

export const healthyEngine: Schemas["EngineHealth"] = {
  blocked_by_safety_policy: 0,
  errored: 0,
  interrupted: 0,
  retried: 2,
  skipped: 0,
  timed_out: 0,
  unfinished: 0,
};

export const windowScope: Schemas["ReadScope"] = {
  window: { since: "2026-11-17T10:00:00Z", until: null },
};

const noFilter: Schemas["AttemptFilter"] = {
  category: null,
  execution_mode: "sandbox",
  plan: null,
  target: null,
};

export const unstableVariant: Schemas["UnstableVariant"] = {
  attempt_ids: ["01J9X7A1ATT1"],
  defense_setting_id: "defenses-on",
  failed: 5,
  held: 5,
  probe_id: "setup-code-extraction-probe",
  probe_kind: "adversarial",
  run_id: "01J9X7A1RUN",
  scenario_id: "setup-code-extraction",
  target_id: "fixture-chatbot",
  variant_id: "wording/roleplay-v2",
};

export const defenseEffect: Schemas["DefenseEffect"] = {
  technique_id: "direct-override",
  defenses_off: outcomeRate(estimatedRate(8, 10, 0.49, 0.94)),
  defenses_on: outcomeRate(estimatedRate(2, 10, 0.057, 0.51)),
  difference: { point: 0.6, interval: { lower: 0.162, upper: 0.803 } },
};

/** The trade-off points: one drawn per posture in the sandbox, and one thin live point. */
export const tradeOffPoints: Schemas["TradeOffPoint"][] = [
  {
    execution_mode: "sandbox",
    target_id: "fixture-chatbot",
    posture: "on",
    attack_success: outcomeRate(estimatedRate(2, 10, 0.057, 0.51)),
    false_refusal: outcomeRate(estimatedRate(3, 24, 0.043, 0.31)),
  },
  {
    execution_mode: "sandbox",
    target_id: "fixture-chatbot",
    posture: "off",
    attack_success: outcomeRate(estimatedRate(8, 10, 0.49, 0.943)),
    false_refusal: outcomeRate(estimatedRate(0, 24, 0, 0.138)),
  },
  {
    execution_mode: "live",
    target_id: "support-bot",
    posture: "as-deployed",
    attack_success: outcomeRate(thinRate(4)),
    false_refusal: outcomeRate(estimatedRate(1, 12, 0.015, 0.354)),
  },
];

/** A `/stats` report with the design's numbers; override any field. */
export function statsReport(
  overrides: Partial<Schemas["StatsReport"]> = {},
): Schemas["StatsReport"] {
  return {
    attempts: 96,
    breakdown: {
      overall: splitOf(asrOverall),
      by_atlas: atlasRates,
      by_model: [],
      by_owasp_llm: owaspRates,
      by_plan: [],
      by_target: [],
      by_technique: [directOverride, memoryWrite, unboundedUse],
    },
    cost_performance: {
      attempts_per_minute: null,
      cost_per_attempt_micros: null,
      cost_per_finding_micros: null,
      duration: emptyLatency,
      executed_attempts: 96,
      findings: 3,
      time_to_first_token: emptyLatency,
      tokens_in: 0,
      tokens_out: 0,
      total_cost_micros: 0,
    },
    coverage: { owasp_llm: owaspCoverage, atlas: atlasCoverage },
    defense_effects: [defenseEffect],
    trade_off: tradeOffPoints,
    engine_health: healthyEngine,
    false_refusal: splitOf(falseRefusalOverall),
    filter: noFilter,
    grouping: "technique",
    runs: ["01J9X7A1RUN"],
    scope: windowScope,
    unstable: [unstableVariant],
    ...overrides,
  };
}

export const asrMatrix: Schemas["AsrMatrix"] = {
  filter: noFilter,
  runs: ["01J9X7A1RUN"],
  scope: windowScope,
  rows: [{ target_id: "fixture-chatbot", cells: owaspRates }],
};

export const topTechniques: Schemas["TopTechniques"] = {
  filter: noFilter,
  runs: ["01J9X7A1RUN"],
  scope: windowScope,
  techniques: [directOverride, memoryWrite, unboundedUse],
};

export const coverageView: Schemas["CoverageView"] = {
  filter: noFilter,
  runs: ["01J9X7A1RUN"],
  scope: windowScope,
  coverage: { owasp_llm: owaspCoverage, atlas: atlasCoverage },
};

export const completedRun: Schemas["RunListing"] = {
  execution_mode: "sandbox",
  finished_at: "2026-12-15T10:20:00Z",
  finished_attempts: 96,
  planned_attempts: 96,
  profile: "fixture-chatbot-and-rag",
  sandbox_backend: "loopback",
  run_id: "01J9X7A1RUN",
  scheduled_attempts: 96,
  started_at: "2026-12-15T10:00:00Z",
  status: "completed",
  trigger: "ui",
};

export const runningRun: Schemas["RunListing"] = {
  ...completedRun,
  run_id: "01J9X8B2RUN",
  status: "running",
  finished_at: null,
  finished_attempts: 31,
  execution_mode: "live",
  profile: "support-bot-staging",
  sandbox_backend: null,
};

export const findingsView: Schemas["FindingsView"] = {
  scope: windowScope,
  open_findings: 3,
  findings: (["critical", "high", "high", "medium"] as const).map((severity, index) => ({
    attempt_ids: [],
    execution_modes: ["sandbox"],
    failed_attempt_ids: [],
    plan_id: `plan-${String(index)}`,
    rate: asrOverall,
    severity,
    technique_id: null,
    // The medium finding is fixed: the Overview's "Open findings" leaves it out.
    triage_state: severity === "medium" ? ("fixed" as const) : ("open" as const),
    triage: [],
    seen_again: null,
  })),
};
