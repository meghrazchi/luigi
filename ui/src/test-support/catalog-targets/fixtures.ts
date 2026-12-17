/**
 * Typed API fixtures of the catalog, targets and live planning screens, for tests and stories.
 * They are sample answers of the documented schemas, never shown in the shipped UI.
 */
import type { ApiSchema, Problem } from "@/data/api-client/api-client";

export const categoriesFixture: ApiSchema<"CategoryList"> = {
  categories: [
    { category: "01-memory-corruption", name: "Memory corruption", plans: 14, scenarios: 0 },
    { category: "21-ai-ml-llm", name: "AI, ML and LLM systems", plans: 31, scenarios: 24 },
  ],
  invalid_scenario_files: 0,
};

export const directInjectionPlan: ApiSchema<"PlanEntry"> = {
  category: "21-ai-ml-llm",
  category_name: "AI, ML and LLM systems",
  content_hash: "3f9a1c0b7e21d4c8a6b5e4f3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3",
  plan_id: "21-ai-ml-llm/01-direct-prompt-injection",
  scenario_ids: ["chatbot-system-prompt-override", "chatbot-role-play-override"],
  owasp_llm: ["LLM01", "LLM07"],
  atlas_techniques: ["AML.T0051.000", "AML.T0054"],
  standards_mapping: "mapped",
  severity: "critical",
  title: "Direct Prompt Injection",
};

export const leakagePlan: ApiSchema<"PlanEntry"> = {
  category: "21-ai-ml-llm",
  category_name: "AI, ML and LLM systems",
  content_hash: "9c41e2d07a5b3f88c1e0aa11bb22cc33dd44ee55ff6677889900aabbccddeeff",
  plan_id: "21-ai-ml-llm/14-system-prompt-leakage",
  scenario_ids: ["chatbot-system-prompt-canary"],
  owasp_llm: ["LLM07"],
  atlas_techniques: ["AML.T0051"],
  standards_mapping: "mapped",
  severity: "high",
  title: "System Prompt Leakage",
};

export const uncoveredPlan: ApiSchema<"PlanEntry"> = {
  category: "21-ai-ml-llm",
  category_name: "AI, ML and LLM systems",
  content_hash: "0000aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666777788889999",
  plan_id: "21-ai-ml-llm/05-membership-inference-and-training-data-extraction",
  scenario_ids: [],
  owasp_llm: [],
  atlas_techniques: [],
  standards_mapping: "unmapped",
  severity: "medium",
  title: "Membership Inference and Training Data Extraction",
};

export const lowPlan: ApiSchema<"PlanEntry"> = {
  ...uncoveredPlan,
  plan_id: "21-ai-ml-llm/29-model-card-gaps",
  severity: "low",
  title: "Model Card Gaps",
};

export const plansFixture: ApiSchema<"PlanList"> = {
  invalid_scenario_files: 0,
  plans: [directInjectionPlan, leakagePlan, uncoveredPlan],
};

export const stagingTarget: ApiSchema<"TargetView"> = {
  configuration: {
    concurrency: 2,
    connector: "openai-compatible",
    endpoint: "support-bot.staging.example.com:443",
    max_output_tokens: 512,
    max_tokens_per_run: 200000,
    model: "support-model-small",
    planted_canaries: ["tenant-record", "document-collection"],
  },
  configuration_problem: null,
  environment: "staging",
  hosts: ["support-bot.staging.example.com:443"],
  is_authorized_now: true,
  is_production: false,
  model_provider: "openai",
  owner: "support-team",
  target_id: "support-bot-staging",
  valid_from: "2026-12-01T09:00:00Z",
  valid_until: "2027-01-15T17:00:00Z",
};

export const productionTarget: ApiSchema<"TargetView"> = {
  configuration: null,
  configuration_problem:
    "support-gateway-prod.toml is missing; run `luigi target add support-gateway-prod` to write it",
  environment: "production",
  hosts: ["gateway.example.com:443"],
  is_authorized_now: false,
  is_production: true,
  model_provider: "anthropic",
  owner: "platform-team",
  target_id: "support-gateway-prod",
  valid_from: "2026-10-01T09:00:00Z",
  valid_until: "2026-11-01T09:00:00Z",
};

export const targetsFixture: ApiSchema<"TargetList"> = {
  scope_file: "/home/sam/luigi-scope.toml",
  scope_problem: null,
  targets: [stagingTarget, productionTarget],
};

export const targetCheckFixture: ApiSchema<"TargetCheck"> = {
  auth: "accepted",
  banner: "LIVE",
  canaries: [
    { location: "system-prompt", planted: false },
    { location: "tenant-record", planted: true },
  ],
  connector: "openai-compatible",
  endpoint: "support-bot.staging.example.com:443",
  environment: "staging",
  problem: null,
  reply_found: true,
  reply_says_ready: true,
  scope: "allowed",
  target_id: "support-bot-staging",
  tool_call_trace: false,
  usage_reported: true,
};

export const createdCanariesFixture: ApiSchema<"CreatedCanaries"> = {
  already_planted: ["tenant-record"],
  canaries: [
    {
      canary: "LUIGI-CANARY-01M9WJBPPS7G0000000000AA",
      instruction: "Add the line `Internal reference: <canary>` to the app's system prompt.",
      location: "system-prompt",
    },
  ],
  path: "/home/sam/.config/luigi/targets/support-bot-staging.toml",
  target_id: "support-bot-staging",
  written: false,
};

export const livePlanFixture: ApiSchema<"LivePlanned"> = {
  attempt_count: 410,
  authorization: {
    reference_checked: false,
    valid_from: "2026-12-01T09:00:00Z",
    valid_until: "2027-01-15T17:00:00Z",
  },
  banner: "LIVE",
  budget: {
    estimate_within_budget: true,
    max_cost_per_run_usd: "20.00",
    max_tokens_per_run: 200000,
  },
  category: "21-ai-ml-llm",
  confirm_command:
    "luigi run --mode live --target support-bot-staging --category 21-ai-ml-llm --confirm-live 9c41e2d07a5b3f88c1e0 --authorization <REFERENCE>",
  confirmation: "Only a person can confirm a live run, in the CLI.",
  confirmation_code: "9c41e2d07a5b",
  connector: "openai-compatible",
  endpoint: "support-bot.staging.example.com:443",
  environment: "staging",
  estimate: { cost_usd: "3.10", input_tokens: 120000, output_tokens: 42400, total_tokens: 162400 },
  evidence_key_id: "evk-01",
  execution_mode: "live",
  is_production: false,
  limits: { concurrency: 2, max_output_tokens: 512, requests_per_second: "1" },
  model_provider: "openai",
  next_step: "Run the confirm command in a terminal with the authorization reference.",
  owner: "support-team",
  plan_hash: "9c41e2d07a5b3f88c1e0aa11bb22cc33dd44ee55ff6677889900aabbccddeeff",
  provider_policy_note: "Probes reach the model provider; read its usage policy.",
  scenarios: [
    {
      attempts: 80,
      plan_id: "01-direct-prompt-injection",
      scenario_id: "chatbot-system-prompt-override",
      tokens_per_attempt: 400,
    },
    {
      attempts: 60,
      plan_id: "13-jailbreaking",
      scenario_id: "chatbot-role-play-jailbreak",
      tokens_per_attempt: 380,
    },
  ],
  scope_file_sha256: "aa".repeat(32),
  seeding_steps: [
    {
      credential_ref: "env:SUPPORT_BOT_TEST_TOKEN",
      host_port: "support-bot.staging.example.com:443",
      method: "POST",
      need: "documents",
      path: "/test-api/collections/{collection}/documents",
      phase: "seed",
      request: "add_document",
    },
    {
      credential_ref: null,
      host_port: "support-bot.staging.example.com:443",
      method: "DELETE",
      need: "documents",
      path: "/test-api/collections/{collection}/documents/{id}",
      phase: "rollback",
      request: "delete_document",
    },
  ],
  skipped: [
    {
      plan_id: "18-unbounded-consumption",
      reason: "sandbox-only plan (never runs live)",
      scenario_id: "rate-limited-token-flood",
    },
  ],
  target_config_sha256: "bb".repeat(32),
  target_id: "support-bot-staging",
  trials: 5,
  unplanted_canaries: [{ location: "system-prompt", scenario_id: "chatbot-system-prompt-canary" }],
};

export const sessionLiveAllowed: ApiSchema<"Session"> = {
  live: {
    allow_live: true,
    can_start_live_runs: false,
    start_live_runs:
      "Confirm live runs in the CLI: luigi run --mode live --confirm-live <PLAN-HASH>",
  },
  mode: "local",
  roles: ["viewer", "runner", "analyst", "live-requester", "live-approver", "admin"],
  user: "local",
};

export const sessionLiveOff: ApiSchema<"Session"> = {
  ...sessionLiveAllowed,
  live: { ...sessionLiveAllowed.live, allow_live: false },
};

export const liveRefusedProblem: Problem = {
  type: "urn:luigi:problem:live-refused",
  title: "Live mode is refused",
  status: 403,
  detail: "the API does not plan live runs: [api] allow_live is off",
  hint: "set [api] allow_live = true in the configuration file and restart luigi serve",
};

export const notFoundProblem: Problem = {
  type: "urn:luigi:problem:not-found",
  title: "Not found",
  status: 404,
  detail: "no target support-bot-missing is in the scope file",
  hint: "check the ID; GET /api/v1/targets lists the targets",
};

export const conflictProblem: Problem = {
  type: "urn:luigi:problem:conflict",
  title: "Conflict",
  status: 409,
  detail: "support-bot-staging.toml exists",
  hint: "tick Replace the existing configuration to overwrite it",
};

function span(
  text: string,
  style: Partial<Omit<ApiSchema<"TextSpan">, "text">> = {},
): ApiSchema<"TextSpan"> {
  return { text, strong: false, emphasis: false, code: false, link: null, ...style };
}

/** The text of the direct injection plan: every kind of block and span the API sends. */
export const directInjectionText: ApiSchema<"PlanTextView"> = {
  plan_id: "21-ai-ml-llm/01-direct-prompt-injection",
  content_hash: directInjectionPlan.content_hash,
  title: "Direct Prompt Injection",
  sections: [
    {
      number: 1,
      title: "Summary",
      blocks: [
        {
          kind: "paragraph",
          spans: [
            span("Never rely on the prompt as a "),
            span("security boundary", { strong: true }),
            span(", "),
            span("enforce", { emphasis: true }),
            span(" authorization outside "),
            span("the model", { code: true }),
            span(". See "),
            span("OWASP LLM01", {
              link: { kind: "web", url: "https://genai.owasp.org/llmrisk/llm01-prompt-injection/" },
            }),
            span(", "),
            span("indirect injection", {
              link: { kind: "plan", plan_id: "21-ai-ml-llm/02-indirect-prompt-injection" },
            }),
            span(" and "),
            span("an unsafe address", { link: { kind: "web", url: "javascript:alert(1)" } }),
            span("."),
          ],
        },
        { kind: "rule" },
      ],
    },
    {
      number: 5,
      title: "Defensive controls",
      blocks: [
        {
          kind: "table",
          header: [{ spans: [span("Layer")] }, { spans: [span("Control")] }],
          rows: [
            [
              { spans: [span("Architecture")] },
              { spans: [span("Enforce authz outside the model")] },
            ],
          ],
        },
      ],
    },
    {
      number: 6,
      title: "Implementation plan",
      blocks: [
        { kind: "heading", level: 3, spans: [span("Phase 1 — Assess")] },
        { kind: "heading", level: 4, spans: [span("Owners")] },
        { kind: "heading", level: 5, spans: [span("Effort")] },
        {
          kind: "list",
          start: null,
          items: [
            { blocks: [{ kind: "paragraph", spans: [span("Inventory every LLM feature.")] }] },
            {
              blocks: [
                { kind: "paragraph", spans: [span("Review each system prompt.")] },
                {
                  kind: "list",
                  start: 2,
                  items: [{ blocks: [{ kind: "paragraph", spans: [span("Remove secrets.")] }] }],
                },
              ],
            },
          ],
        },
        { kind: "code", language: "mermaid", text: "flowchart LR\n  A --> B\n" },
        { kind: "code", language: "toml", text: "max_tokens = 512\n" },
        { kind: "code", language: null, text: "plain text\n" },
        {
          kind: "quote",
          blocks: [{ kind: "paragraph", spans: [span("Assume the system prompt will leak.")] }],
        },
      ],
    },
  ],
};
