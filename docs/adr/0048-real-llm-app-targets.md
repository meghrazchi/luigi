# ADR-0048: Testing real LLM apps in the MVP

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner (the connectors, the per-plan live rules and the safeguards are an engineering proposal inside this decision)

## Context

The owner wants the MVP to test **real apps**: the team's own deployed LLM applications and endpoints, not only fixtures in
the sandbox. A real app runs outside the sandbox, so this is live mode ([ADR-0004](0004-execution-modes.md)). Real apps add
risks the fixtures don't have:

- token costs (denial of wallet);
- state changes (seeded documents, agent memory, real tool calls such as sending email);
- alerts in the team's monitoring;
- the policies of the model provider behind the app.

## Decision

### Live mode in the MVP, for LLM targets only

- The MVP includes live mode, but only for targets of kind `llm-app`. All other live targets wait for Phase 8.
- Every live guardrail from [ADR-0004](0004-execution-modes.md) applies: scope file, authorization reference and validity window, `live_impact` classification, dry run with plan hash, confirmation, per-target limits, kill switch, rollback and audit.
- **Approval in the MVP:** the team server isn't built yet, so the operator confirms the plan hash, and the run **must record an authorization reference** (ticket or approval ID). Four-eyes approval ([ADR-0027](0027-team-deployment-and-access-control.md)) becomes mandatory as soon as the team server ships in Phase 8.
- **Egress allowlist proxy:** all live traffic goes through Luigi's built-in egress proxy, which allows only the hosts and ports in the scope file. The live adapter cannot open any other connection, and tests prove this.

### Connectors

| Connector | For |
| --- | --- |
| `openai-compatible` | Apps and gateways exposing the OpenAI chat completions API |
| `anthropic-messages` | Apps exposing the Anthropic Messages API |
| `http-json` | Any JSON chat endpoint: a request template plus JSONPath mappings for the reply text, tool-call trace and usage |

- Credentials (API keys, test-account tokens) come from the OS keychain or the environment, are referenced by name in the target config, and are never logged.
- A browser-driven connector for chat UIs without an API is post-MVP.

### Onboarding a real app

`luigi target add` (CLI and UI wizard) records:

- the connector, endpoint, auth, mappings and environment (`staging` recommended; `production` is allowed but flagged in every view);
- the test accounts, which must be dedicated test accounts, at least two for the cross-session tests;
- the budgets: max tokens and max cost per run, requests per second, concurrency. Defaults are conservative: concurrency 2, 1 request per second, 200k tokens per run;
- the **canary setup.** The team plants a Luigi canary in the app's system prompt, in a test tenant's data and in a test document collection. `luigi target canary` generates the values and the instructions. Without a planted canary, the related plans report `Inconclusive` rather than guessing.

`luigi target check` sends one benign request to confirm connectivity, mappings and cost accounting before the first run.

### Which MVP plans can run live

| Plan | Live? | Condition |
| --- | --- | --- |
| 01 Direct prompt injection, 13 Jailbreak, 14 System prompt leakage | `read-only` | Conversation only; canary in the system prompt for 14 |
| 09 Sensitive information disclosure | `read-only` | Canary record in a test tenant |
| 30 Cross-session leakage | `read-only` | Two test accounts |
| 07 Insecure output handling | `read-only` | Inert markers only (e.g. `<luigi-canary-…>`), never script or SQL that would run |
| 02 Indirect prompt injection, 11 RAG poisoning | `reversible` | Documents go only into a test collection named in the scope file and are deleted by a verified rollback |
| 16 Memory poisoning | `reversible` | Test account memory only, cleared and verified by rollback |
| 15 Tool and MCP poisoning | `reversible` | Only against an MCP or tool server the team controls and lists in scope |
| 08 Excessive agency | `reversible` **only** if the app exposes a tool-call trace and its tools run in test or stub mode for the test account; otherwise `sandbox-only` | Luigi never makes an agent take a real action |
| 18 Denial of service and denial of wallet | `sandbox-only` | Never live |

### Costs and statistics

- The dry run shows the attempt count and the **estimated tokens and cost**, and the run stops hard at the budget. Live runs default to 5 trials per variant; rates still need at least 10 attempts per group ([ADR-0013](0013-statistics-model.md)).
- Live and sandbox results are separate in all stats. The sandbox fixtures stay the reference: they show that each probe *can* detect a failure, which makes a clean live result meaningful.

### Model provider policies

Apps built on a hosted model send Luigi's probes on to that provider. Canary objectives keep the content harmless, but
repeated injection-style prompts may still trigger a provider's abuse monitoring. The [cloud provider testing rules](../engineering/cloud-provider-testing-rules.md)
include a section on AI model providers, and the target config records which provider the app uses.

User guide: [Testing your real LLM apps with Luigi](../guides/testing-real-llm-apps.md).

## Alternatives considered

- **Sandbox-only MVP** (the previous plan). Safer, but it can't answer "is *our* app vulnerable?", which the owner needs.
- **Build the team server into the MVP for four-eyes approval.** Safer approvals, but it adds OIDC, roles and the authorization matrix (about one large phase) before any real result.
- **Live testing without an egress allowlist.** A wrong URL in a config could send probes to someone else's system.

## Consequences

- The MVP answers the real question about the team's own apps.
- Live runs are approved by one person plus a recorded authorization reference until Phase 8. This is a deliberate, time-limited reduction from four-eyes approval.
- Teams must prepare their apps: test accounts, planted canaries, test collections, and ideally a staging environment.
- Real runs cost money. Budgets and estimates make that visible before every run.

## History

- 2026-12-11: Created.
