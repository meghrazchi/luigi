# ADR-0044: MVP scope: AI and LLM security testing first

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants to start with AI penetration testing, finish an MVP with full tests, and add other test categories afterwards. Category 21 (AI, ML & LLM) has 30 plans: 1 Critical, 25 High, 4 Medium.

## Decision

- The **MVP** verifies the AI and LLM controls in 12 plans that can be tested by sending prompts and inputs to a running LLM application:

  | Plan | OWASP LLM Top 10 (2025) |
  | --- | --- |
  | 01 Direct prompt injection | LLM01 |
  | 02 Indirect prompt injection | LLM01 |
  | 07 Insecure LLM output handling | LLM05 |
  | 08 Excessive agency in AI agents | LLM06 |
  | 09 Sensitive information disclosure | LLM02 |
  | 11 RAG data poisoning | LLM04, LLM08 |
  | 13 Jailbreaking and guardrail bypass | LLM01 |
  | 14 System prompt leakage | LLM07 |
  | 15 Tool and MCP server poisoning | LLM01, LLM06 |
  | 16 Agent memory poisoning | LLM04 |
  | 18 Model denial of service and denial of wallet (sandbox only) | LLM10 |
  | 30 Cross-session and cross-tenant context leakage | LLM02 |

- **MVP targets:** fixture apps in the sandbox ([ADR-0046](0046-ai-targets-in-the-sandbox.md)) **and the team's real LLM apps** in live mode ([ADR-0048](0048-real-llm-app-targets.md)). The fixtures prove each probe can detect a failure; the real apps answer whether the team's own apps are vulnerable.
- The MVP ships the engine end to end: catalog, sandbox, parallel execution ([ADR-0047](0047-parallel-execution.md)), full logging in PostgreSQL ([ADR-0012](0012-postgresql-storage.md)), rule judge, AI security stats ([ADR-0013](0013-statistics-model.md)), CLI, MCP and web UI, at 100% test coverage.
- **After the MVP:** AI judge, team server with four-eyes approval and live mode for other target kinds, the remaining 18 AI plans, then other categories following [platform-coverage.md](../engineering/platform-coverage.md).
- Training-time attacks (03, 05, 06, 19, 20, 21, 28) need ML pipelines and compute. They come after the runtime plans.

## Alternatives considered

Starting with all categories (too broad for an MVP); starting with web or API (the owner chose AI).

## Consequences

A focused, demonstrable MVP. Other categories wait, but they reuse everything the MVP builds. AI stats need repeated trials, because model outputs are non-deterministic.

## History

- 2026-12-11: Added testing of real LLM apps in live mode to the MVP (owner decision).
- 2026-12-11: Created.
