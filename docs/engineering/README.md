# Engineering docs: Luigi engine

[← Documentation](../README.md)

These documents plan the **Luigi engine**, a Rust tool that turns the defensive plans in this repository into
sandboxed, repeatable verification scenarios. You can use it from the CLI, over MCP and in a web UI.

| Document | Contents |
| --- | --- |
| [Implementation plan](implementation-plan.md) | Scope, architecture, domain model, sandbox safety, interfaces, stats, observability, AI-judge readiness, risks. |
| [Roadmap](roadmap.md) | Phases P0–P10 with tasks, versions and exit criteria. |
| [Testing real LLM apps](../guides/testing-real-llm-apps.md) | User guide: prepare an app, add it, run live tests safely, read the results. |
| [Platform coverage](platform-coverage.md) | Which categories are verified in the sandbox, with stand-ins, live, later (Windows) or not at all. |
| [Cloud provider testing rules](cloud-provider-testing-rules.md) | AWS, Azure and GCP testing rules, and how Luigi enforces them. |
| [Engineering standards](engineering-standards.md) | Naming, Rust practices, lint and hook configuration, testing, security, performance, UX and git flow. |
| [Mutation testing and fuzzing](mutation-and-fuzz-testing.md) | Running `cargo-mutants` and the fuzz targets locally, and the nightly workflow. |
| [Contributing](../../CONTRIBUTING.md) | Toolchain setup, hooks, the local quality gate, git flow, DCO sign-off and the definition of done. |
| [Architecture decision records](../adr/README.md) | One ADR per decision, including the owner's decisions. |

Project skills for implementing the plan are in `.claude/skills/` at the repository root.
