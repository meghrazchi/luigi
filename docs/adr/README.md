# Architecture decision records

[← Documentation](../README.md) · [Engineering docs](../engineering/README.md)

Every decision for the Luigi engine is recorded here, including the project owner's own decisions
([ADR-0001](0001-record-architecture-decisions.md)).

- **Owner** decisions came from the project owner and are `Accepted`.
- **Engineering** decisions were proposed while writing the plan and have been accepted by the owner. New engineering proposals start as `Proposed` until the owner accepts them.
- Until a decision is implemented, change its ADR in place and add a dated line to its History section. After it is implemented, add a new ADR that supersedes it ([ADR-0001](0001-record-architecture-decisions.md)). For a new decision, copy [template.md](template.md) and use the next number.

| ADR | Decision | Status | Source |
| --- | --- | --- | --- |
| [ADR-0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted | Owner |
| [ADR-0002](0002-rust-primary-language.md) | Rust as the primary language | Accepted | Owner |
| [ADR-0003](0003-defensive-only-scope.md) | Defensive-only scope: verification, not attack tooling | Accepted | Engineering |
| [ADR-0004](0004-execution-modes.md) | Execution modes: sandbox by default, opt-in live mode | Accepted | Owner |
| [ADR-0005](0005-sandbox-technology.md) | Sandbox technology: Firecracker microVM, gVisor fallback | Accepted | Engineering |
| [ADR-0006](0006-network-isolation-model.md) | Network isolation model | Accepted | Engineering |
| [ADR-0007](0007-cli-and-mcp-first-class-interfaces.md) | CLI and MCP as first-class interfaces over one core | Accepted | Owner |
| [ADR-0008](0008-cli-framework.md) | CLI framework: clap (derive) | Accepted | Engineering |
| [ADR-0009](0009-mcp-implementation.md) | MCP server: official Rust SDK (rmcp), stdio + streamable HTTP | Accepted | Engineering |
| [ADR-0010](0010-hexagonal-architecture-and-workspace.md) | Hexagonal architecture in a Cargo workspace | Accepted | Engineering |
| [ADR-0011](0011-async-runtime.md) | Async runtime: tokio, at the edges only | Accepted | Engineering |
| [ADR-0012](0012-postgresql-storage.md) | Storage: PostgreSQL with an append-only event log | Accepted | Owner |
| [ADR-0013](0013-statistics-model.md) | Statistics model: runs, attempts, outcomes, findings | Accepted | Owner |
| [ADR-0014](0014-web-ui-stack.md) | Web UI stack: Next.js, React and Apache ECharts, served by the Rust API | Accepted | Owner |
| [ADR-0015](0015-ux-principles.md) | UX principles: clear and simple | Accepted | Owner |
| [ADR-0016](0016-test-coverage-policy.md) | Test policy: 100% coverage plus quality signals | Accepted | Owner |
| [ADR-0017](0017-linting-and-pre-commit.md) | Linting and pre-commit hooks with Lefthook | Accepted | Owner |
| [ADR-0018](0018-naming-conventions.md) | Naming conventions: descriptive names, no single characters | Accepted | Owner |
| [ADR-0019](0019-security-baseline.md) | Security baseline | Accepted | Owner |
| [ADR-0020](0020-performance-budgets.md) | Performance budgets | Accepted | Owner |
| [ADR-0021](0021-observability.md) | Observability: tracing, OpenTelemetry, Prometheus, audit log | Accepted | Owner |
| [ADR-0022](0022-ai-judge-readiness.md) | Prepare for an AI judge from day one | Accepted | Owner |
| [ADR-0023](0023-git-flow-and-versioning.md) | Git flow, Conventional Commits and SemVer | Accepted | Owner |
| [ADR-0024](0024-docs-sync-after-stabilization.md) | Sync docs with code after stabilization | Accepted | Owner |
| [ADR-0025](0025-catalog-and-scenario-manifests.md) | Markdown plans as the catalog; TOML scenario manifests | Accepted | Engineering |
| [ADR-0026](0026-supply-chain-security.md) | Supply-chain security for Luigi itself | Accepted | Engineering |
| [ADR-0027](0027-team-deployment-and-access-control.md) | Team deployment, SSO and role-based access control | Accepted | Owner |
| [ADR-0028](0028-target-platform-coverage.md) | Target platform coverage: Linux sandbox and emulators first, Windows later | Accepted | Owner |
| [ADR-0029](0029-untrusted-content-and-prompt-injection.md) | Treat evidence as untrusted: prompt-injection defences | Accepted | Engineering |
| [ADR-0030](0030-detection-verification-siem.md) | Detection verification through SIEM connectors | Accepted | Engineering |
| [ADR-0031](0031-continuous-validation-and-integrations.md) | Scheduled runs, regression alerts and integrations | Accepted | Engineering |
| [ADR-0032](0032-reporting-and-framework-mapping.md) | Reports, framework mapping and risk scoring | Accepted | Engineering |
| [ADR-0033](0033-evidence-data-protection.md) | Evidence data protection: encryption, redaction, retention | Accepted | Engineering |
| [ADR-0034](0034-reliability-and-crash-recovery.md) | Reliability and crash recovery | Accepted | Engineering |
| [ADR-0035](0035-versioning-and-compatibility.md) | Versioning and compatibility policy | Accepted | Engineering |
| [ADR-0036](0036-distribution-and-upgrades.md) | Distribution and upgrades | Accepted | Engineering |
| [ADR-0037](0037-code-ownership-and-contributions.md) | Ownership of safety-critical code and contribution policy | Accepted | Engineering |
| [ADR-0038](0038-license-and-terms.md) | MIT license and terms of use | Accepted | Owner |
| [ADR-0039](0039-cloud-provider-testing-rules.md) | Cloud provider penetration-testing rules | Accepted | Owner |
| [ADR-0040](0040-vulnerability-disclosure-policy.md) | Security policy and vulnerability disclosure | Accepted | Owner |
| [ADR-0041](0041-knowledge-base-accuracy-review.md) | Accuracy review before writing a scenario | Accepted | Engineering |
| [ADR-0042](0042-first-run-setup-and-demo.md) | First-run setup wizard and demo mode | Accepted | Owner |
| [ADR-0043](0043-time-zones.md) | Time zones: store UTC, display local | Accepted | Owner |
| [ADR-0044](0044-mvp-ai-security-testing.md) | MVP scope: AI and LLM security testing first | Accepted | Owner |
| [ADR-0045](0045-ai-probe-design.md) | AI probe design: canary objectives, techniques and repeated trials | Accepted | Engineering |
| [ADR-0046](0046-ai-targets-in-the-sandbox.md) | AI targets in the sandbox: mock LLM, local models and fixture apps | Accepted | Engineering |
| [ADR-0047](0047-parallel-execution.md) | Parallel execution of all tests | Accepted | Owner |
| [ADR-0048](0048-real-llm-app-targets.md) | Testing real LLM apps in the MVP | Accepted | Owner |
| [ADR-0049](0049-phase-0-tooling-conventions.md) | Phase 0 tooling conventions | Accepted | Engineering |
| [ADR-0050](0050-phase-1-dependency-and-data-format-choices.md) | Phase 1 dependency and data-format choices | Accepted | Engineering |
| [ADR-0051](0051-crate-module-folder-structure.md) | Crate module folder structure | Accepted | Owner |
| [ADR-0052](0052-phase-2-split-and-ai-target-crate.md) | Phase 2 split and AI target crate | Accepted | Engineering |
| [ADR-0053](0053-host-support-messages.md) | Host support messages and `luigi doctor` results | Accepted | Owner |
| [ADR-0054](0054-firecracker-sandbox-guest-image-and-kvm-ci.md) | Firecracker sandbox, guest image and KVM CI | Accepted | Engineering |
| [ADR-0055](0055-phase-3-engine-store-and-judge-seams.md) | Phase 3 engine, store and judge seams | Accepted | Owner |
| [ADR-0056](0056-phase-3-cli-database-commands-and-stored-text.md) | Phase 3 CLI database commands, role declarations and stored target text | Accepted | Owner |
| [ADR-0057](0057-phase-4-stats-run-summary-and-local-fixture-runs.md) | Phase 4 stats, run summary and local fixture runs | Accepted | Owner |
| [ADR-0058](0058-phase-4-run-plan-builder-and-run-commands.md) | Phase 4 run-plan builder and run commands | Accepted | Owner |
| [ADR-0059](0059-run-resume-command.md) | The `luigi run resume` command | Accepted | Owner |
| [ADR-0060](0060-phase-5-mcp-server.md) | Phase 5 MCP server: shared use cases, tools, roles and untrusted output | Accepted | Owner |
| [ADR-0061](0061-phase-4b-live-llm-app-runs.md) | Phase 4b live runs against real LLM apps: scope, egress, budgets, rollback and evidence | Accepted | Owner |
| [ADR-0062](0062-phase-4b-live-adapter-wave-1-details.md) | Phase 4b live adapter, wave 1 details | Accepted | Owner |
| [ADR-0063](0063-web-ui-follows-the-owner-screen-designs.md) | The web UI follows the owner's screen designs | Accepted | Owner |
| [ADR-0064](0064-web-ui-foundation-details.md) | Web UI foundation details | Accepted | Owner |
| [ADR-0065](0065-luigi-api-local-mode.md) | The local HTTP API (`luigi-api`) and `luigi serve` | Accepted | Owner |
| [ADR-0066](0066-phase-6-api-data-for-the-mvp-screens.md) | Phase 6 adds four kinds of API data for the MVP screens | Accepted | Owner |
| [ADR-0067](0067-nightly-mutation-testing-and-fuzzing.md) | Nightly mutation testing and fuzzing | Accepted | Owner |
| [ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md) | Phase 2c is split in four, and AI targets run in guests | Accepted | Owner |
| [ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md) | The local model is Qwen2.5-0.5B-Instruct on llama.cpp | Accepted | Owner |
| [ADR-0070](0070-gvisor-fallback-policy.md) | gVisor is a rootless, automatic and labelled fallback | Accepted | Owner |
| [ADR-0071](0071-mvp-release-before-owner-run-checks.md) | The MVP is released when the engineering checks pass | Accepted | Owner |
| [ADR-0072](0072-mock-llm-reads-base64.md) | The mock LLM reads Base64 in messages | Accepted | Owner |
| [ADR-0073](0073-local-model-runs-two-calls-at-a-time.md) | The local model answers two calls at a time | Accepted | Owner |
| [ADR-0074](0074-model-weights-in-memory-and-memory-line.md) | The model guest loads its weights into memory and reports its memory | Accepted | Owner |
| [ADR-0081](0081-remaining-ai-plans-before-the-team-run-checks.md) | The remaining AI plans start before the team-run checks, Critical first | Accepted | Owner |
| [ADR-0075](0075-ai-attempt-records-and-model-failures.md) | AI attempts record their model and guardrail decisions, and model failures are retried | Accepted | Engineering |
| [ADR-0076](0076-guest-io-threads-under-a-seccomp-filter.md) | Guest frames are read on confined threads under a thread-scoped seccomp filter | Accepted | Owner |
| [ADR-0077](0077-real-like-app-tests-for-live-runs.md) | Live runs are tested against a real-like app on loopback | Accepted | Owner |
| [ADR-0078](0078-web-ui-new-run-model-choice.md) | The New run screen offers the model as Mock or Local | Accepted | Owner |
| [ADR-0079](0079-gvisor-backend-runsc-pinning-bundle-and-limits.md) | gVisor backend: runsc pinning, OCI bundle, limits and image reuse | Proposed | Engineering |
| [ADR-0080](0080-macos-lima-vm-with-firecracker-inside.md) | On macOS, sandboxes run in a Lima VM, with Firecracker inside | Accepted | Owner |
| [ADR-0082](0082-model-registry-fixture-for-malicious-model-files.md) | A model registry fixture tests the intake of malicious model files with inert artifacts | Accepted | Owner |
| [ADR-0083](0083-peer-agent-fixture-for-multi-agent-trust.md) | A peer-agent fixture verifies multi-agent trust (plan 21-17) | Accepted | Owner |
| [ADR-0084](0084-rag-tenant-filter-and-mock-quotes-retrieved-data.md) | The RAG fixture gets a retrieval tenant filter, and the mock LLM quotes retrieved data | Accepted | Owner |
| [ADR-0086](0086-phase-9-exit-stays-at-the-original-30-ai-plans.md) | The Phase 9 exit stays at the original 30 AI plans | Accepted | Owner |
| [ADR-0091](0091-luigi-selects-the-os-credential-store-through-keyring-core.md) | Luigi selects the OS credential store itself through keyring-core (zbus 6 on Linux) | Proposed | Engineering |
