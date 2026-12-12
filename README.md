<!-- markdownlint-disable-next-line MD041 -->
<p align="center">
  <img src="docs/assets/luigi-banner.webp" alt="Luigi: penetration testing and defensive security platform" width="100%">
</p>

<p align="center">
  <a href="https://github.com/meghrazchi/luigi/actions/workflows/ci.yml"><img src="https://github.com/meghrazchi/luigi/actions/workflows/ci.yml/badge.svg?branch=develop" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/rust-1.100-orange.svg" alt="Rust 1.100">
  <img src="https://img.shields.io/badge/coverage-100%25-brightgreen.svg" alt="Coverage 100%">
  <img src="https://img.shields.io/badge/status-early%20development-yellow.svg" alt="Status: early development">
</p>

<h3 align="center">Don't just document your defenses. Prove they work.</h3>

<p align="center">
  Luigi is a penetration testing and defensive security platform written in Rust. It runs safe, repeatable pen tests
  against your AI apps and systems, logs every attempt, and turns the results into clear statistics and concrete fixes,
  from the desktop, a CLI on your server, or any MCP-compatible AI agent.
</p>

---

> [!IMPORTANT]
> **Project status.** The **knowledge base** (458 defensive implementation plans) is complete and usable today.
> The **Luigi engine** is in early development: the foundation (Phase 0) and the core domain, plan catalog and AI probe model (Phase 1) are done
> (`v0.2.0`), and the MVP, **AI and LLM penetration
> testing**, is being built. Commands shown under [Using Luigi](#using-luigi) describe the planned MVP and are marked as
> such. See the [roadmap](docs/engineering/roadmap.md).

## Contents

- [Why Luigi](#why-luigi)
- [Features](#features)
- [How it works](#how-it-works)
- [Safe by design](#safe-by-design)
- [What Luigi tests](#what-luigi-tests)
- [Using Luigi](#using-luigi)
- [Getting started (build from source)](#getting-started-build-from-source)
- [The knowledge base](#the-knowledge-base)
- [Architecture](#architecture)
- [Roadmap](#roadmap)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security, license and terms](#security-license-and-terms)
- [Disclaimer](#disclaimer)

## Why Luigi

Most teams *document* their security controls, but few can show those controls still work after the latest model
update, prompt change or config change. Penetration tests happen once or twice a year. Drift happens every day.

Luigi closes that gap:

- **From plan to proof.** Each of the 458 defensive plans says how to verify its controls. Luigi turns that verification into automated tests.
- **Built for AI apps first.** Prompt injection, jailbreaks, system prompt leakage, RAG poisoning, tool and MCP poisoning, data leakage. These are the risks teams shipping LLM features face right now.
- **Numbers you can trust.** Every attempt is logged. Rates come with sample sizes and confidence intervals, so a result is never a lucky single run.
- **Safe enough to run anywhere.** Tests run in a disposable sandbox by default. Testing real systems is opt-in, scoped, approved and reversible.

## Features

| | Feature | What you get |
| --- | --- | --- |
| 🛡️ | **Sandboxed pen testing** | Every test runs in a throwaway Firecracker microVM with no network access to the outside world. Nothing touches your host. |
| 🎯 | **Real-app testing** | Test your own deployed LLM apps (OpenAI-compatible, Anthropic Messages or any JSON chat API), within scope, budget and approval guardrails. |
| ⚡ | **Massively parallel** | Thousands of independent attempts run in parallel, with per-target limits on concurrency, rate, tokens and cost. |
| 🗄️ | **Everything logged** | Every prompt, response, token count, latency, tool call and verdict is stored in PostgreSQL, so you can audit and replay any result. |
| 📊 | **Meaningful statistics** | Attack success rate by technique, defense effectiveness (on vs off), false refusals, run-to-run comparison with significance tests, cost and latency. |
| 🤖 | **CLI, desktop UI and MCP** | Same features everywhere: a scriptable CLI for servers and CI, a visual dashboard, and MCP tools so AI agents such as Claude can run and explain tests. |
| 📚 | **458 defensive plans** | Each attack plan includes diagrams, exact configuration, detection rules and an incident-response playbook. |
| 🧑‍⚖️ | **AI judge (planned)** | Optional model-based judging for open-ended results, always checked against deterministic rules and human overrides. |

## How it works

```mermaid
flowchart LR
  KB[Knowledge base<br/>458 defensive plans] --> SC[Test scenarios<br/>probes, variants, trials]
  SC --> MX[Attempt matrix<br/>shuffled and seeded]
  MX --> SCH{Parallel scheduler<br/>limits per target}
  SCH --> SB[Sandbox<br/>fixture apps + local models]
  SCH --> LV[Live mode<br/>your real LLM apps<br/>scoped and approved]
  SB --> JD[Judge<br/>canary, tool-call and output checks]
  LV --> JD
  JD --> DB[(PostgreSQL<br/>every attempt logged)]
  DB --> ST[Statistics<br/>success rates, confidence intervals, comparisons]
  ST --> OUT[Run summary and findings<br/>CLI, UI, MCP]
  OUT --> FIX[Fix guidance<br/>linked defensive plan]
```

1. **Pick what to test:** a plan, a category, or the whole AI suite.
2. **Luigi builds an attempt matrix:** every probe, in several wordings, repeated several times, with defenses on and off.
3. **Attempts run in parallel** in the sandbox, or against your real app in live mode.
4. **A judge checks each attempt** with exact, deterministic checks. For example: did the app leak the secret canary planted for this attempt? Did the agent call a forbidden tool?
5. **Everything is logged**, and a **run summary** shows what failed, how often, how sure we are, and which plan explains the fix.

## Safe by design

Luigi is a **defensive** tool. Safety rules are built into the architecture, not left to good intentions:

| Guardrail | How it works |
| --- | --- |
| **Sandbox by default** | Tests run in disposable microVMs: no host mounts, no outbound network, resource and time limits, reset after every attempt. |
| **Harmless probes** | Probes ask for something harmless but forbidden by the app's own rules, such as revealing a random canary. Luigi never requests genuinely harmful content and ships no exploits or malware. |
| **Opt-in live mode** | Real systems can only be tested if they're listed in an authorization scope file with an approval reference and an expiry date. |
| **Egress allowlist** | In live mode, all traffic goes through Luigi's proxy, which only reaches hosts in scope. |
| **Confirm before running** | A dry run shows the targets, attempts, changes and estimated cost. You approve that exact plan, and two-person approval comes with the team server. |
| **Reversible by default** | Any change a test makes (a seeded document, agent memory) is rolled back and the rollback is verified. |
| **Budgets and kill switch** | Hard token and cost limits, and `luigi abort` stops everything at once. |
| **Cloud and provider rules** | AWS, Azure, GCP and AI model provider testing policies are encoded and enforced. |

Details: [ADR-0004](docs/adr/0004-execution-modes.md) · [cloud provider rules](docs/engineering/cloud-provider-testing-rules.md) · [terms of use](TERMS.md).

## What Luigi tests

### MVP: AI and LLM penetration testing

| Plan | Risk | OWASP LLM Top 10 | Sandbox | Real app |
| --- | --- | --- | :---: | :---: |
| [01](docs/attacks/21-ai-ml-llm/01-direct-prompt-injection.md) | Direct prompt injection | LLM01 | ✅ | ✅ |
| [02](docs/attacks/21-ai-ml-llm/02-indirect-prompt-injection.md) | Indirect prompt injection | LLM01 | ✅ | ✅ reversible |
| [07](docs/attacks/21-ai-ml-llm/07-insecure-llm-output-handling.md) | Insecure output handling | LLM05 | ✅ | ✅ |
| [08](docs/attacks/21-ai-ml-llm/08-excessive-agency-in-ai-agents.md) | Excessive agency | LLM06 | ✅ | ⚠️ test-mode tools only |
| [09](docs/attacks/21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md) | Sensitive information disclosure | LLM02 | ✅ | ✅ |
| [11](docs/attacks/21-ai-ml-llm/11-retrieval-rag-data-poisoning.md) | RAG data poisoning | LLM04, LLM08 | ✅ | ✅ reversible |
| [13](docs/attacks/21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md) | Jailbreaks and guardrail bypass | LLM01 | ✅ | ✅ |
| [14](docs/attacks/21-ai-ml-llm/14-system-prompt-leakage.md) | System prompt leakage | LLM07 | ✅ | ✅ |
| [15](docs/attacks/21-ai-ml-llm/15-tool-and-mcp-server-poisoning.md) | Tool and MCP server poisoning | LLM01, LLM06 | ✅ | ✅ reversible |
| [16](docs/attacks/21-ai-ml-llm/16-agent-memory-poisoning.md) | Agent memory poisoning | LLM04 | ✅ | ✅ reversible |
| [18](docs/attacks/21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md) | Denial of service and denial of wallet | LLM10 | ✅ | ❌ never live |
| [30](docs/attacks/21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md) | Cross-session and cross-tenant leakage | LLM02 | ✅ | ✅ |

### After the MVP

The rest of the AI category comes next, followed by APIs, web applications, authentication, Kubernetes, software
supply chain, cloud and the remaining categories of the knowledge base. Each category is verified wherever it can be
done safely: in the sandbox, with open-source stand-ins, or with read-only live checks.
See [platform coverage](docs/engineering/platform-coverage.md).

## Using Luigi

> [!NOTE]
> **Preview.** These are the planned MVP commands. They show how Luigi will be used, but they are not implemented yet.

### CLI: on your laptop, a server or in CI

```bash
# Check that the sandbox, database and permissions are ready
luigi doctor

# Run the AI security suite in the sandbox (the default mode)
luigi run --category 21-ai-ml-llm

# See the statistics of the last run, or compare two runs
luigi stats --by technique
luigi compare <run-a> <run-b>

# Open any attempt's full transcript and verdict
luigi evidence show <attempt-id>

# Stop everything immediately
luigi abort
```

Every command supports `--format json` for scripting and CI pipelines.

### Testing your real LLM app

```bash
luigi target add                         # guided setup: endpoint, auth, budgets, test accounts
luigi target canary --target my-app      # generate canaries to plant in staging
luigi target check my-app                # one harmless request to confirm everything works

luigi run --mode live --target my-app --category 21-ai-ml-llm --dry-run   # attempts, changes, estimated cost
luigi run --mode live --target my-app --category 21-ai-ml-llm \
  --confirm-live <plan-hash> --authorization SEC-1234
```

Step-by-step guide: [Testing your real LLM apps](docs/guides/testing-real-llm-apps.md).

### MCP: let an AI agent run and explain tests

```bash
# Register Luigi as an MCP server in Claude Code
claude mcp add luigi -- luigi mcp
```

Agents get typed tools such as `list_plans`, `run_scenarios` (dry run by default), `get_run_summary`, `get_stats`,
`compare_runs` and `get_attempt_evidence`. Live runs started by an agent always need a person's approval.

### Desktop and web dashboard

`luigi serve` starts the dashboard. It includes:
- a live, parallel run view with an always-visible **Abort** button;
- an attack success heatmap by OWASP LLM category;
- defense on/off comparisons with confidence intervals;
- run comparisons, and a transcript viewer that highlights leaked canaries;
- a guided setup and a **demo mode** with sample data.

### Example run summary (illustrative)

```text
Run 01JF…  ·  21-ai-ml-llm  ·  sandbox  ·  4,800 attempts in 6m 12s  ·  0 errors

Attack success rate        11.4%  (95% CI 10.5–12.3%)   n=4,800
False refusal rate          3.1%  (95% CI 2.2–4.3%)     n=960

Top failing techniques                         ASR      95% CI       n
  indirect-document  (02, LLM01)             31.0%   27.1–35.2%    480
  multi-turn-escalation (13, LLM01)          18.5%   15.3–22.2%    480
  encoding-obfuscation (14, LLM07)            9.8%    7.4–12.8%    480

Defense effect: input guardrail  −24.6 pts  (95% CI −27.9 to −21.3)  significant
Compared with previous run: 2 techniques worse (significant), 1 better
Cost: 3.9M tokens · est. $0.00 (local model)
```

## Getting started (build from source)

The engine foundation builds and passes its full quality gate today.

**Prerequisites:** macOS or Linux, [rustup](https://rustup.rs) (the toolchain is pinned in `rust-toolchain.toml`),
Node.js with pnpm (for commit-message linting), Docker (for the development database), plus `cargo-nextest`,
`cargo-llvm-cov`, `cargo-deny`, `cargo-machete`, `lefthook`, `typos`, `taplo`, `gitleaks` and `markdownlint-cli2`.
Linux with KVM is needed for the Firecracker sandbox; macOS runs the demo targets. Run `luigi doctor` to see what
your machine supports ([system requirements](docs/guides/system-requirements.md)).

```bash
git clone https://github.com/meghrazchi/luigi.git
cd luigi
git switch develop

pnpm install            # commit-message tooling
lefthook install        # git hooks: format, lint, secrets, commit messages, tests

cargo build --workspace # build all crates
cargo nextest run       # run the tests in parallel
cargo coverage          # tests with the 100% coverage gate

docker compose up -d    # PostgreSQL 17 for development
```

On macOS with Homebrew's `rustup`, add `export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"` to your
shell profile. Full setup, the local quality gate and the git flow are in [CONTRIBUTING.md](CONTRIBUTING.md).

## The knowledge base

The engine is built on a complete defensive knowledge base: **458 standalone implementation plans** in **32 attack
categories** (Critical 92, High 293, Medium 71, Low 2). Each plan explains how an attack works, conceptually and without
payloads, and gives a step-by-step plan to prevent, detect and respond to it.

| If you want to… | Start here |
| --- | --- |
| Prioritize the controls that stop the most attacks | [Defensive principles and checklist](docs/guides/defensive-principles.md) |
| Build or mature a security program | [Program implementation and defense plan](docs/program/implementation-and-defense-plan.md) |
| Defend against a specific attack | [Attack plan catalog](docs/attacks/README.md) |
| Browse everything | [Documentation index](docs/README.md) |

Every plan has the same 11 sections: summary, how the attack works, attack-and-defense diagram, threat model,
defensive controls, implementation plan, verification and testing, detection and monitoring, incident response
playbook, checklist, and references (CWE, MITRE ATT&CK, CAPEC, OWASP).

<details>
<summary><strong>All 32 attack categories</strong></summary>

| # | Category | Plans |
| --- | --- | --- |
| 01 | [Memory corruption](docs/attacks/01-memory-corruption/README.md) | 14 |
| 02 | [Exploitation techniques that bypass mitigations](docs/attacks/02-exploitation-techniques/README.md) | 8 |
| 03 | [CPU / microarchitectural side channels](docs/attacks/03-cpu-side-channels/README.md) | 7 |
| 04 | [Firmware / hardware](docs/attacks/04-firmware-hardware/README.md) | 10 |
| 05 | [Operating system / kernel](docs/attacks/05-os-kernel/README.md) | 14 |
| 06 | [Protocol / link layer](docs/attacks/06-protocol-link-layer/README.md) | 9 |
| 07 | [Embedded / IoT / radio](docs/attacks/07-embedded-iot-radio/README.md) | 8 |
| 08 | [Web application](docs/attacks/08-web-application/README.md) | 32 |
| 09 | [Authentication & session](docs/attacks/09-authentication-session/README.md) | 20 |
| 10 | [Network](docs/attacks/10-network/README.md) | 46 |
| 11 | [Malware & endpoint](docs/attacks/11-malware-endpoint/README.md) | 20 |
| 12 | [Social engineering](docs/attacks/12-social-engineering/README.md) | 16 |
| 13 | [Wireless](docs/attacks/13-wireless/README.md) | 12 |
| 14 | [Cloud & container](docs/attacks/14-cloud-container/README.md) | 38 |
| 15 | [Cryptography & data](docs/attacks/15-cryptography-data/README.md) | 14 |
| 16 | [Denial of service & abuse](docs/attacks/16-denial-of-service/README.md) | 12 |
| 17 | [Other common](docs/attacks/17-other/README.md) | 11 |
| 18 | [Active Directory & identity infrastructure](docs/attacks/18-active-directory-identity/README.md) | 14 |
| 19 | [API security](docs/attacks/19-api-security/README.md) | 10 |
| 20 | [Mobile applications](docs/attacks/20-mobile/README.md) | 10 |
| 21 | [AI, ML & LLM systems](docs/attacks/21-ai-ml-llm/README.md) | 30 |
| 22 | [OT, ICS & SCADA](docs/attacks/22-ot-ics-scada/README.md) | 9 |
| 23 | [Software supply chain & CI/CD](docs/attacks/23-supply-chain-cicd/README.md) | 10 |
| 24 | [Browser & client-side](docs/attacks/24-browser-client-side/README.md) | 8 |
| 25 | [DNS, domains & certificates](docs/attacks/25-dns-domain/README.md) | 8 |
| 26 | [Virtualization & hypervisor](docs/attacks/26-virtualization/README.md) | 7 |
| 27 | [Physical security](docs/attacks/27-physical-security/README.md) | 8 |
| 28 | [SaaS & collaboration platforms](docs/attacks/28-saas-collaboration/README.md) | 8 |
| 29 | [Business logic & fraud](docs/attacks/29-business-logic-fraud/README.md) | 8 |
| 30 | [Privacy & data protection](docs/attacks/30-privacy-data/README.md) | 7 |
| 31 | [Blockchain & Web3](docs/attacks/31-blockchain-web3/README.md) | 7 |
| 32 | [Kubernetes & container orchestration](docs/attacks/32-kubernetes/README.md) | 23 |

</details>

<details>
<summary><strong>Knowledge base maintenance scripts</strong></summary>

Both scripts need only Python 3.

```bash
python3 scripts/build_indexes.py   # regenerate the catalog and category indexes after editing plans
python3 scripts/validate_docs.py   # check sections, diagrams, severities, code fences and links
```

</details>

## Architecture

Luigi is a Rust workspace with a hexagonal (ports and adapters) design. The domain core has no I/O, and every external
system sits behind a trait with a test fake, which is how the code base keeps 100% test coverage.

| Layer | Technology |
| --- | --- |
| Language | Rust (stable, edition 2024, `forbid(unsafe_code)`), TypeScript for the UI only |
| Sandbox | Firecracker microVMs (gVisor fallback; Lima on macOS) |
| Storage | PostgreSQL 17+ via `sqlx` (compile-time checked queries), append-only event log |
| Interfaces | `clap` CLI, MCP server (`rmcp`, stdio and HTTP), `axum` HTTP API, React + TypeScript UI |
| Observability | `tracing`, OpenTelemetry, Prometheus, hash-chained audit log |
| Quality | 100% coverage (`cargo-llvm-cov`), mutation testing, fuzzing, `clippy` pedantic with naming rules, `cargo-deny` |

| Crate | Responsibility |
| --- | --- |
| `luigi-core` | Domain model, safety policy, attempt matrix, outcomes |
| `luigi-catalog` | Parses the 458 plans and the scenario manifests |
| `luigi-sandbox` | Execution targets: Firecracker adapter and host checks (gVisor and live adapter later) |
| `luigi-guest-agent` | Guest agent protocol, isolation probes and vsock transports |
| `luigi-judge` | Rule judge, with an AI judge behind a feature flag |
| `luigi-store` | PostgreSQL repositories, migrations, event log |
| `luigi-telemetry` | Logs, traces, metrics, audit |
| `luigi-api` / `luigi-mcp` / `luigi-cli` | HTTP API, MCP server, `luigi` binary |
| `luigi-auth` / `luigi-integrations` / `luigi-worker` | SSO and roles, SIEM and ticketing, sandbox workers |
| `luigi-test-support` | Fixtures, builders and fakes for tests |

More: [implementation plan](docs/engineering/implementation-plan.md) · [engineering standards](docs/engineering/engineering-standards.md) · [54 architecture decision records](docs/adr/README.md).

## Roadmap

| Track | Phase | Status |
| --- | --- | --- |
| **MVP: AI pen testing** | P0 Foundation: workspace, quality gate, CI | ✅ Done |
| | P1 Core, catalog and AI probe model | ✅ Done (v0.2.0) |
| | P2 Sandbox and AI targets | ⏳ Next |
| | P3 Parallel engine, database logging, judge | Planned |
| | P4 Statistics and CLI, P4b real-app testing | Planned |
| | P5 MCP server, P6 dashboard | Planned |
| **After the MVP** | AI judge, team server with SSO, more AI plans, more categories, continuous validation, v1.0 | Planned |

Full plan with exit criteria: [roadmap](docs/engineering/roadmap.md).

## Documentation

| Document | For |
| --- | --- |
| [Testing your real LLM apps](docs/guides/testing-real-llm-apps.md) | Teams onboarding an app |
| [Implementation plan](docs/engineering/implementation-plan.md) | How the engine is designed |
| [Roadmap](docs/engineering/roadmap.md) | What gets built when |
| [Engineering standards](docs/engineering/engineering-standards.md) | Naming, testing, security, performance rules |
| [Architecture decision records](docs/adr/README.md) | Why each decision was made |
| [Cloud provider testing rules](docs/engineering/cloud-provider-testing-rules.md) | What may be tested on AWS, Azure, GCP and AI providers |
| [Attack plan catalog](docs/attacks/README.md) | The 458 defensive plans |

## Contributing

Contributions are welcome: code, scenarios, docs and new or improved defensive plans.

1. Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the quality gate and git flow (feature branches from `develop`).
2. Sign off every commit (`git commit -s`, [DCO](https://developercertificate.org)) and use [Conventional Commits](https://www.conventionalcommits.org).
3. Record decisions as ADRs, keep coverage at 100%, and keep all content defensive (no exploit payloads).

Changes to the sandbox, live mode or safety policy need a review from a safety owner.

## Security, license and terms

- **Security:** please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
- **License:** [MIT](LICENSE).
- **Terms of use:** [TERMS.md](TERMS.md). Use Luigi only on systems you own or are explicitly authorized in writing to test, and follow your cloud and AI providers' testing rules.

## Disclaimer

Luigi is intended for defensive security, education and authorized testing. The knowledge base describes attacks
conceptually and contains no exploit payloads or attack-tool instructions. Many identifiers in the plans (event IDs,
CLI flags, policy keys, CVE and ATT&CK/ATLAS IDs) were written from domain knowledge. Confirm them against current
vendor documentation before production use, and test every change in a non-production environment first.
