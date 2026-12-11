# Security Defense Implementation Plans

A defensive-security knowledge base. It has **458 standalone implementation plans** across **32 attack categories**. Each plan explains how an attack works and gives a step-by-step plan to prevent, detect and respond to it, with diagrams, exact configuration, code, detection rules and checklists.

> **Authorized use only.** This project is for defensive security, education, and testing of systems you own or are explicitly authorized in writing to test. Attack mechanics are described conceptually; there are no exploit payloads or attack-tool instructions.

## Contents

- [Features](#features)
- [Repository structure](#repository-structure)
- [Getting started](#getting-started)
- [Attack categories](#attack-categories)
- [Luigi engine (planned)](#luigi-engine-planned)
- [Plan format](#plan-format)
- [Maintenance scripts](#maintenance-scripts)
- [Contributing](#contributing)
- [License, terms and security](#license-terms-and-security)
- [Accuracy and disclaimer](#accuracy-and-disclaimer)

## Features

- **Broad coverage.** Low-level (memory, CPU, firmware, kernel, protocols), common (web, identity, network, malware, social engineering, wireless, cloud, crypto, DoS) and specialized domains. Specialized domains include Active Directory, APIs, mobile, AI/LLM, OT/ICS, supply chain, Kubernetes, SaaS, fraud, privacy and Web3.
- **One consistent structure.** Every plan has the same 11 sections, so plans are easy to compare and to turn into tickets.
- **Implementation-ready.** Plans give compiler flags, sysctls, switch configs, GPO and registry settings, cloud CLI and IaC, Kubernetes manifests, and secure code patterns.
- **Detection included.** Every plan has a concrete detection example (Sigma, KQL, SPL, auditd, Falco, Suricata and others) and an incident-response playbook.
- **Diagrams.** Mermaid attack-and-defense diagrams in each plan, plus a taxonomy diagram per category. They render natively on GitHub and GitLab.
- **Program-level guidance.** A phased security roadmap and cross-cutting defensive principles tie the individual plans together.

## Repository structure

```text
.
├── README.md                          this file
├── docs/
│   ├── README.md                      documentation index
│   ├── attacks/                       attack plan catalog (458 plans)
│   │   ├── README.md                  catalog index with category map
│   │   └── NN-category/               one folder per category
│   │       ├── README.md              category intro + plan table
│   │       └── NN-attack-name.md      one plan per attack
│   ├── guides/
│   │   └── defensive-principles.md    principles, quick map, checklist, themes
│   ├── program/
│   │   └── implementation-and-defense-plan.md
│   └── templates/
│       └── attack-plan-template.md    template for new plans
└── scripts/
    ├── build_indexes.py               regenerate catalog and category indexes
    └── validate_docs.py               check structure, diagrams and links
```

## Getting started

Choose the path that matches what you need:

| If you want to… | Start here |
| --- | --- |
| Prioritize the controls that stop the most attacks | [Defensive principles & checklist](docs/guides/defensive-principles.md) |
| Build or mature a security program | [Program implementation & defense plan](docs/program/implementation-and-defense-plan.md) |
| Defend against a specific attack | [Attack plan catalog](docs/attacks/README.md): pick a category, then a plan |
| Browse everything | [Documentation index](docs/README.md) |

Within a category, work through the **Critical** and **High** plans first and apply their **P1** controls.

## Attack categories

458 plans: Critical 92, High 293, Medium 71, Low 2.

| # | Category | Part | Plans |
| --- | --- | --- | --- |
| 01 | [Memory corruption](docs/attacks/01-memory-corruption/README.md) | Part I | 14 |
| 02 | [Exploitation techniques that bypass mitigations](docs/attacks/02-exploitation-techniques/README.md) | Part I | 8 |
| 03 | [CPU / microarchitectural side channels](docs/attacks/03-cpu-side-channels/README.md) | Part I | 7 |
| 04 | [Firmware / hardware](docs/attacks/04-firmware-hardware/README.md) | Part I | 10 |
| 05 | [Operating system / kernel](docs/attacks/05-os-kernel/README.md) | Part I | 14 |
| 06 | [Protocol / link layer](docs/attacks/06-protocol-link-layer/README.md) | Part I | 9 |
| 07 | [Embedded / IoT / radio](docs/attacks/07-embedded-iot-radio/README.md) | Part I | 8 |
| 08 | [Web application](docs/attacks/08-web-application/README.md) | Part II | 32 |
| 09 | [Authentication & session](docs/attacks/09-authentication-session/README.md) | Part II | 20 |
| 10 | [Network](docs/attacks/10-network/README.md) | Part II | 46 |
| 11 | [Malware & endpoint](docs/attacks/11-malware-endpoint/README.md) | Part II | 20 |
| 12 | [Social engineering](docs/attacks/12-social-engineering/README.md) | Part II | 16 |
| 13 | [Wireless](docs/attacks/13-wireless/README.md) | Part II | 12 |
| 14 | [Cloud & container](docs/attacks/14-cloud-container/README.md) | Part II | 38 |
| 15 | [Cryptography & data](docs/attacks/15-cryptography-data/README.md) | Part II | 14 |
| 16 | [Denial of service & abuse](docs/attacks/16-denial-of-service/README.md) | Part II | 12 |
| 17 | [Other common](docs/attacks/17-other/README.md) | Part II | 11 |
| 18 | [Active Directory & identity infrastructure](docs/attacks/18-active-directory-identity/README.md) | Part III | 14 |
| 19 | [API security](docs/attacks/19-api-security/README.md) | Part III | 10 |
| 20 | [Mobile applications](docs/attacks/20-mobile/README.md) | Part III | 10 |
| 21 | [AI, ML & LLM systems](docs/attacks/21-ai-ml-llm/README.md) | Part III | 30 |
| 22 | [OT, ICS & SCADA](docs/attacks/22-ot-ics-scada/README.md) | Part III | 9 |
| 23 | [Software supply chain & CI/CD](docs/attacks/23-supply-chain-cicd/README.md) | Part III | 10 |
| 24 | [Browser & client-side](docs/attacks/24-browser-client-side/README.md) | Part III | 8 |
| 25 | [DNS, domains & certificates](docs/attacks/25-dns-domain/README.md) | Part III | 8 |
| 26 | [Virtualization & hypervisor](docs/attacks/26-virtualization/README.md) | Part III | 7 |
| 27 | [Physical security](docs/attacks/27-physical-security/README.md) | Part III | 8 |
| 28 | [SaaS & collaboration platforms](docs/attacks/28-saas-collaboration/README.md) | Part III | 8 |
| 29 | [Business logic & fraud](docs/attacks/29-business-logic-fraud/README.md) | Part III | 8 |
| 30 | [Privacy & data protection](docs/attacks/30-privacy-data/README.md) | Part III | 7 |
| 31 | [Blockchain & Web3](docs/attacks/31-blockchain-web3/README.md) | Part III | 7 |
| 32 | [Kubernetes & container orchestration](docs/attacks/32-kubernetes/README.md) | Part III | 23 |

## Luigi engine (planned)

A Rust tool that turns these plans into sandboxed verification scenarios, with a CLI, an MCP server and a web UI. See the [implementation plan](docs/engineering/implementation-plan.md), the [roadmap](docs/engineering/roadmap.md), the [engineering standards](docs/engineering/engineering-standards.md) and the [ADRs](docs/adr/README.md).

## Plan format

Every plan in `docs/attacks/` follows the same structure:

| # | Section | Contents |
| --- | --- | --- |
| — | Header | Category, part, severity, related plans, standards (CWE / MITRE ATT&CK / CAPEC / OWASP) |
| 1 | Summary | What it is, why it matters, the single most important control |
| 2 | How the attack works | Conceptual mechanism and variants |
| 3 | Attack and defense diagram | Mermaid diagram of attack stages and the controls that block or detect each |
| 4 | Threat model | Preconditions, assets at risk, affected environments |
| 5 | Defensive controls | Table of controls by layer, type (prevent/detect/respond) and priority |
| 6 | Implementation plan | Assess → implement (exact settings and code) → roll out, plus owners and effort |
| 7 | Verification and testing | How to prove each control works |
| 8 | Detection and monitoring | Log sources, a detection rule or query, expected false positives |
| 9 | Incident response playbook | Triage → contain → eradicate → recover → lessons learned |
| 10 | Implementation checklist | Actionable checkbox list |
| 11 | References | Standards and vendor guidance by name |

## Maintenance scripts

Both scripts need only Python 3 (standard library).

Regenerate the catalog index and every category index after adding, renaming or editing plans:

```bash
python3 scripts/build_indexes.py
```

Check that every plan has all 11 sections, a diagram and a severity, that code fences are balanced, and that every relative link resolves:

```bash
python3 scripts/validate_docs.py
```

## Contributing

1. Copy [`docs/templates/attack-plan-template.md`](docs/templates/attack-plan-template.md) to `docs/attacks/<NN-category>/<NN>-<attack-name>.md`, using the next free number in that folder.
2. Fill in all 11 sections. Keep content defensive: no payloads, PoC code or attack-tool steps.
3. Use real configuration keys, event IDs and standard IDs. If you are unsure of one, describe it rather than guess, and mark placeholder table or index names.
4. To add a new category, create `docs/attacks/<NN-category>/` with an `_intro.md` (intro text and a taxonomy diagram) next to its plans. The index script turns it into the category README.
5. Run `python3 scripts/build_indexes.py` and then `python3 scripts/validate_docs.py` until it reports no problems.

## License, terms and security

- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) covers setup, the local quality gate, git flow and the DCO sign-off.
- **License:** [MIT](LICENSE).
- **Terms of use:** [TERMS.md](TERMS.md). Use Luigi only on systems you are authorized to test, and follow your cloud providers' testing rules.
- **Security:** report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Accuracy and disclaimer

- Many identifiers were written from domain knowledge and should be confirmed against current vendor documentation before production use. These include event IDs, CLI flags, policy keys, CVE numbers and ATT&CK/ATLAS IDs. Where a plan was uncertain, it says so.
- Detection queries use some placeholder table, index and field names. Map them to your own log schema.
- Mermaid diagrams follow conservative syntax but have not been checked with a renderer.
- All guidance is generic. Test changes in a non-production environment and roll them out in stages.
