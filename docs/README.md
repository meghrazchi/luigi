# Documentation

[← Project README](../README.md)

| Section | What it contains |
| --- | --- |
| [attacks/](attacks/README.md) | **Attack plan catalog.** 458 standalone defensive implementation plans in 32 category folders. Each folder has its own `README.md` index. |
| [guides/](guides/defensive-principles.md) | **Cross-cutting guidance.** Defensive principles, a layer-to-threat quick map, the defender's checklist with an implementation quick-start, and the core defensive themes. Also [testing your real LLM apps with Luigi](guides/testing-real-llm-apps.md), [system requirements and `luigi doctor`](guides/system-requirements.md) and [sandboxes on macOS with Lima](guides/macos-lima.md). |
| [program/](program/implementation-and-defense-plan.md) | **Security program.** Phased implementation roadmap (baseline → quick wins → harden → detect and respond → assure), ownership, metrics, and the standing defense plan. |
| [reference/](reference/cli.md) | **Luigi reference.** The [CLI reference](reference/cli.md): every command with its options, output, exit codes and required role. The [MCP reference](reference/mcp.md): every MCP tool with its role, inputs, outputs and transports. The [HTTP API reference](reference/api.md): every route of `luigi serve` with its role, the token, run events and problems. |
| [engineering/](engineering/README.md) | **Luigi engine plan.** Implementation plan, roadmap and engineering standards for the Rust verification engine (CLI, MCP, web UI, sandbox). |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | **Contributor guide.** Toolchain setup, hooks, the local quality gate, git flow, DCO sign-off and the definition of done. |
| [adr/](adr/README.md) | **Architecture decision records.** One ADR per decision, including the owner's. |
| [templates/](templates/attack-plan-template.md) | **Authoring template.** The 11-section structure every attack plan follows. Copy it to add a new plan. |

## Layout

```text
docs/
├── README.md                       this page
├── attacks/
│   ├── README.md                   catalog index: category map, tables, every plan
│   └── NN-category/
│       ├── README.md               category intro, taxonomy diagram, plan table
│       └── NN-attack-name.md       one plan per attack
├── adr/                            architecture decision records (NNNN-title.md)
├── engineering/                    engine implementation plan, roadmap, standards
├── guides/
│   ├── defensive-principles.md
│   ├── system-requirements.md      where Luigi runs, what it needs, `luigi doctor` messages
│   ├── macos-lima.md               sandboxes on macOS: the Lima VM and `luigi lima`
│   └── testing-real-llm-apps.md    preparing and testing a real LLM app with Luigi
├── program/
│   └── implementation-and-defense-plan.md
├── reference/
│   ├── cli.md                      every `luigi` command, its output and its role
│   └── mcp.md                      every MCP tool, its role, inputs, outputs and transports
└── templates/
    └── attack-plan-template.md
```

## Suggested reading order

1. [Defensive principles & checklist](guides/defensive-principles.md): the controls that blunt the most attacks.
2. [Program implementation & defense plan](program/implementation-and-defense-plan.md): how to roll controls out as a program.
3. [Attack plan catalog](attacks/README.md): start with the Critical and High plans in the categories that match your environment.
