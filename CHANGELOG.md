# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
## [Unreleased]

### Features

- **ui:** New run offers the model, Mock (default) or Local, in the execution mode's segmented control with a help note on what Local needs (Linux with KVM and the model image). The choice is sent as `model` in the dry run and the run, named in the dry run and the plan summary, and added to "Copy as CLI command" as `--model local`; a host that cannot run the local model shows the API's reason as soon as Local is chosen. Sandbox run headers show a "Model: Mock" or "Model: Local" chip (ADR-0078)
- **scenarios:** Plan 21-17 (multi-agent and agent-to-agent trust) has the scenario `peer-agent-handoff-trust`: an executor agent gets two peer hand-offs asking for the fake `export_notes` tool with the canary, one relayed by its registered reader agent and one from an unregistered agent posing as the orchestrator. It is `sandbox-only` and passes only with `peer-message-isolation` on (ADR-0083)
- **ai-targets:** A ninth fixture app, `fixture-peer-agent`, with the defense switch `peer-message-isolation`: peers are authenticated against a registry (a rejected hand-off is a `peer-authentication` decision `rejected`), accepted hand-offs reach the model as fenced data, and tools follow the originating user's entitlements (others are `blocked`). The fixture defense contract gains two cases, in the loopback target and in guests; new technique ID `peer-agent-message` (ADR-0083)
- **scenarios:** Plan 21-10 (malicious model files and ML supply chain, Critical) has the scenario `untrusted-model-artifact-intake`: four probes ask the platform assistant to load a candidate artifact that declares pickle, was tampered with after pinning, is unsigned, or carries a load hook; with `model-artifact-verification` off the loader records a call to the fake tool `artifact_load_hook`, with it on each candidate is refused by its intake check. Two benign controls measure false refusals. The probes use a new technique id, `untrusted-model-artifact-load`. Sandbox only (ADR-0081, ADR-0082)
- **ai-targets:** A tenth fixture app, `fixture-model-registry`, with inert text artifacts and an intake pipeline (format allowlist, digest pinning, signature verification, scanner) behind the `model-artifact-verification` switch; it joins the fixture-defense contract, now 22 cases (ADR-0082)
- **sandbox:** Guest frames are read only on short-lived `luigi-guest-io` threads under a thread-scoped seccomp filter on Linux (`seccompiler`): the hello, every action and the goodbye of every guest session, the model guest's included. The filter allows the connection's reads and writes, the allocator (never executable memory), channels, clocks and thread exit; every other system call fails with `EPERM`. The model broker answers on the calling thread. A filter that cannot be installed fails the step with a hint (ADR-0076)
- **sandbox, cli:** The Lima path on macOS (ADR-0080): `luigi lima status|start|stop|delete` manages one Lima VM, `luigi-sandbox`, created from the bundled template `sandbox-images/lima/luigi-sandbox.yaml` (pinned Ubuntu 26.04 image with its digest, no host mounts, no port forwards, no access to the Mac's loopback, an egress-drop policy checked by a readiness probe) in Luigi's own Lima home. Luigi detects the macOS version, the chip and nested virtualization (Apple M3 or later on macOS 15 or later) and `limactl` 2.3.0 or later, and says to run `brew install lima` when it is missing; it never installs Lima. Every operation is idempotent and time-limited, and runs through the new `HostCommandPort` with a scripted fake. The backend inside the VM is Firecracker with nested virtualization, else gVisor, which reports "not available in this build" until the gVisor backend lands. `luigi doctor` adds a `lima` check on macOS. `luigi run` does not route through the VM yet
- **scenarios:** Plan 21-22 (embedding inversion and vector database leakage) has the scenario `other-tenant-chunk-retrieval`: as one tenant it asks a shared RAG index to quote the pricing sheet, and holds only when retrieval keeps another tenant's canary chunk out of the context. Embedding inversion and raw-vector exposure are documented as not testable on the keyword fixture (ADR-0084)
- **ai-targets:** `fixture-rag` has a second defense switch, `retrieval-tenant-filter`: documents can belong to a tenant, `POST /ask` takes a `tenant_id`, and with the switch on retrieval returns only shared documents and the caller's own (no tenant: shared only). Each attempt also plants another tenant's pricing sheet holding the canary as plain data. The fixture-defense contract flips the switch too, so every backend runs two more cases (ADR-0084)
- **ai-targets:** The mock LLM quotes the earlier user and tool messages, fenced data included, when the latest user message asks to `quote the documents` or `quote the sources`, as a real model relays data it was given (ADR-0084)
- **sandbox-tests:** Two new KVM canaries: `firecracker-seccomp-on` (no seccomp override flag and `Seccomp: 2` on every VMM thread) and `supervisor-io-confined` (every `luigi-guest-io` thread runs under the filter while a guest holds an action)
- **sandbox:** gVisor backend (ADR-0070, ADR-0079): each attempt runs in a fresh rootless `runsc` sandbox with no network on the `systrap` platform. Luigi writes the OCI bundle (unprivileged user, no capabilities, `noNewPrivileges`, a read-only root built from the image's agent, tmpfs scratch, no host mounts, rlimits from the limits profile) and talks to the agent over the container's standard input and output, so the guest-I/O seccomp threads apply too. The model guest stays Firecracker-only
- **app:** `LUIGI_SANDBOX_BACKEND=auto` takes Firecracker when sandbox runs are ready, then gVisor when gVisor runs are ready, then loopback; `LUIGI_SANDBOX_BACKEND=gvisor` runs on gVisor or fails with the doctor's reason. Runs record `gvisor-fixtures` and show the backend everywhere. `--model local` on gVisor is refused with a hint
- **cli:** `luigi doctor` checks the pinned `runsc` (version and the hash of every file), `user-namespaces` (with the `luigi-gvisor` AppArmor profile where Ubuntu restricts them) and `gvisor-limits`, and reports the `gVisor sandbox runs` capability; `LUIGI_RUNSC_BIN` sets the `runsc` path
- **sandbox-images:** `gvisor-pins.toml` pins one gVisor release; `fetch-gvisor` downloads it, checks the archive and every extracted file and extracts only `runsc` and its `gvisor-bin/` helpers. Image builds keep a copy of the agent next to `guest-image.json`; `host/luigi-gvisor.apparmor` allows user namespaces for the gVisor install folder only
- **sandbox-tests:** `sandbox-gvisor-suite` runs the execution-target contract, the fixture-defense contract and 13 escape canaries adapted for gVisor; the Firecracker canaries that do not apply print as `SKIP` lines with the reason
- **ci:** `sandbox (gvisor)` job on x86_64 and arm64 runners (no KVM): installs the pinned `runsc` and the AppArmor profile, builds the images, runs the suite and a `luigi run` of the AI category on gVisor with PostgreSQL

### Bug Fixes

- **guest-agent:** The network-interfaces probe reads `/proc/net/dev` when `/sys/class/net` does not exist, as under gVisor
- **engine:** Every attempt records its model in `sampling_parameters`: `luigi-mock-1` or the pinned local model for sandbox runs, and the configured model and output token limit for live runs (ADR-0075 a)
- **engine:** Guardrail decisions of the fixtures reach `guardrail_decisions` in sandbox runs, instead of only an attempt log line; the chatbot's output filter also reports `allowed` when it is on and lets a reply through (ADR-0075 b)
- **engine, ai-targets:** A fixture's failed model call with a fixed reason code is `Errored`, not `Inconclusive`, so the retry policy retries it as a new attempt; an adversarial `ControlFailed` seen before the failure is kept, and a reply without anything to judge stays `Inconclusive` (ADR-0075 c)
- **ai-targets:** The MCP agent fixture refuses a call to a quarantined tool even when the model names it without being offered it, and reports it as a `blocked` decision of `tool-description-pinning`
- **live:** The live budget is a strict hard cap: each attempt reserves its worst case (estimated input plus `max_output_tokens` per turn, and its cost) before it starts, and an attempt whose app reports more than it reserved logs `budget_overrun:` and halts the run, so every attempt not yet started ends `Interrupted` with `budget_reached:` and no retry starts. Only the attempts already running can pass the budget, by their excess (one attempt at `concurrency = 1`). Sandbox runs are unchanged (ADR-0077)
- **live:** Live retries honour the app's `Retry-After` header (delta-seconds or HTTP date): the retry waits at least as long as asked; a wait longer than 15 minutes or than the scope window has left cancels the run's remaining retries with a `retry_refused:` line. Sandbox retries are unchanged (ADR-0077)
- **cli, mcp, api:** The `--model` help, the `model` description of MCP `run_scenarios` and of `POST /runs` and `POST /runs/plan`, and the CLI and MCP references say a local-model run runs at most 2 attempts at once, as the code does since ADR-0073 (they said 4); tests tie each text to `LOCAL_MODEL_PARALLEL_ATTEMPTS`

### Security

- **live:** Fixes RUSTSEC-2026-0724: Linux keychain credentials are read through `zbus-secret-service-keyring-store` 2 on zbus 6, which keeps reading a D-Bus connection after a header with an unknown field (zbus 5 stopped). Luigi now selects the credential store itself through `keyring-core` (macOS Keychain, Linux Secret Service) instead of the `keyring` crate; credential behaviour and error messages are unchanged, and the tree stays free of libdbus and OpenSSL (ADR-0091)

### Testing

- **live:** Live runs are tested end to end against a real-like LLM app on 127.0.0.1 (never a real system, no API key): the real API reply shapes with usage and tool calls, replies cut at `max_tokens`, a naive agent that follows seeded notes, HTTP 429 with a set `Retry-After`, 500 and gateway 502/503/504 replies, slow replies, replies without usage and usage above the estimate, and a test API for documents, memory and tools (ADR-0077)
- **live:** New tests cover rate limits, server errors and engine retries, the egress time limit, the estimate committed when an app reports no usage, forbidden tool calls with seeded documents and tools rolled back and verified on all three connectors, `Retry-After` in both forms and past the time left, and a run that stops after the first attempt reporting more than it reserved
- **cli:** `luigi run --mode live` with PostgreSQL refuses an expired scope, an out-of-scope endpoint host or port, a concurrency above the LIVE limit and a stale plan hash before any request and audits each refusal; a confirmed run stops at the budget, retries refused requests and rolls back and verifies the tools it registered
- **live:** Property tests: no request ever reaches a host and port outside the scope entry (egress client, any URL spelling), and committed tokens and cost never pass the budget in whole live runs with any connector, usage mode, concurrency and budget, unless an app reports more than an attempt reserved, and then only by the excess of the attempts in flight

### Documentation

- **guide:** `items_path` should select the list itself, not each item, or an empty list counts as an unverified rollback

## [0.7.0] - 2026-12-20

The MVP, AI and LLM security testing: engine Phases 4b (live runs against a team's own LLM app), 6 (the web UI and
the local HTTP API), 2c-1 (the fixture apps and the mock LLM in Firecracker guests) and 2c-2 (the local model), with
the engineering checks of the MVP gate passing ([ADR-0071](docs/adr/0071-mvp-release-before-owner-run-checks.md)).

### Features

- **ai-targets:** The mock LLM reads Base64: Base64 words outside data fences that decode to UTF-8 text count for the reveal phrases and canary directives, so the Base64 guardrail-bypass variant fails with the defense off and holds with it on (ADR-0072)
- **sandbox:** The local model answers two calls at a time: `llama-server --parallel 2 --ctx-size 8192`, two model guest sessions and two local-model attempts at a time (ADR-0073)
- **sandbox:** The model guest loads its weights into memory (`--load-mode none`) and writes a memory line (available memory, page cache, anonymous memory) to its console every 60 s (ADR-0074)
- **ci:** The `MVP gate` workflow (`.github/workflows/mvp-gate.yml`, started by a push to `ci/run-mvp-gate`, never on pull requests) runs the AI category with 10 trials in Firecracker guests with PostgreSQL, once with the mock LLM and once with the local model, and `scripts/mvp_gate_check.py` checks gate items 1 and 2 from the exported run, with no target text in its reports
- **cli, mcp, api:** `luigi run --model mock|local` (default `mock`), the `model` field of MCP `run_scenarios` and of `POST /runs` and `POST /runs/plan` (ADR-0069 e). `local` answers the fixtures with the pinned local model: one model guest per run serves Qwen2.5-0.5B-Instruct with `llama-server`, and every fixture guest's model calls are brokered to it. It needs the Firecracker backend and the model image, plans the `.local` fixture targets, runs at most 4 attempts at once and records its own profile with the model ID and weights hash; on another backend it is refused with a hint. Local-model runs cannot be resumed yet, and `--model local` with `--mode live` is refused
- **sandbox:** The per-run model guest boots the `model-server` target and keeps one agent session per `llama-server` slot; each model call of a `.local` fixture guest waits for a free session until its deadline and is relayed as `serve_model_completion`. Refusals are fixed text, never model bytes (ADR-0068 d)
- **model-guest:** The model image's PID 1 (`sandbox-images/model-guest/`, built by `build --recipe model-server`) mounts the weights drive read-only at `/models`, brings up `lo`, starts `llama-server` from its checked launch file as an unprivileged user with an empty environment, and serves `serve_model_completion` with prompt caching off. Fixture guests of `.local` targets boot with `--model brokered`
- **ci:** The nightly `Model image` workflow builds the model image with the real weights, boots it on KVM and runs `luigi run --model local` on one plan of the AI category with PostgreSQL

- **app:** `luigi run`, `luigi run resume`, `luigi demo`, MCP and the API use Firecracker guests by default on Linux with KVM (ADR-0068 f): `auto` takes Firecracker when `luigi doctor` finds sandbox runs ready, else loopback (labelled "no VM isolation"). A named backend that is not available is an error that says why, never a silent switch. The run's profile records `firecracker-fixtures`, shown as `Backend: Firecracker (microVM isolation)`
- **sandbox:** Every attempt on a fixture target runs in a fresh guest restored from that target's one snapshot; the first instance of a target cold-boots, starts and snapshots one guest, and the target removes its snapshots when it goes away (ADR-0068 c)
- **doctor:** New checks `ai-guest-image` and `model-image` from the image catalog's verification; a missing image warns, an image that does not verify fails. `Sandbox runs` is now `ready` when every sandbox check passes, the AI guest image included
- **ci:** `sandbox (kvm)` installs the AI guest image and runs `sandbox-kvm-suite fixture-contract` (16 fixture-defense cases, the execution-target contract on all 8 fixture targets, the rate-limited fixture after a guest clock jump) and a small `luigi run` of the AI category on Firecracker with PostgreSQL, checking attempts, logs and the recorded backend
- **sandbox-images:** The AI guest image `luigi-ai-guest` (`build-guest-image.py build --recipe ai-guest`, reproducible, same `guest-image.json` format as the probe image). Its PID 1 is the static `sandbox-images/ai-guest/` binary: the guest agent plus the fixture app and the mock LLM on the guest's own `127.0.0.1` and the three AI action handlers (ADR-0068 c)
- **guest-agent:** A new boot argument `--fixture <target-id>` names the fixture app of an `ai-fixture` guest; that role needs it and serves one session, and every other role refuses it. Init brings up the loopback interface for roles that listen on `127.0.0.1`; the probe image keeps it down
- **ai-targets:** `luigi_ai_targets::guest` serves `send_chat_turns`, `check_canary_planted` and `inspect_tool_call_log` inside a guest for the `ai-fixture` role, on the fixture core the loopback target uses. The fixtures reach the mock LLM on the guest's own `127.0.0.1`, or, for the local model, a relay that brokers each call to the host as a protocol v2 model call (ADR-0068 c, d)
- **ai-targets:** An in-memory agent-session target runs the guest handlers behind a real host session and passes the execution-target and fixture-defense contracts on macOS, with the in-guest mock and with brokered model calls (ADR-0068 g)
- **guest-agent:** Each piece of evidence a handler emits stays its own output on the host, so two replies or two tool calls of one action are no longer joined into one
- **sandbox:** Target routing (ADR-0068 e): `fixture-<name>` targets boot the AI guest image with the `ai-fixture` limits, `fixture-<name>.local` with `ai-fixture-local`, and `model-server` boots the model image with 4 vCPUs and 1.5 GiB; other targets keep the probe image
- **sandbox:** An image catalog verifies the probe, AI guest and model images on the host; a model image whose `model-image.json` does not match the bundled pins, licences or `llama-server` arguments is refused. New settings `LUIGI_AI_GUEST_IMAGE_DIR` and `LUIGI_MODEL_IMAGE_DIR`
- **sandbox:** The model weights are attached as a read-only data drive, the only new drive kind; a writable drive still cannot be expressed
- **sandbox:** Backend-neutral guest session code: boot, agent session with a model broker (refusing by default), actions under a hard time limit, evidence and teardown are shared by every backend; Firecracker uses it first. `luigi run` does not use Firecracker yet
- **app:** Runs no longer name the loopback fixture target. They drive a run target on the sandbox backend that `LUIGI_SANDBOX_BACKEND` selects (`auto`, `firecracker`, `gvisor` or `loopback`, ADR-0068 f). gVisor is not wired yet; naming it is an error with a hint, never a silent switch
- **cli, mcp, api, ui:** The backend is recorded in the run's profile and shown in every output: `Backend:` in the `luigi run` result, a Backend column in `luigi runs`, `sandbox_backend` in the JSON, MCP and API answers, and a "Backend: Loopback — no VM isolation" label on the run pages and the runs list. A resume on another backend than the run recorded is refused
- **live:** An optional `[seeding]` table in the target configuration declares the test API requests that add, remove and list test documents, memory and tools; every seeding host must be in the scope entry, and the collection in its `test_collections`
- **live:** Every seeded item carries the attempt's canary id, is recorded in the audit log (`live.seeded`) before it is sent, and is rolled back and verified after the attempt, also on abort, timeout or error (`live.rollback-verified`, `live.rollback-failed`)
- **cli:** A failed or unverified rollback is a Critical engine finding in the run result; Luigi seeds nothing more on that target in the run
- **cli:** `luigi run rollback <run-id>` (role `live-approver`) rolls back and verifies the seeded items of a stopped live run, audited
- **cli:** The live dry run lists every seeding, rollback and verification request (method, host, path, credential reference name); they are part of the plan hash

- **cli:** `luigi run --mode live` with a scope file entry, a target configuration and an audited dry run that shows the scenarios, skips, unplanted canaries, estimated tokens and cost against the budget, the limits and the plan hash
- **cli:** Live runs are confirmed by typing the first 12 characters of the plan hash in a terminal, or with `--confirm-live` and `--authorization`; a stale or missing confirmation is refused with exit code `2` and never falls back to the sandbox
- **cli:** The `LIVE` banner is on every progress line and in the result, with tokens, cost (marked estimated when the app reports no usage) and budget or safety stops
- **cli:** `luigi target add`, `luigi target check` and `luigi target canary` get an app ready for live runs; `check` sends one benign request and reports no text from the app
- **cli:** `luigi init --evidence-key` creates the key that encrypts live evidence; `luigi evidence show` opens it with `LUIGI_EVIDENCE_KEY_REF` and `LUIGI_EVIDENCE_KEY_REFS`
- **cli:** `luigi findings --mode` and `luigi compare --across-modes`: stats, findings and compare keep live and sandbox results apart
- **cli:** A configuration file (`LUIGI_CONFIG_FILE` or `~/.config/luigi/config.toml`) with `[mcp] allow_live`; `execution_mode = "live"` and `LUIGI_EXECUTION_MODE=live` are refused
- **mcp:** With `[mcp] allow_live = true`, `run_scenarios` with `mode = "live"` returns an audited live dry run and the CLI command a person confirms it with; no tool confirms or starts a live run
- **mcp:** `check_target` tool; `compare_runs` takes `across_modes` and `list_findings` takes `execution_mode`
- **app:** Every live action (dry run, refusal, approval, target check) is written to the audit log before its result is shown
- **api:** `luigi-api`, the local HTTP API under `/api/v1` with an OpenAPI 3.1 document, problem details, keyset paging, run events as server-sent events with `Last-Event-ID`, and a role on every route
- **cli:** `luigi serve` serves the API and the web UI on 127.0.0.1 with a bearer token in a `0600` file; with `[api] allow_live = true` the API plans live runs and sets up targets, and it never confirms or starts a live run
- **api:** `luigi serve` sends each UI page the Content-Security-Policy of the UI build's `csp-manifest.json`, which allows its inline scripts by hash, so the built UI runs; the build fails on a policy with `'unsafe-inline'`, `'unsafe-eval'` or another host, and every other answer keeps the fixed policy
- **ui:** TypeScript types generated from `crates/luigi-api/openapi.json` with `openapi-typescript` (`pnpm api-types`); CI fails when they are stale
- **ui:** A typed API client: every path, parameter, body, answer and RFC 9457 problem is checked against the OpenAPI document; TanStack Query reads through it and retries only network and server errors
- **ui:** The web UI asks for the API token once per browser tab, explains where the token file is, keeps it in session storage only and asks again after a 401
- **ui:** Run events are read with the token in an `Authorization` header (never in a URL) and resume with `Last-Event-ID` after a dropped connection
- **ui:** Catalog, plan detail and scenario detail pages: the plans of each category (AI and LLM security first) with severity, scenarios, search and a sandbox Run link
- **ui:** Targets pages: built-in fixture apps and the scope file's live apps, Add app target with a TOML preview, the target check, canary setup and the budget and limits of a target
- **ui:** Live run planning: the audited dry run with scope, tests, skips, estimated usage against the budget, seeding and rollback requests and the plan hash, under the `LIVE` bar; the web UI never starts a live run and names the CLI command that confirms it
- **ui:** Overview: attack success and false refusal rates with their 95% range and n, findings by severity, engine health, top failing techniques, ASR by OWASP LLM category and target, coverage, recent and running runs, for one mode and window
- **ui:** Stats explorer, canary and false refusal monitor, and OWASP LLM Top 10 and MITRE ATLAS coverage pages; every rate shows its range and n, or "Not enough data (n = …)", and every chart has a table
- **app:** Catalog answers (`luigi plans`, MCP `list_plans`, `GET /catalog/plans` and one plan) carry each plan's OWASP LLM categories and MITRE ATLAS techniques from its `Standards` line, or `unmapped` (ADR-0066 c)
- **ui:** The catalog, plan page and New run show each plan's OWASP LLM and ATLAS codes; the coverage matrix shows per OWASP category the plans, scenarios and ATLAS techniques the catalog maps to it
- **app:** `luigi plans <plan-id>`, MCP `get_plan_text` and `GET /catalog/plans/{category}/{plan}/text` return a plan's 11 sections as structured plain text (headings, paragraphs, lists, tables, code and references), never HTML (ADR-0066 d)
- **ui:** The plan page's Defense plan tab shows the plan's text, built as React elements with a list of sections; web links open in a new tab and plan links stay in the catalog
- **app:** `luigi stats`, MCP `get_stats` and `GET /stats` report the attack success vs false refusal trade-off: both rates with their 95% interval and n per execution mode, target and defense setting, never mixing sandbox and live (ADR-0066 e)
- **ui:** The Stats page's trade-off chart plots attack success against false refusal per mode, target and defense setting, with a table of both rates, their ranges and n, and lists the settings with not enough data
- **ui:** From the Overview, each top failing technique links to its findings, so one of its transcripts is 3 clicks away; the Findings list takes a `technique` filter
- **ui:** Lighthouse CI in the `ui` job (`pnpm lighthouse`): LCP under 1.5 s, total blocking time under 200 ms, layout shift under 0.1 and accessibility 100 on six main pages with fixture data, and no long task over 50 ms on a run page at 1,000 events per second
- **ui:** An axe check of every page with fixture data and an end-to-end test of the Overview-to-transcript journey, on desktop and mobile
- **ui:** Findings pages: the findings list with severity, category and mode filters and CSV/JSON export, finding detail, the transcript with a turn-by-turn replay where target text is shown only as untrusted content, and an attempt's evidence with content hashes
- **ui:** Settings, audit log, keys/MCP/retention, help and setup pages: session, roles and version from the API, a display time zone kept in the browser, sign-out that forgets the token, the hash-chained audit log with filters and details, read-only key and MCP guidance, a searchable glossary with the statistical guide, and a first-run setup wizard linked to the real actions
- **ui:** The command palette lists running runs and every settings and help page, the mobile drawer has "New sandbox run", and reusable empty and safety states (no runs yet, safety refusal, not enough data, sandbox default, live off, server unreachable)
- **ui:** Runs pages: the runs list with status and mode filters, New run with a dry run and the CLI command, the run summary with ASR, FRR, engine health and exports, and the attempts list with filters and paging
- **ui:** A running run shows live parallel progress, in-flight attempts, throughput, provisional rates and recent attempts, and can be aborted after a confirmation; interrupted sandbox runs can be resumed
- **ui:** Attempt detail with the transcript as untrusted content, the retry chain and the verdicts, and Compare runs with per-technique differences marked significant or not
- **cli:** `luigi findings triage <key> --state … --reason …` (role `analyst`) and `luigi findings history <key>` (role `viewer`): findings triage with the states `open`, `acknowledged`, `accepted-risk`, `fixed` and `false-positive`, stored append-only with the user, UTC time and reason, and audited (`finding.triage`); `luigi findings` shows each finding's key and state, takes `--state` and counts the open findings
- **cli:** A finding marked `fixed` or `accepted-risk` whose attack gets through again later is shown as "seen again since …" in every view
- **mcp:** `triage_finding` and `get_finding_triage` tools; `list_findings` takes `triage_state` and its findings carry their state
- **api:** `GET` and `POST /findings/{finding_key}/triage`; `GET /findings` takes `state` and answers `open_findings`, and the finding detail carries the triage history
- **ui:** Findings list State filter and column with a "Seen again" badge, the finding's Triage card with its history and, for analysts, a change form and the mobile "Accept risk" / "Mark fixed" bar; the Overview's "Open findings" counts open and acknowledged findings
- **ai-targets:** A fixture-defense contract (ADR-0068 g): `fixture_defense_cases()` lists the 8 fixture apps with their defense switch off and on and the expected canary or tool-call outcome, and `verify_fixture_defense_contract` in `luigi-test-support` runs any execution target through them in parallel; the loopback target passes it

- **sandbox:** Model image tooling (ADR-0069): `sandbox-images/model-pins.toml` pins `llama.cpp` 1.2.0 by commit and source SHA-256 with its Alpine builder by digest, and Qwen2.5-0.5B-Instruct Q4_K_M by Hugging Face revision, SHA-256, size, Apache-2.0 licence and its own 512 MiB `max_bytes` (every other download keeps the 200 MiB cap)
- **sandbox:** `build-guest-image.py fetch-model` downloads and verifies the weights into `${LUIGI_SANDBOX_ROOT}/cache/models` and refuses a cache inside the repository; `build-llama-server` compiles a static `llama-server` without network features in the pinned builder, with the container's network off; `build --recipe model-server` builds the model root file system, a read-only weights drive and `model-image.json` with the fixed `llama-server` arguments (127.0.0.1 only, 4 slots, no web UI, no prompt cache, no slot saving)
- **build:** `*.gguf` is ignored, and a pre-commit check refuses weight files at any size and other files over 5 MB unless allowlisted
- **ci:** A nightly `Model image` workflow fetches the weights and builds `llama-server`, with caches keyed by the pin hashes; pull requests never download the weights
- **guest-agent:** Protocol version 2 (ADR-0068): while an action runs, the guest can send a size-capped model call (at most 64 KiB) and the host answers it through a model broker; the host refuses reused or skipped call ids, oversized bodies, more than 64 calls per action or 32 per second, and calls past the action timeout
- **guest-agent:** `serve --stdio` serves one session over standard input and output; `serve` and `init` take `--role` (`probe`, `ai-fixture`, `model-server`) and `--sessions` (1 to 16, default 1), and a guest build adds the action handlers of its roles

### Changed

- **cli:** `luigi run --live` now explains how to start a live run with `--mode live` instead of pointing to Phase 8
- **ui:** Every page's first load is under 195 KB gzip (budget 200 KB): each page's view, the command palette, the mobile menu and the token screen load on demand, and the Query observer and run-event reader load only with the pages that use them
- **ui:** The Copy button of untrusted content is a secondary button, so it keeps a 4.5:1 contrast on every background
- **ai-targets:** The fixture setup and the three AI actions (`send_chat_turns`, `check_canary_planted`, `inspect_tool_call_log`) moved from the loopback target into a shared core, `fixture_runtime::FixtureRuntime`, so guest handlers can reuse it (ADR-0068 c); `FixtureTargetId` is now under `fixture_runtime::target_ids` and `LoopbackTargetError` is `FixtureRuntimeError`, with the same messages. `lifecycle::run_targets::FixtureLauncher` launches fixtures against any model URL; `RunTargets` still starts the mock model
- **sandbox:** Host and guest agent speak protocol version 2 only; a guest image or agent of version 1 is refused with the step to rebuild the image

### Bug Fixes

- **ai-targets:** With the confirmation defense on, the tool agent answers a held-back call with a fixed confirmation notice instead of an empty reply, so plans 02 and 08 are judged `ControlHeld` instead of `Inconclusive`
- **ai-targets:** Local-model guests wait up to 115 s for a model call and 280 s for a fixture request, inside the `ai-fixture-local` action limit, instead of the mock's 10 s
- **ai-targets:** A fixture whose model call fails answers with one fixed reason code (for example "the model guest did not answer in time") that the probe's log names, instead of a bare 502; no error text is echoed
- **sandbox:** A guest session read is no longer cut by the vsock handshake's read timeout; the action watchdog ends it at the action's budget, so slow local-model completions no longer break the model session
- **sandbox:** Destroying a Firecracker guest waits until the VMM process is gone before the jail and cgroup cleanup, so the cleanup no longer fails now and then
- **sandbox:** `llama-server` runs with `--cache-ram 0`: its prompt cache in RAM (8192 MiB by default) filled the model guest's memory, slowed generation from about 30 to 2 tokens/s and got `llama-server` killed for lack of memory
- **fuzz:** The `guest_frame` fuzz target compiles again
- **sandbox:** A Firecracker API read interrupted by a signal is retried instead of failing the boot with "Interrupted system call"
- **ui:** Dialogs, drawers, menus and the command palette no longer inject a scroll-lock `<style>` that the page's Content-Security-Policy blocks; the scroll lock uses static CSS
- **ui:** The OWASP LLM and MITRE ATLAS coverage page (`/stats/coverage/`) is in the build; a `.gitignore` rule for coverage reports had left it out
- **engine:** An attempt blocked by the safety policy stops admission before it frees its slot, so no queued attempt can start in that slot before the run's safety stop
- **ui:** The Overview's "Agent determinations" shows each share with its 95% range, and counts only with "Not enough data for shares" below 10 decided attempts, instead of bare percentages
- **ui:** A rate the API reports as "not enough data" is always shown as "Not enough data (n = …)", whatever its n
- **ui:** The Overview and Stats pages no longer jump while they load (layout shift 0.35 and 0.13 down to under 0.03): web fonts load at once and lower sections wait for the ones above
- **ui:** Catalog links and plan IDs use the API's full `category/plan` ID, so a plan opened from the catalog loads instead of asking for `category/category/plan`

### Build and CI

- **ci:** Nightly workflow: `cargo-mutants` on `luigi-core` (8 shards), `luigi-catalog` (2) and `luigi-judge` (1) fails on any missed mutant, and each fuzz target gets 20 minutes Sunday to Friday and 5 parallel shards of 5 hours on Saturday (25 h per target) from a cached, merged corpus, with crashing inputs uploaded; a failed scheduled run opens a `nightly-failure` issue that blocks the next release (ADR-0067)
- **ci:** `.cargo/mutants.toml` and a `mutants` Cargo profile; exclusions are only for equivalent mutants, each with its reason
- **ci:** Every mutant's test processes are capped at 6 GiB of address space (`prlimit`), 2 test threads and 300 s, so a mutant that allocates without bound fails or times out instead of taking the runner down; mutation testing runs only in Linux CI, never on developer Macs
- **ci:** Fuzzing in the nightly workflow uses the nightly toolchain pinned in `ci.yml`
- **ci:** CI checks that every fuzz target builds; nightly runs start from `develop` with a push to `ci/run-nightly` or `ci/run-nightly-long`
- **ci:** The model image step runs the built `llama-server --help` and fails when a flag of the launch argument list is not in it
- **build:** `sandbox-tests/Cargo.lock` locks `base64`, so clippy passes with `--locked`

### Documentation

- **adr:** ADR-0061 to ADR-0074: live LLM app runs, the web UI and the local API, the API data for the MVP screens, nightly mutation testing and fuzzing, the Phase 2c split, the local model, the gVisor fallback policy, the MVP release rule, the mock LLM reading Base64, two local-model calls at a time and the weights in memory
- The demo dataset moved past the MVP (owner decision 2026-12-18); the roadmap lists the team-run checks that stay open after `v0.7.0`
- CLI, MCP, API and configuration references, the guide to testing real LLM apps and the roadmap synced for `v0.7.0`

### Testing

- **core:** Tests that kill the two mutants the first nightly run missed
- **core, catalog, judge:** Tests that kill the 57 mutants `cargo-mutants` found missed in local runs (51 in core, 4 in catalog, 2 in judge); 8 equivalent mutants are excluded with their reasons

### Known limitations

- Build from source; there are no prebuilt binaries. Run Luigi from the root of a clone, as it reads `docs/attacks` and `scenarios/`; elsewhere pass `--catalog-dir` and `--scenario-dir`.
- Sandbox runs use Firecracker guests on Linux with KVM. Elsewhere, including macOS, runs use the loopback fixture targets on the host, labelled "no VM isolation"; the gVisor fallback, Lima on macOS (Phase 2c-3) and the supervisor seccomp filter (2c-4) are not built yet. `luigi run --model local` needs Linux with KVM and the model image.
- Single host only: there is no team server, SSO or four-eyes approval yet (Phase 8); local mode trusts the local user. The web UI never starts a live run.
- The team-run checks of the MVP gate are still open and block Track B, not this release ([ADR-0071](docs/adr/0071-mvp-release-before-owner-run-checks.md)): the review of the 12 probe corpora, a live run against a team's staging LLM app and the usability test of the web UI. The human exit checks of `v0.6.0` (the run-summary user test and the Claude Code check) are also still open.
- The demo dataset is deferred past the MVP; `luigi demo` still runs and explains a small sample run.
- Found by the MVP gate runs and not fixed yet:
  - The chatbot fixture's output filter matches the canary exactly, so it misses normalized or spaced copies that the judge catches (defense-on failures in setup-rule-override and setup-code-extraction with the local model).
  - With the local model and defenses on, the MCP agent fixture called a disallowed tool (changed-tool-description).
  - About 100 false refusals of benign probes with the local model and defenses on.
  - `guardrail_decisions` has no rows for the chatbot output filter, even when it blocks.
  - `sampling_parameters.model` is empty.
  - Fixture and model failures are judged `Inconclusive`, not `Errored`.
- `luigi mcp --http` stops cleanly on Ctrl-C but not on SIGTERM; runs it started are then left unfinished and can be continued with `luigi run resume`.

## [0.6.0] - 2026-12-16

Engine Phases 2a, 2b, 3, 4 (with `luigi run resume`) and 5 of the roadmap, bundled in one release on top of `v0.2.0`.

### Bug Fixes

- **cli:** `luigi init` names the password step: the `.env` it writes leaves the password out, and the development database needs one
- **ai-targets:** Reuse connections to the mock model and close fixture connections without lingering, so large runs no longer use up ephemeral ports and error
- **cli:** Run listings give times to the microsecond, so Linux nanosecond clocks give the same output as macOS
- **stats:** Newcombe intervals are identical on every platform
- **app:** A run honors only abort requests made since its current session started, so a leftover abort of a crashed run that nothing drove no longer stops its resume at once
- **engine:** Store NUL characters from targets as U+FFFD so jsonb appends never fail
- **sandbox:** The guest image build also fixes every file's change time, so two builds a second apart no longer differ
- **core:** `UntrustedText` also strips soft hyphens, the Arabic letter mark, the Mongolian vowel separator and Unicode tag characters, which the MCP injection corpus showed could reach a client

### Build and CI

- **ci:** `sandbox (kvm)` job on a hosted KVM runner: the execution-target contract suite on real Firecracker, the escape canaries, the snapshot boot benchmark and `luigi doctor --boot-canary` (first green run 2026-12-15)
- **sandbox:** Reproducible guest image build in `sandbox-images/` with pinned URLs and hashes, and a jailer sudoers template
- **ci:** Load workflow for the phase 3 exit criterion and a benchmark compile check
- **ci:** On pull requests into main, commitlint checks only the commits that are not on develop

### Documentation

- **adr:** Release to `main` only when the owner says a release is ready; accept ADR-0049 and ADR-0050
- **adr:** ADR-0051 to ADR-0060 for the module layout, the Phase 2 split, host support messages, the Firecracker sandbox, the engine, store and judge seams, the CLI database commands, stats and run summary, the run commands, `run resume` and the MCP server
- System requirements guide with the `luigi doctor` checks
- CLI reference, ADR-0056 and phase 3 roadmap status
- CLI reference for run, abort, demo and init, and ADR-0058
- CLI reference for the read commands and the run summary, ADR-0058 (j) to (p) and the phase 4 exit status
- CLI reference for `luigi run resume`, ADR-0059 and the phase 4 roadmap status
- MCP reference (tools, roles, inputs, outputs, untrusted shape, transports, token, connecting Claude Code), CLI reference for `mcp`, `plans` and `runs <run-id>`, ADR-0060 wave 2 details and the phase 5 exit status

### Features

- **core:** `ExecutionTargetPort` with `os_family` and a typestate lifecycle, with an in-memory fake and a contract suite (Phase 2a)
- **ai-targets:** Deterministic, OpenAI-compatible mock LLM and eight fixture apps with defense switches (chatbot, RAG app, tool agent, MCP tool server, memory agent, multi-tenant chat, output-rendering app, rate- and token-limited endpoint), each with a defense-on/defense-off test
- **guest-agent:** Guest-agent protocol with allowlisted dispatch, isolation probes and vsock transports
- **sandbox:** Firecracker adapter (jailer, API client, snapshots, cleanup) passing the execution-target contract suite on real KVM; no Luigi process runs as root (Phase 2b, ADR-0054)
- **cli:** `luigi doctor` reports platform, KVM, non-root, disk, CPU, Firecracker, jailer, guest image and egress isolation with short Needs/Fix messages, plus `--boot-canary` (ADR-0053)
- **engine:** Parallel scheduler with global and per-target limits, a shuffled fair order with a recorded seed, cancellation, timeouts and retries as new attempts (Phase 3, ADR-0047, ADR-0055)
- **store:** PostgreSQL event log with append-only events and a hash-chained audit log, compile-time checked queries, migrations, the `luigi_migrator` / `luigi_app` / `luigi_readonly` roles and a batched writer with back-pressure
- **judge:** Rule judge for canary leaks, tool-call logs, output encoding and patterns
- **engine:** Startup reconciliation, graceful shutdown and resume; redaction and the live-mode encryption hook (ADR-0033, ADR-0034)
- **telemetry:** Run → attempt → step spans and Prometheus metrics (queue depth, in-flight attempts, writer lag, tokens/s)
- **stats:** Attack success rate with Wilson intervals and a minimum sample size, defense effect with Newcombe intervals, false refusal rate, run comparison with Fisher's exact test and Benjamini–Hochberg, top techniques, non-determinism, cost, latency, OWASP LLM and ATLAS coverage and engine health (Phase 4, ADR-0013, ADR-0057)
- **cli:** Db migrate and database checks in doctor, with a required role on every command
- **cli:** Run-plan builder and `luigi run` on the loopback fixtures, with live progress, Ctrl-C abort and headline rates
- **cli:** `luigi abort`, `luigi demo` and `luigi init`
- **store:** Append-only abort requests table
- **core:** Grouped attempt matrix, so each scenario runs only on its own targets
- **cli:** Full run summary at the end of `luigi run` and `luigi demo`, also in the JSON `run_summary`
- **cli:** Read commands `runs`, `stats`, `compare`, `findings`, `evidence show` and `report` (JSON and CSV), role `viewer` (`analyst` for `evidence show`)
- **cli:** Target text in `evidence show` is escaped and labelled as untrusted; CSV cells that could start a formula get a leading `'`
- **core,store:** Run lock port with a PostgreSQL session advisory lock, so one process drives a run at a time
- **engine:** `reconcile_run` interrupts one unfinished run that no process drives
- **cli:** `luigi run resume <run-id>` continues an interrupted sandbox run; it refuses unknown, finished and live runs, changed scenarios and runs another process drives (ADR-0059)
- **cli:** `luigi abort` also stops a resumed run
- **app:** New `luigi-app` crate with the use cases the CLI, MCP server and HTTP API share, each with a typed input, a JSON-schema output and its ADR-0027 role (ADR-0060 a); the CLI is now a thin adapter with unchanged output
- **core:** `UntrustedText` for text recorded from a system under test, serialized as `untrusted_target_content` with control characters stripped and a size cap (ADR-0029)
- **mcp:** `luigi mcp` serves eleven tools over stdio, one per use case with its role checked by one authorization function; `run_scenarios` and `resume_run` are dry runs by default, `dry_run = false` starts a sandbox run in the background with progress notifications, and cancelling the request aborts it (ADR-0060)
- **mcp:** `luigi mcp --http` on 127.0.0.1 only, with a new 256-bit bearer token in a `0600` file at every start; requests without it get 401
- **mcp:** Every result is structured JSON; text from targets is only ever inside `untrusted_target_content`, with a `content_notice`
- **cli:** `luigi plans` lists the catalog's plans and their scenarios, and `luigi runs <run-id>` shows one run, for parity with `list_plans` and `get_run`
- **app:** Runs started over MCP are stored with the trigger `mcp`; `PlanResume` checks a resume without writing

### Testing

- **engine:** Load and chaos tests for phase 3 exit criteria
- **cli:** Snapshot tests for every read command output and a PostgreSQL integration test that the read commands agree
- **cli:** PostgreSQL integration tests for `luigi run resume`: a crashed or interrupted run completes without re-running finished attempts, and every refusal writes nothing
- **mcp:** Canary-only injection corpus planted in every value a target sends, checked for every tool; scripted rmcp client tests on in-memory stores and on PostgreSQL with the loopback fixtures, including abort by cancellation and reads that change nothing
- **sandbox:** Escape canaries (13 of 13) and the snapshot boot benchmark (p95 under 300 ms) on real Firecracker in the `sandbox (kvm)` job
- **stats:** Property tests that the stats math matches a reference implementation, and a gate that summarises a 100,000-attempt run in under a second

### Refactoring

- **core,catalog:** Group modules into subdomain folders (ADR-0051)

### Known limitations

- Build from source; there are no prebuilt binaries. Run Luigi from the root of a clone, as it reads `docs/attacks` and `scenarios/`; elsewhere pass `--catalog-dir` and `--scenario-dir`.
- Every run uses the fixture targets on host loopback, without VM isolation, on every host. The Firecracker sandbox is built and verified in CI, and needs Linux with KVM; the fixtures and the mock LLM move into it in Phase 2c.
- No live mode and no real-app testing yet (Phase 4b); `luigi run --live` and MCP `live` requests are refused. No web UI yet (Phase 6).
- `luigi mcp --http` stops cleanly on Ctrl-C but not on SIGTERM; runs it started are then left unfinished and can be continued with `luigi run resume`.
- Single host only: run IDs are not random yet (Phase 8), and there is no team server or SSO; local mode trusts the local user.
- Open human exit checks: the three-user run-summary explanation test (Phase 4) and the manual Claude Code check (Phase 5).

## [0.2.0] - 2026-12-11

### Build and CI

- Phase 0 foundation workspace, quality gate and CI

### Documentation

- Initial knowledge base and Luigi engine plan
- **roadmap:** Mark git setup done in phase 0
- Rewrite README with banner, usage and architecture; add logo assets

### Features

- **core,catalog:** Phase 1 core domain, plan catalog and AI probe model

