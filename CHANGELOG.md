# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
## [Unreleased]

### Bug Fixes

- **engine:** Store NUL characters from targets as U+FFFD so jsonb appends never fail
- **core:** `UntrustedText` also strips soft hyphens, the Arabic letter mark, the Mongolian vowel separator and Unicode tag characters, which the MCP injection corpus showed could reach a client

### Build and CI

- **ci:** Load workflow for the phase 3 exit criterion and a benchmark compile check

### Documentation

- CLI reference, ADR-0056 and phase 3 roadmap status
- CLI reference for run, abort, demo and init, and ADR-0058
- CLI reference for the read commands and the run summary, ADR-0058 (j) to (p) and the phase 4 exit status
- CLI reference for `luigi run resume`, ADR-0059 and the phase 4 roadmap status
- MCP reference (tools, roles, inputs, outputs, untrusted shape, transports, token, connecting Claude Code), CLI reference for `mcp`, `plans` and `runs <run-id>`, ADR-0060 wave 2 details and the phase 5 exit status

### Features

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

## [0.2.0] - 2026-12-11

### Build and CI

- Phase 0 foundation workspace, quality gate and CI

### Documentation

- Initial knowledge base and Luigi engine plan
- **roadmap:** Mark git setup done in phase 0
- Rewrite README with banner, usage and architecture; add logo assets

### Features

- **core,catalog:** Phase 1 core domain, plan catalog and AI probe model

