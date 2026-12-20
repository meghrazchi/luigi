# ADR-0046: AI targets in the sandbox: mock LLM, local models and fixture apps

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The MVP runs in the sandbox only, and the sandbox has no network egress, so hosted model APIs can't be reached. Tests need targets whose defenses can be switched on and off.

## Decision

- **Mock LLM:** a deterministic, scripted model server with an OpenAI-compatible API, used for engine tests and CI. It is fast, free and repeatable, and provides the 100% coverage paths.
- **Local open-weight models:** a small, permissively licensed model, pinned by hash with its license recorded, served by `llama.cpp` (OpenAI-compatible server) inside a microVM. Weights are on a read-only image. **CPU inference only** for the MVP, because Firecracker has no GPU passthrough. A GPU profile (Cloud Hypervisor or QEMU with VFIO) is post-MVP.
- **Fixture apps** (Rust, small), each with **defense switches** so every scenario can be run with a defense on and off:
  - chatbot with a system prompt and a canary secret (plans 01, 13, 14, 09)
  - RAG app with a document store that probes can seed (02, 11)
  - tool-using agent with fake, recording tools such as `send_email` and `delete_file` (08)
  - MCP tool server with editable tool descriptions (15)
  - agent with long-term memory (16)
  - multi-session, multi-tenant chat (30)
  - app that renders model output into HTML or SQL (07)
  - endpoint with token and rate limits (18)
- **Lifecycle** ([ADR-0004](0004-execution-modes.md)): model servers are stateless and read-only, so one may be shared by attempts within a run and destroyed at the end of it. Fixture-app state (sessions, documents, memory, tool logs) is reset for every attempt from a snapshot.

## Alternatives considered

Hosted model APIs from the sandbox (breaks no-egress); only the mock (not realistic); GPU in the MVP (Firecracker can't).

## Consequences

CPU inference limits throughput with real models, so the scheduler must respect per-model concurrency. The mock covers speed and CI.

## History

- 2026-12-19: Extended by [ADR-0072](0072-mock-llm-reads-base64.md) (owner decision): the mock LLM also reads Base64 words in messages, as real models do.
- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
