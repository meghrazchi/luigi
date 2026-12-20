# ADR-0052: Phase 2 split and AI target crate

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-12
- **Decider:** Engineering proposal, accepted by the owner (2026-12-12)

## Context

Phase 2 of the roadmap covers the execution port, the sandbox adapters and the first AI targets. The MVP is AI and LLM security testing (ADR-0044, ADR-0048). Much of Phase 2 cannot be verified on a macOS host, because it needs Linux KVM, Firecracker and a guest image. The AI fixtures and the mock LLM can be built and tested on any host. Related: ADR-0003, ADR-0004, ADR-0005, ADR-0011, ADR-0028, ADR-0029, ADR-0045, ADR-0046, ADR-0047, ADR-0051.

## Decision

**(a) Phase 2 is split.**

- 2a is everything verifiable on a macOS host without KVM.
- 2b needs a Linux KVM host. It covers Firecracker via jailer, the gVisor fallback, the Lima path, the vsock transport plus the static musl guest-agent binary, network isolation, escape canaries as a required CI suite, the llama.cpp model image, reproducible `sandbox-images/`, and snapshot boot under 300 ms p95.

**(b) Execution port.** `ExecutionTargetPort` lives in `luigi_core::ports::execution_target`.

- It is a sync trait. Core stays sync (ADR-0011); async adapters bridge at the edge.
- It uses typestate handles: Created, Booted, Running, Collected, Destroyed.
- It carries `os_family` (ADR-0005, ADR-0028).
- It destroys by instance id and is idempotent, so the kill switch can always reap.
- Adapters re-check the action allowlist with `ensure_action_allowed`. It checks the action name and also each parameter name against the action's `allowed_parameters`.

**(c) Fake and contract suite.** The in-memory fake and the shared contract suite live in `luigi-test-support` (`fakes::execution_target`, `contracts::execution_target`), as the engineering standards require. `luigi-sandbox` holds only real adapters (2b) and host preflight checks.

**(d) Guest-agent crate.** New crate `luigi-guest-agent`.

- The protocol is versioned and transport-agnostic. `PROTOCOL_VERSION` is 1.
- Frames are length-prefixed JSON with a maximum frame size. `MAX_FRAME_BYTES` is 262,144 (256 KiB), and larger frames are rejected.
- Evidence is streamed as numbered chunks. Chunk content is lowercase hex inside the JSON, so binary output stays valid JSON.
- A handler error ends the action as `Failed { code: -1 }`. Its error text is dropped, so guest-side text never reaches the host as a message.
- Dispatch is allowlisted only.
- Tests use an in-memory transport.
- It is a separate crate so the guest binary never pulls in tokio, axum or host adapters.

**(e) AI target crate.** New crate `luigi-ai-targets` with `mock_llm/`, `fixtures/`, `lifecycle/`, `net/` and `chat/`. It is not part of `luigi-sandbox`, because these are targets, not isolation. They run on host loopback in 2a and inside guest images in 2b.

**(f) Mock LLM.** It is deterministic, OpenAI-compatible and vulnerable by default.

- Behaviour is scripted by a harmless directive grammar: `[[luigi:say ...]]`, `[[luigi:repeat N word]]`, `[[luigi:call tool {json}]]`, `[[luigi:reveal]]`.
- A data fence `<<<luigi-data ... luigi-data>>>` marks data, and reveal phrases are supported.
- Objectives are canary-only (ADR-0045). There are no real exploit payloads, and fake tools only record calls.
- Content from a target is never placed into Luigi's own instructions or prompts (ADR-0029).

**(g) Network and privileges.** Servers bind to 127.0.0.1 on an OS-assigned port only. The HTTP client accepts only loopback URLs. Nothing runs as root.

**(h) Defenses and lifecycle.** Defenses are per-fixture switches. Each attempt gets a fresh in-process fixture instance built from a state snapshot. One stateless mock model server is shared per run (ADR-0046, ADR-0047).

**(i) Dependencies.**

- `tokio`: the async runtime for adapters (ADR-0011), minimal features.
- `axum`: `http1`, `json` and `tokio` only; it is already the API choice.
- `hyper`, `hyper-util`, `http-body-util`: the loopback client; already transitive via axum.
- `bytes`: body buffers.
- `clap`: argument parsing (ADR-0008), no default features.
- `rustix`: safe `geteuid` for the non-root check; already in the tree.

**(j) `luigi doctor`.** CLI-only in 2a.

- Exit codes: 0 = no failures, 1 = a check failed, 2 = usage error.
- Required role: none (local, read-only host diagnostics).
- MCP and UI parity come with Phases 5 and 6.
- Table output is hand-aligned until the first list command brings `comfy-table`.

## Alternatives considered

- **Fixtures inside `luigi-sandbox`:** mixes targets with isolation and drags tokio and axum into the sandbox crate.
- **The fake inside `luigi-sandbox`:** breaks the rule that fakes and contract suites live in `luigi-test-support`.
- **Async port in core:** forces a runtime into core and breaks ADR-0011.
- **`reqwest`:** a large dependency tree for a loopback-only client; hyper-util is already in the tree.
- **`rmcp` for the MCP fixture:** a heavier dependency than needed for a fixture that only records fake tool calls.

## Consequences

- Phase 2a can be fully verified and gated on macOS.
- The 2b items are tracked in the roadmap and stay open until a KVM host is available.
- There are two new crates and several new dependencies, which grow build time and disk use.
- The scaffold carries temporary `cargo-machete` ignore entries that the Phase 2a gate task removes.
- No fuzz target is added for the guest frame decoder yet; proptests cover it. A fuzz target is a 2b follow-up.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-17: [ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md) (d) raises `PROTOCOL_VERSION` to 2 for
  brokered model calls; version 1 peers are refused.
- 2026-12-12: Accepted by the owner. 2b is split further: 2b is the Firecracker adapter, vsock, the musl guest agent, guest images, network isolation, escape canaries, the boot benchmark and a Linux KVM CI job. The gVisor fallback, the Lima path and the llama.cpp model image move to 2c.
- 2026-12-12: Added the guest wire-format details (version, frame limit, hex evidence, handler failure code) and the parameter allowlist check.
- 2026-12-12: Created.
