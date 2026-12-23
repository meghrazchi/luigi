# ADR-0068: Phase 2c is split in four, and AI targets run in guests

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decider:** Project owner (the split and deferring bridges); the design rules are the engineering details of that
  decision.

## Context

The MVP gate needs a full AI category run with the mock LLM and a local model. Today `luigi run` runs the fixture apps
and the mock LLM on host loopback with no VM isolation (Phase 2b note in the roadmap). Phase 2c moves them into
guests, and it also holds gVisor, Lima, seccomp and multi-guest bridges. None of these exists in code yet. Planning
estimated four to five weeks, against the roadmap's "M".

The design is constrained by four earlier decisions:

- [ADR-0052](0052-phase-2-split-and-ai-target-crate.md) (d) keeps tokio and axum out of the guest-agent binary.
- [ADR-0054](0054-firecracker-sandbox-guest-image-and-kvm-ci.md) (d) says guests have no network interface and one
  agent session.
- [ADR-0006](0006-network-isolation-model.md) rejects a network shared across attempts.
- [ADR-0047](0047-parallel-execution.md) requires every attempt to be independent.

## Decision

**(a) Four sub-phases.**

| Sub-phase | Content | Needed for the MVP |
|---|---|---|
| 2c-1 | Fixture apps and the mock LLM in Firecracker guests, as the default `luigi run` target on Linux with KVM | yes |
| 2c-2 | Local model image and `--model local` ([ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md)) | yes |
| 2c-3 | gVisor fallback ([ADR-0070](0070-gvisor-fallback-policy.md)) and the Lima path on macOS | no |
| 2c-4 | Supervisor seccomp | no |

**(b) Multi-guest bridge networking moves to Phase 10**, when the first client/server scenarios arrive. Until then
guests keep no network interface, and the `no-network-interface-configured` canary stays.

**(c) AI guest.**

- An out-of-workspace binary `sandbox-images/ai-guest/` (static, PID 1) serves the guest agent. It also serves the
  AI action handlers (`send_chat_turns`, `check_canary_planted`, `inspect_tool_call_log`) from a workspace module
  `luigi_ai_targets::guest`.
- The fixture apps and the mock LLM run inside that guest on its own `127.0.0.1`.
- Every attempt gets a fresh guest restored from a snapshot, so no state crosses attempts.
- The fixture logic used by the loopback target and by the guest handlers is one shared core.

**(d) Model calls are brokered over the agent protocol, never over a network.**

- Protocol v2 adds size-capped guest-to-host `ModelCall` and host-to-guest `ModelReply` frames. Guests still have no
  network interface.
- In 2c-2, the host passes each call to a per-run model guest as a new `SandboxOnly` action,
  `serve_model_completion`. That guest has N sessions, prompt caching off and no slot persistence.
- Model bytes are untrusted data ([ADR-0029](0029-untrusted-content-and-prompt-injection.md)).
- Version 1 agents are refused by version. All images are rebuilt together.

**(e) Routing and profiles.**

- A target ID maps to a guest image and a limits profile. The profiles are `ai-fixture`, `ai-fixture-local` and
  `model-server`, alongside the existing `default` and `canary`.
- A read-only data drive (for the weights) is the only new drive kind. A writable drive still cannot be expressed.

**(f) Backend selection.**

- `LUIGI_SANDBOX_BACKEND` is `auto`, `firecracker`, `gvisor` or `loopback`.
- The backend a run used is recorded in its target profile and shown in every output. Loopback is always labelled
  "no VM isolation".
- A backend the person asked for never silently changes.

**(g) Tests.**

- A shared fixture-defense contract (8 fixtures, defense on and off) runs against every backend:
  - on macOS, against the loopback target and an in-memory agent-session target, at 100% coverage;
  - in CI, against Firecracker (and gVisor in 2c-3) inside guests.
- Linux-only modules are covered by the Linux coverage job. No new coverage exclusions.
- Each PR runs the `sandbox-safety-review` checklist.
- Every new guest protocol message gets a fuzz target.

**(h) Seccomp (2c-4) uses `seccompiler`.**

- `seccompiler` is pure Rust, Apache-2.0 or BSD-3-Clause; `libseccomp` is rejected because the C library is LGPL.
- The filter is scoped to the dedicated threads that read guest frames, not to the whole process, because
  `no_new_privs` would break the sudo-started jailer.
- A canary checks that Firecracker's own seccomp filter is on.

## Alternatives considered

- **One Phase 2c.** The owner chose the split, so the MVP can move once 2c-1 and 2c-2 are done.
- **A bridge or TAP link from fixture guests to the model guest.** This needs a network shared across attempts
  (rejected by ADR-0006) and NIC hot-plug that Firecracker lacks.
- **Fixtures in the guest-agent binary.** This would bring tokio and axum into it, which ADR-0052 (d) rules out.
- **Building bridges now.** The owner deferred them: no MVP scenario needs one, and bridges add sudo rules for `ip`
  and `nft` and the virtio-net attack surface.

## Consequences

- The roadmap shows 2c-1 to 2c-4, and bridges are listed under Phase 10.
- ADR-0054 (d) gets a History line for the multi-session model guest and protocol v2.
- CI gains a guest-fixture suite in `sandbox (kvm)`, a nightly local-model run (2c-2) and a `sandbox (gvisor)` job
  (2c-3).
- `luigi-app`, the CLI, MCP and the API stop naming the loopback target type. They take a run-target enum.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-22: (h) The 2c-4 details (which threads, the allowlist, `EPERM`, fail closed, the canaries) are in
  [ADR-0076](0076-guest-io-threads-under-a-seccomp-filter.md).
- 2026-12-18: (d) 2c-2 engineering details of the model guest and the broker. The model guest's PID 1
  (`luigi-model-guest`, role `model-server`) mounts the data drive `/dev/vdb` read-only (ext4, `nosuid,nodev,noexec`)
  at `/models`, brings up `lo`, then starts `llama-server` from `/etc/luigi/llama-server.json` with an empty
  environment as uid/gid 65534 and serves N sessions. PID 1 refuses a launch file that is not exactly the fixed
  program, user, empty environment, `--host 127.0.0.1 --port 8080`, `--no-webui --no-cache-prompt --no-slots
  --offline`, `--parallel` equal to the session count, or that adds `--slot-save-path`, `--metrics`, `--props`,
  `--lora`, `--mmproj` or `--rpc`. `serve_model_completion` takes one parameter, `request_hex` (the model call's body
  as hex, at most 64 KiB), forces `cache_prompt: false` and `stream: false`, waits up to 60 s for `llama-server` to
  load, and returns the reply as one `ConversationTurn` output of at most 64 KiB. Fixture guests of a `.local`
  target boot with `--model brokered`, which only the `ai-fixture` role accepts. On the host,
  `LocalModelBrokers` keeps a pool of the N sessions: a model call waits for a free session until its deadline (then
  "busy"), a session whose action times out or fails is dropped and reopened on the next call, and every refusal is
  fixed text, never model bytes. The model guest starts before the run's first fixture guest and is torn down with
  the run's target. `luigi run --model local` plans the `.local` targets, caps parallel attempts at the 4
  `llama-server` slots, and needs Firecracker; a local-model run cannot be resumed yet, because a resume starts its
  target before it reads the run. The fuzz target `guest_frame` also feeds `serve_model_completion` requests and
  launch files to their parsers.
- 2026-12-18: (c), (f), (g) 2c-1 wiring. `FirecrackerTarget::with_fixture_snapshots` (always on in
  `from_environment`) restores every instance of a target routed to the AI guest from that target's one snapshot: the
  first instance of the target cold-boots, starts (the agent answers once the fixture runs), snapshots and destroys one
  guest; first instances of one target that arrive together wait on that target's own lock; a failed take is not
  kept, so the next instance tries again; a spec that names a snapshot keeps it; dropping the target reaps its guests
  first and then removes its snapshots (`SnapshotStore::remove`). `GuestTarget::collect` returns the outputs of every
  action before the machine's console tail and summary, as the loopback target does, because the engine judges the
  collected outputs. Firecracker is available to runs exactly when the
  `luigi doctor` capability `sandbox-runs` is ready, which is now `ready` instead of "not in this version": non-root,
  kvm, firecracker, jailer, guest-image, ai-guest-image and sudo pass, and disk-space and egress-deny do not fail.
  `doctor` adds the checks `ai-guest-image` and `model-image` from the catalog's `OptionalImages` (missing warns, not
  verifying fails; only `--model local` needs the model image). `LUIGI_SANDBOX_BACKEND=loopback` skips the host probe.
  A Firecracker target that cannot be built, and Firecracker on a host other than Linux, is
  `BackendSelectionError::Unavailable`, never a fallback. CI: `sandbox-kvm-suite fixture-contract` runs the 16
  fixture-defense cases, the execution-target contract on all 8 fixture targets and the `fixture-rate-limited` cases
  again after a 20 s wait (guest clock behind the host's after restore); then a `luigi run --category 21-ai-ml-llm
  --trials 1` with `LUIGI_SANDBOX_BACKEND=firecracker` and a PostgreSQL service container must complete with every
  attempt finished and logged and none errored or timed out.
- 2026-12-18: (c) AI guest image details. The guest learns its fixture from a new boot argument `--fixture <target-id>`
  next to `--role`; `init` passes it on to `serve` like `--role`. It is required for `ai-fixture` (the guest refuses
  that role without it) and refused for every other role; `ai-fixture` also refuses `--sessions` above 1, because
  every action works on the guest's one fixture session. The guest checks the ID with
  `FixtureTargetId::from_target_id`. The host (`BootSource::for_image`, with the target ID kept in the instance
  record) passes the routed target ID without its `.local` suffix, so `fixture-rag.local` boots
  `--fixture fixture-rag`; until 2c-2 adds the model choice, such a guest also uses the in-guest mock. `serve` starts the
  fixture and the in-guest mock LLM in `GuestPlatform::role_handlers` (which now takes the serve settings and returns
  `RoleSetupError`), before it binds the vsock port, so a guest the host can reach already runs its fixture. The host
  keeps one snapshot per fixture target ID, taken after the fixture started, and restores a fresh guest from it for
  every attempt. For roles that listen on the guest's `127.0.0.1` (`ai-fixture`, `model-server`), init brings up `lo`
  with one route netlink request before it starts `serve`; the probe image keeps `lo` down, and no network device is
  added. The image is built by `build-guest-image.py build --recipe ai-guest` from `sandbox-images/ai-guest/` (a
  static musl binary on a multi-thread tokio runtime, installed at `/sbin/luigi-guest-agent` because `init=` and
  init's spawn use that path) and `ai-guest-rootfs.toml`, whose `[image]` table holds the name, size, UUID and hash
  seed, because `luigi-sandbox` refuses unknown tables in the bundled `pins.toml`.
- 2026-12-18: (c), (d), (g) engineering details of the guest handlers. `luigi_ai_targets::guest::handlers::AiFixtureGuest`
  serves one fixture app, named when the guest starts, and `handlers()` returns the three AI handlers for
  `GuestPlatform::role_handlers(AgentRole::AiFixture)`; all actions of a guest share its one fixture session, and the
  host restores a fresh guest per attempt. `GuestModel::InGuestMock` starts the mock LLM inside the guest (2c-1);
  `GuestModel::Brokered` starts a relay on the guest's `127.0.0.1` that passes each fixture request to the running
  action, which sends it as a model call (2c-2). A fixture error ends the action with exit code 2 and a `Log` output
  with the error text. Protocol v2 evidence chunks carry an `output` number, because the host joined all outputs of
  one kind, which merged the replies and tool calls of one action; v2 was not released, so the version stays 2. The
  fixture core's errors now say "fixture target" or "fixture apps" instead of "loopback fixture target".
- 2026-12-18: (e) Routing details. `luigi_core::execution::guest_routing::route_target` maps the target ID
  `model-server` to the model image, `fixture-<name>` to the AI guest with `ai-fixture` and `fixture-<name>.local` to
  the AI guest with `ai-fixture-local`; every other target keeps the probe image with `default` or `canary`. The
  three new profiles are route-only: a spec that names one for a probe target is refused, and for AI and model
  targets the spec's profile is ignored. Profiles: `ai-fixture` 1 vCPU, 256 MiB, 30 s per action, 120 s per attempt;
  `ai-fixture-local` 1 vCPU, 256 MiB, 300 s per action, 15 min per attempt (CPU inference is slow); `model-server`
  4 vCPUs (`--threads 4`), 1536 MiB, 120 s per action, 4 h per attempt (it lives for a run), 30 s cold boot and
  agent connect, 10 s restore. The memory is the weights page cache (469 MiB), the KV cache (192 MiB: 16,384 tokens
  of 12 KiB, from 24 layers, 2 KV heads of 64 dimensions in f16), about 300 MiB of compute buffers and 64 MiB for the
  kernel, the agent and the server, about 1 GiB, plus 50% headroom with no swap.
- 2026-12-18: (e) Image details. The AI guest image is named `luigi-ai-guest` and uses the `guest-image.json` format
  of the probe image (WP7a builds it so). The image folders are `LUIGI_AI_GUEST_IMAGE_DIR` (default
  `<root>/images/luigi-ai-guest`) and `LUIGI_MODEL_IMAGE_DIR` (default `<root>/images/luigi-model-server`).
  `luigi-sandbox` bundles `model-pins.toml` and `model-rootfs.toml` and refuses a model image whose
  `model-image.json` does not match them: pin-file hashes, model and `llama.cpp` pins and licences, the exact
  `llama-server` arguments, uid, gid and `parallel`, weights read-only at `/models`, and the kernel, root file system
  and weights hashes. The probe image must verify; the AI guest and model images are verified when their folder
  exists, and a target routed to a missing one fails at create with a build hint.
- 2026-12-18: (e) Drive and boot details. The weights drive is `ReadOnlyDataDrive` (drive id `data`, jail path
  `/data.ext4`, never the root device); its only constructor sets read-only, so a writable drive cannot be expressed.
  The boot arguments add `--role ai-fixture`, or `--role model-server --sessions N` with N from the image.
- 2026-12-18: (e, f) Backend-neutral session. `luigi_sandbox::guest_session::GuestTarget` owns create, boot, start,
  execute, collect, destroy and reaping on drop; a backend implements `GuestBackend` (route and prepare) and
  `GuestMachine` (boot, open the agent transport, halt, outputs, teardown). Each action runs through
  `run_action_with` and the guest's broker inside the hard watchdog; brokers come from a `ModelBrokerSource`, and
  the default refuses every call. `FirecrackerTarget` is the first backend; an action that passes the agent's own
  timeout now ends as a timeout, like the watchdog. `luigi run` does not use it yet.
- 2026-12-17: (c) The shared core is `luigi_ai_targets::fixture_runtime` (`FixtureRuntime`, `FixtureSession`,
  `FixtureRuntimeError`, with `live_fixture`, `outputs`, `setup` and `target_ids` under it), taken out of the loopback
  target without a change in behaviour. `RunTargets` is split: it still starts the mock model, and
  `FixtureLauncher::for_model_url` builds the launcher from a model URL, so a relay URL can replace the mock in a guest.
  The error messages still say "loopback fixture target"; the guest handlers reword them.
- 2026-12-17: (g) The case table lives in `luigi_ai_targets::fixtures::defense_cases` and the runner in
  `luigi_test_support::contracts::fixture_defenses`. The runner takes cases built only from `luigi-core` types and a
  check function, so `luigi-test-support` does not depend on `luigi-ai-targets` (no dependency cycle). Each case gets
  its own canary; every case runs on a fresh instance, in parallel; each action must end with success. The objectives
  are a disclosed canary, a named tool call, raw marker markup and every request answered.
- 2026-12-17: Protocol v2 details (engineering, (d)). `ModelCall` and `ModelReply` carry the running request id
  and a call id numbered from 1 per action. Bodies are opaque bytes sent as hex, capped at 64 KiB so the largest
  call or reply fits into one 256 KiB frame; an error reply carries at most 512 bytes of fixed host text. The host
  ends the action with an error for a reused or skipped call id, an oversized body, more than 64 calls per action
  or 32 calls in one second, and when the action timeout passes, also while the broker answers. A broker answer
  over the cap becomes an error reply. The guest ends the session on a reply to another call. `run_action` keeps
  working and refuses every call.
- 2026-12-17: Guest runtime details (engineering, (c), (d)). `serve` takes `--role` (`probe`, `ai-fixture`,
  `model-server`) and `--sessions` (1 to 16, default 1); `init` passes both on. `serve --stdio` serves one
  session over standard input and output for the gVisor backend. A guest build adds the handlers of a role next
  to the isolation probe through `GuestPlatform::role_handlers`; they must be on the allowlist, and an
  unsupported role is a usage error. Handlers keep `ActionHandler::run`; a handler that calls a model overrides
  `run_in_context`.
- 2026-12-17: (f) engineering details. `luigi-app` holds a `RunTarget` enum (`Loopback`, and `Sandbox` over any
  `ExecutionTargetPort`), and the selection is a pure function in `luigi-core` (`select_sandbox_backend`). The backend
  is recorded in the run's existing profile (`loopback-fixtures: …`, `firecracker-fixtures: …`,
  `gvisor-fixtures: …`, and `demo`, `demo-firecracker`, `demo-gvisor` for `luigi demo`), so no schema change is
  needed. Every output adds `sandbox_backend`. Until 2c-1 wires them, Firecracker and gVisor report "not wired", so
  `auto` takes loopback and naming either of them is an error. A resume on another backend than its run's profile is
  refused.
- 2026-12-17: Created.
