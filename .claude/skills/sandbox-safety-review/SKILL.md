---
name: sandbox-safety-review
description: Safety review checklist for any change touching the sandbox, guest agent, scenario actions, network isolation, safety policy or anything that executes code. Use before opening a PR for such changes, or when asked whether something could harm the host, the network or other systems.
---

# Sandbox safety review

Goal (ADR-0004): in sandbox mode (the default), nothing Luigi runs may affect the host OS, the real network or any other system. In live mode, Luigi only touches authorized, in-scope targets, only with read-only or verifiably reversible actions.

Review the diff against every item. Any "no" blocks the PR.

## Execution
- [ ] Scenario actions run only inside the guest. The host or supervisor never runs scenario-provided input as a command.
- [ ] New actions are typed Rust with validated, bounded parameters, and take no shell or interpreter strings.
- [ ] No `unsafe`, no `std::process::Command` built from scenario data.

## Isolation
- [ ] There are no host mounts. The rootfs is read-only and the overlay is discarded.
- [ ] By default there is no NIC. Multi-guest scenarios use a per-attempt bridge with no route, NAT or DNS forwarding.
- [ ] The egress-deny pre-check still runs and still fails closed.
- [ ] cgroup limits (CPU, memory, pids, IO) and timeouts are set and covered by tests.
- [ ] The sandbox is destroyed after every attempt, including on panic, abort and supervisor crash (reaper test).

## Policy and audit
- [ ] `SafetyPolicy` rejects anything outside the profile, and a test proves the rejection gives `BlockedBySafetyPolicy`.
- [ ] Audit records are written for the decision.
- [ ] Manifest and image hashes are checked before running.

## Tests
- [ ] The escape canary suite passes on Firecracker **and** gVisor adapters.
- [ ] A negative test exists for each new capability (it tries to exceed the limit and is blocked).
- [ ] Fuzz targets cover any new parser or protocol message.

## Live mode (ADR-0004), if the change touches live execution, scope, modes or `live_impact`
- [ ] The default mode is still `sandbox`. Nothing switches mode silently, and missing or invalid config refuses to run.
- [ ] Every live target is checked against `luigi-scope.toml` (target, validity window) before **each** attempt, not only at run start.
- [ ] `sandbox-only` (or missing `live_impact`) scenarios can never run live. `reversible` scenarios have rollback steps that are verified after the attempt.
- [ ] Live runs need the confirmed plan hash. A changed plan invalidates the approval.
- [ ] MCP cannot start a live run without human approval. `mcp.allow_live` defaults to false.
- [ ] Per-target rate and concurrency limits apply. Abort runs rollback.
- [ ] Audit records the scope hash, the authorization reference, the plan hash and the approver.
- [ ] Tests run the live adapter only against real-like targets inside the sandbox, never against real systems in CI.
- [ ] All live traffic goes through the egress allowlist proxy, and a test proves that any destination outside the scope file is refused.
- [ ] LLM app runs stop hard at their token and cost budget, and the dry run shows the estimate (ADR-0048).

## Team, cloud and untrusted content
- [ ] Live runs need four-eyes approval: the approver is never the requester (ADR-0027). Local mode cannot run live.
- [ ] Cloud targets pass the provider-rules check: provider, acknowledged rules version, activity class, permitted service; `provider = other` is blocked by default (ADR-0039).
- [ ] Target-originated content stays `UntrustedText`, wrapped as data in MCP and AI-judge inputs, and never triggers actions (ADR-0029).
- [ ] Evidence is redacted before it is stored and encrypted at rest (ADR-0033).
- [ ] Crash at any point leaves no running sandbox and no live change without a rollback (ADR-0034).

Write the result as a "Safety review" section in the PR description, listing each item and its evidence (test name or CI job).
