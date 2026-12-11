# ADR-0004: Execution modes: sandbox by default, opt-in live mode

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner (the guardrails are an engineering proposal inside this decision)

## Context

The owner requires that nothing harms the host OS, the network or anything else. The owner also wants a switch that can
run scenarios against **real systems**, with the sandbox as the default. Running on the real system is how you
prove that the controls in *your* environment actually work, for example that your real identity provider locks
accounts or that your real SIEM fires a detection rule.

Live mode can affect production systems, other people's systems if a target is wrong, and availability. Nothing should
be damaged in either mode, so live mode needs guardrails that replace the isolation the sandbox gives.

## Decision

### The switch

- `execution_mode` has two values: `sandbox` (default) and `live`.
- Precedence: CLI flag `--mode` > environment `LUIGI_EXECUTION_MODE` > config file `execution_mode` > default `sandbox`.
- Every interface shows the mode. The CLI prints a `LIVE` banner; the UI shows a persistent red `LIVE` bar; MCP responses include `execution_mode`.
- If anything is missing or invalid (no scope file, expired authorization, unknown target), Luigi **falls back to refusing**. It never silently switches to the other mode.

### Sandbox mode (default)

- Every scenario action executes inside a disposable sandbox ([ADR-0005](0005-sandbox-technology.md)); the host never executes scenario actions.
- No network egress ([ADR-0006](0006-network-isolation-model.md)), no host mounts, hard resource and time limits.
- Anything with state is reset for every attempt. Stateless, read-only target services (e.g. a model server, [ADR-0046](0046-ai-targets-in-the-sandbox.md)) may be shared by attempts within one run, and are destroyed when the run ends.
- A safety policy check runs before every attempt; any violation gives `BlockedBySafetyPolicy` and an audit record.
- Escape canaries are a required CI suite; a failing canary blocks merge and release.

### Architecture

- `SandboxPort` becomes `ExecutionTargetPort`, with two adapters: `SandboxTarget` (Firecracker/gVisor, unchanged) and `LiveTarget`.
- The same scenario manifest, allowlisted actions, judge, stats and audit pipeline are used in both modes. Only where actions execute changes.

### Guardrails for live mode (all required)

1. **Authorization scope file** (`luigi-scope.toml`). It lists the allowed targets (hosts, CIDRs, domains, cloud accounts, tenants), and for each one the owner, an authorization reference (ticket or approval), and a `valid_from` / `valid_until` window. Any target outside the scope, or outside the window, gives `BlockedBySafetyPolicy`. Broad ranges (wider than a /24, or a whole cloud organization) are rejected unless the scope file marks them `broad_scope_acknowledged = true`.
2. **Live-safe scenarios only.** Each manifest declares `live_impact`:
   - `read-only` (inspect configuration, query logs): allowed.
   - `reversible` (e.g. create a test account, drop an EICAR file, emit a synthetic event): allowed only with `[[rollback]]` steps, and rollback is verified after the attempt.
   - `sandbox-only`: never runs live. This is the default when the field is missing.
   Denial-of-service, resource exhaustion and anything not reversible are always `sandbox-only`.
3. **Explicit confirmation per run.** Live runs always do a dry run first. The dry run produces a **run plan** (targets, scenarios, actions, rollback) with a hash. The CLI asks for interactive confirmation. Non-interactive use needs `--confirm-live <plan-hash>`, so a changed plan cannot run on an old approval.
4. **MCP is restricted.** Live mode over MCP is **disabled by default** (`mcp.allow_live = false`). When an operator enables it, an agent can only request a dry run and receive the plan hash. A human must approve the hash in the CLI or UI before the run starts.
5. **Blast-radius limits.** By default, one concurrent attempt per target and a rate limit per target. Optional maintenance windows in the scope file. Per-run limits on attempt count and wall-clock time.
6. **Kill switch and rollback.** `luigi abort` stops live runs as well. Rollback steps run on abort, timeout and error, and any rollback that fails is raised as a Critical **engine** finding.
7. **Least privilege.** Credentials are read per target from the OS keychain or environment, and must be dedicated, least-privileged test accounts. They are never logged and never sent to the AI judge.
8. **Audit.** Live runs write audit records that include the scope-file hash, the authorization reference, the approved plan hash and who approved it.
9. **No change to content rules.** [ADR-0003](0003-defensive-only-scope.md) still applies in both modes: benign probes, synthetic telemetry and standard test artifacts only. No exploit payloads, no malware, no credential-attack wordlists.

### Stats

- Runs, attempts and findings record `execution_mode`. Stats and UI filter by mode, and live and sandbox results are never mixed in one number unless the user asks for it.

### Testing

- `LiveTarget` is tested against "real-like" targets that run **inside the sandbox**. CI never runs live mode against a real system.
- Property tests cover scope matching (CIDR, domain wildcard, time window) and mode precedence, and show that a missing or invalid scope always refuses.
- Contract tests show that both adapters behave the same for the same scenario.
- A negative test exists for every guardrail above.

### Team approvals and cloud rules

- In team mode, live runs follow the four-eyes approval rule from [ADR-0027](0027-team-deployment-and-access-control.md): the approver is never the requester.
- **MVP exception** ([ADR-0048](0048-real-llm-app-targets.md)): before the team server exists, live runs are allowed for `llm-app` targets only, confirmed by the operator with a recorded authorization reference.
- All live traffic goes through Luigi's egress allowlist proxy, which only allows hosts and ports in the scope file.
- Cloud targets must also pass the provider-rules check from [ADR-0039](0039-cloud-provider-testing-rules.md).
- All target-originated content is untrusted ([ADR-0029](0029-untrusted-content-and-prompt-injection.md)).

## Alternatives considered

- **Sandbox only, no live mode.** Safest, but it cannot prove controls in the owner's real environment.
- **Running on the host with care, no sandbox.** Unsafe.
- **Live mode without a scope file**, guarded only by a flag. Too easy to aim at the wrong target, and offers no evidence of authorization.
- **Separate tool for live checks.** It would duplicate the manifests, judge and stats, and the two would drift.
- **Live mode default.** Rejected by the owner, because the sandbox must be the safe default.

## Consequences

- Luigi can verify controls on real infrastructure, which makes its findings directly actionable.
- Sandbox mode needs virtualization support ([ADR-0005](0005-sandbox-technology.md)) and adds boot latency, which snapshots and warm pools offset.
- Live mode adds risk. The guardrails, confirmation flow and rollback add work, covered by roadmap Phase 8 (after the MVP).
- The `sandbox-safety-review` skill gains a live-mode section, and scenario authors must classify `live_impact`.
- Users are responsible for having authorization for every target in the scope file. Luigi records the authorization reference but cannot verify it.

## History

- 2026-12-11: Allowed live mode in the MVP for LLM app targets (operator confirmation plus authorization reference until the team server ships), and added the egress allowlist proxy.
- 2026-12-11: Allowed stateless, read-only target services such as model servers to be shared within a run; anything with state is still reset per attempt.
- 2026-12-11: Added the four-eyes approval for live runs (team deployment), the cloud provider rules check and untrusted content handling.
- 2026-12-11: Changed from "Mandatory sandboxed execution" to execution modes: the sandbox is the default, and live mode is opt-in with guardrails (owner decision).
- 2026-12-11: Created.
