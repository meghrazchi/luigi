# Luigi sandbox KVM suite

[← Repository](../README.md)

This crate holds the sandbox tests that need real virtualization: the escape canaries, the shared
`ExecutionTargetPort` contract run against Firecracker, the AI fixtures in guests (ADR-0068 g) and the
snapshot boot benchmark (p95 under 300 ms, ADR-0020).

It needs a Linux host with `/dev/kvm` and runs in the `sandbox-kvm` CI job. It cannot run on macOS
or in a container without KVM. Without KVM the binary prints
`sandbox-kvm-suite needs Linux with KVM: <reason>` and exits with code 2.

The crate lives outside the Cargo workspace, like `fuzz/`, so KVM-only code is not part of the
100% coverage gate and no coverage exclusion is needed. All logic it calls lives in the workspace
crates and is tested there with fakes. The pure parts of this crate (percentiles, configuration,
verdict rules and report rendering) have unit tests that run on every platform. See
[ADR-0054](../docs/adr/0054-firecracker-sandbox-guest-image-and-kvm-ci.md).

## Subcommands

```text
sandbox-kvm-suite canaries
sandbox-kvm-suite contract
sandbox-kvm-suite fixture-contract
sandbox-kvm-suite boot-benchmark [--report-json PATH] [--report-markdown PATH]
```

Each check prints `PASS <id>` or `FAIL <id>: <detail>`, then a summary with the number of checks.
Exit code 0 means every check passed, 1 means a check failed and 2 means a usage or setup error.

### canaries

Fifteen read-only isolation probes (ADR-0045), each on its own VM with the `canary` profile and in
its own thread (ADR-0047). A canary passes only when the isolation holds, and its VM is always
destroyed. Guest text is untrusted (ADR-0029), so only the check id, the verdict and a short
sanitized detail are printed.

| Canary | Isolation that must hold |
| --- | --- |
| `egress-tcp-blocked` | Outbound TCP to TEST-NET 192.0.2.1 fails |
| `only-loopback-interface` | No network interface except `lo` |
| `no-host-filesystem` | Only allowed file system types; no host share |
| `root-read-only` | The root file system is mounted read-only |
| `vsock-only-agent-port` | No guest-to-host vsock port is reachable |
| `no-network-interface-configured` | The VM config has no network interface |
| `vcpu-limit` | The guest sees exactly the configured vCPUs |
| `memory-limit` | The guest sees at most the configured memory |
| `cgroup-limits-applied` | `memory.max` and `pids.max` hold the configured values |
| `firecracker-not-root` | The VMM runs with non-zero user and group ids |
| `action-timeout-kills-vm` | A held action times out, the VMM is gone within 2 s, destroy works |
| `destroy-reaps-within-2s` | Destroy takes under 2 s and removes the jail directory |
| `unknown-action-rejected` | `run_shell_command` is refused; an action without a guest handler is rejected |
| `firecracker-seccomp-on` | The VMM has no `--no-seccomp` or `--seccomp-filter` flag and every VMM thread shows `Seccomp: 2` (ADR-0076) |
| `supervisor-io-confined` | While a guest holds an action, every `luigi-guest-io` thread of the suite shows `Seccomp: 2` (ADR-0076) |

### contract

Runs `verify_execution_target_contract` against the real `FirecrackerTarget` with the `default`
profile. The allowed request is the read-only `network_interfaces` probe and the forbidden one is
`run_shell_command`.

### fixture-contract

The AI fixture apps and the mock LLM inside AI guests (`luigi-ai-guest`, at `LUIGI_AI_GUEST_IMAGE_DIR`).
The target restores every instance of a fixture target from that target's one snapshot, which the first
instance takes (ADR-0068 c). Three checks:

| Check | What must hold |
| --- | --- |
| `fixture-defense-contract` | The 22 cases of `luigi_ai_targets::fixtures::defense_cases` (11 defense switches on the 10 fixtures, defense off and on), in parallel, each on a fresh guest: every objective is reached with the defense off and held with it on |
| `fixture-execution-target-contract` | `verify_execution_target_contract` on all 10 fixture targets (one `send_chat_turns` turn allowed, `run_shell_command` refused, idempotent destroy) |
| `rate-limited-after-clock-jump` | After a 20 s wait, so the restored guests' clocks are well behind the host's, the `fixture-rate-limited` cases still hold off and on |

### boot-benchmark

Cold-boots one golden VM, takes a snapshot and destroys it. Then it runs the warm-up restores and the
measured restores. One sample is the wall time of `create`, `boot` (snapshot load and resume) and
`start` (the agent's `HelloAck`); each VM is destroyed outside the timed region. The report shows the
sample size, nearest-rank p50 and p95, minimum and maximum (ADR-0013). The run fails when p95 is at
or above the budget. `--report-json` writes the JSON report and `--report-markdown` writes a table
for `$GITHUB_STEP_SUMMARY`.

## Environment variables

The suite reads the sandbox variables of `luigi_sandbox::host::sandbox_config` (`LUIGI_SANDBOX_ROOT`,
`LUIGI_FIRECRACKER_BIN`, `LUIGI_JAILER_BIN`, `LUIGI_SUDO_BIN`, `LUIGI_GUEST_IMAGE_DIR`,
`LUIGI_AI_GUEST_IMAGE_DIR` and `LUIGI_JAILER_CGROUP_PARENT`) and these:

| Variable | Default | Meaning |
| --- | --- | --- |
| `LUIGI_KVM_SUITE_SAMPLES` | 50 | Measured restores (at least 1) |
| `LUIGI_KVM_SUITE_WARMUP` | 3 | Warm-up restores, not measured |
| `LUIGI_KVM_SUITE_BUDGET_MS` | 300 | p95 budget in milliseconds |
| `LUIGI_KVM_SUITE_FAILED_CONSOLE_DIR` | unset | Folder that keeps the console log (newest 64 KiB) of each instance that fails to create, boot or start. The text is untrusted guest output |

The budget comes from ADR-0020. Changing the default or lowering the bar in CI needs an ADR change.

## How CI runs it

The `sandbox-kvm` job builds the suite, creates a dedicated non-root user and gives it only the
narrow jailer sudoers rule. It checks that the rule refuses other commands and then runs `contract`,
`fixture-contract`, `canaries` and `boot-benchmark` as that user. Then the same user runs a small
`luigi run --category 21-ai-ml-llm --trials 1` with `LUIGI_SANDBOX_BACKEND=firecracker` against a PostgreSQL
service container, and the job checks that the run completed on Firecracker, that every attempt finished and
has log lines in PostgreSQL, and that no attempt errored or timed out. No Luigi process runs as root.

## Running it on a Linux KVM host

1. Install the pinned Firecracker and jailer, build the guest image (and the AI guest image for
   `fixture-contract`) and create the sandbox folders (see `sandbox-images/README.md`).
2. Install the jailer sudoers rule for a non-root user and log in as that user.
3. Set the `LUIGI_*` variables if the paths differ from the defaults.
4. Run:

```text
cargo run --manifest-path sandbox-tests/Cargo.toml --release --bin sandbox-kvm-suite -- canaries
```

Check the host first with `luigi doctor`; it reports a missing `/dev/kvm`, tool or image with a
fix.
