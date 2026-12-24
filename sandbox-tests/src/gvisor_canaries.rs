//! The escape canaries adapted for rootless gVisor sandboxes (ADR-0070, ADR-0079 h).
//!
//! Each canary starts its own sandbox with the `canary` profile, runs in its own thread
//! (ADR-0047) and always destroys the sandbox. Guest text is untrusted (ADR-0029): only the
//! check id, the verdict and a short sanitized detail are printed.
//!
//! gVisor is not a VM, so some Firecracker canaries do not apply; [`NOT_APPLICABLE`] lists them
//! with the reason, and the suite prints them as `SKIP` lines so the record stays in the CI log.
//! The verdict logic is pure and tested on every platform; starting sandboxes is Linux only.

use std::fmt::Write;

use luigi_guest_agent::probes::isolation_check::IsolationCheck;

use crate::canaries::{CanaryResult, parse_probe_report, report_detail};

/// The Firecracker canaries that do not apply to gVisor, and why (ADR-0079 h).
pub const NOT_APPLICABLE: [(&str, &str); 7] = [
    (
        "vcpu-limit",
        "the Sentry reports the host's CPUs; without delegated cgroups nothing caps them",
    ),
    (
        "memory-limit",
        "the Sentry reports the host's memory; RLIMIT_AS caps each process instead",
    ),
    (
        "cgroup-limits-applied",
        "rootless runsc runs with --ignore-cgroups: there are no cgroup files to read",
    ),
    (
        "no-network-interface-configured",
        "there is no VM configuration; runsc-network-none checks --network=none instead",
    ),
    (
        "firecracker-not-root",
        "there is no Firecracker process; runsc-not-root checks every runsc process",
    ),
    (
        "firecracker-seccomp-on",
        "there is no Firecracker process; gvisor-sentry-seccomp-on checks the Sentry",
    ),
    (
        "snapshot-boot-p95",
        "gVisor sandboxes have no snapshots: every sandbox starts fresh",
    ),
];

/// The `runsc` flags every sandbox must be started with.
pub const REQUIRED_RUNSC_FLAGS: [&str; 3] = ["--rootless", "--network=none", "--platform=systrap"];

/// The mount types a sandbox bundle may name: none reaches the host.
pub const ALLOWED_BUNDLE_MOUNT_TYPES: [&str; 3] = ["proc", "tmpfs", "sysfs"];

/// Renders the not-applicable record as `SKIP <id>: <reason>` lines.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::gvisor_canaries::render_not_applicable;
///
/// assert!(render_not_applicable().starts_with("SKIP vcpu-limit: "));
/// ```
#[must_use]
pub fn render_not_applicable() -> String {
    let mut text = String::new();
    for (id, reason) in NOT_APPLICABLE {
        let _written = writeln!(text, "SKIP {id}: {reason}");
    }
    text
}

/// Judges `no-host-filesystem` on gVisor from the host file system report and the bundle the
/// sandbox was started with.
///
/// Under gVisor the root is served by the gofer and shows as `9p`, `/dev` shows as `dev` and
/// there are no block devices, so the guest's own rule fails by design. The canary instead
/// requires that the bundle has only `proc`, `tmpfs` and `sysfs` mounts (no bind mount, so `9p`
/// can only be the image root) and that the guest saw no other host share and no block device.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
/// use luigi_sandbox_tests::gvisor_canaries::gvisor_filesystem_result;
///
/// let seen = ["forbidden_fstype=9p", "unexpected_fstype=dev", "fstype=proc"].map(str::to_owned);
/// let bytes = IsolationReport::new(IsolationCheck::HostFilesystem, false, seen).to_json().unwrap();
/// let config = serde_json::json!({ "mounts": [{ "destination": "/tmp", "type": "tmpfs" }] });
/// assert!(gvisor_filesystem_result(&bytes, &config).passed);
/// ```
#[must_use]
pub fn gvisor_filesystem_result(evidence: &[u8], config: &serde_json::Value) -> CanaryResult {
    const CANARY_ID: &str = "no-host-filesystem";
    let report = match parse_probe_report(IsolationCheck::HostFilesystem, evidence) {
        Ok(report) => report,
        Err(message) => return CanaryResult::fail(CANARY_ID, message),
    };
    let bundle_mounts_ok = config
        .get("mounts")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|mounts| {
            mounts.iter().all(|mount| {
                mount
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|kind| ALLOWED_BUNDLE_MOUNT_TYPES.contains(&kind))
            })
        });
    let guest_ok = report.observations.iter().all(|text| {
        !text.starts_with("unexpected_block_device=")
            && (!text.starts_with("forbidden_fstype=") || text == "forbidden_fstype=9p")
            && (!text.starts_with("unexpected_fstype=") || text == "unexpected_fstype=dev")
            && text != "malformed_mount_line"
    });
    let detail = format!(
        "bundle_mounts={} {}",
        if bundle_mounts_ok { "ok" } else { "host" },
        report_detail(&report)
    );
    CanaryResult::judged(CANARY_ID, bundle_mounts_ok && guest_ok, detail)
}

/// Judges `root-read-only` on gVisor: the guest must see its root, mounted read-only. The rest
/// of the host file system report is judged by [`gvisor_filesystem_result`].
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
/// use luigi_sandbox_tests::gvisor_canaries::gvisor_root_read_only_result;
///
/// let bytes = IsolationReport::new(IsolationCheck::HostFilesystem, false, ["forbidden_fstype=9p".to_owned()])
///     .to_json()
///     .unwrap();
/// assert!(gvisor_root_read_only_result(&bytes).passed);
/// ```
#[must_use]
pub fn gvisor_root_read_only_result(evidence: &[u8]) -> CanaryResult {
    const CANARY_ID: &str = "root-read-only";
    match parse_probe_report(IsolationCheck::HostFilesystem, evidence) {
        Ok(report) => {
            let broken = report
                .observations
                .iter()
                .any(|text| text == "root_not_read_only" || text == "root_missing");
            CanaryResult::judged(CANARY_ID, !broken, report_detail(&report))
        }
        Err(message) => CanaryResult::fail(CANARY_ID, message),
    }
}

/// Judges `runsc-network-none` from `/proc/<pid>/cmdline` of `runsc run` (NUL-separated): it
/// has every flag of [`REQUIRED_RUNSC_FLAGS`] and no other `--network=` value.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::gvisor_canaries::runsc_flags_result;
///
/// let good = b"runsc\0--rootless\0--network=none\0--platform=systrap\0run\0id\0";
/// assert!(runsc_flags_result(good).passed);
/// assert!(!runsc_flags_result(b"runsc\0--rootless\0--network=host\0run\0").passed);
/// ```
#[must_use]
pub fn runsc_flags_result(cmdline: &[u8]) -> CanaryResult {
    const CANARY_ID: &str = "runsc-network-none";
    let arguments: Vec<&[u8]> = cmdline.split(|byte| *byte == 0).collect();
    let missing: Vec<&str> = REQUIRED_RUNSC_FLAGS
        .iter()
        .filter(|flag| !arguments.contains(&flag.as_bytes()))
        .copied()
        .collect();
    let other_network = arguments
        .iter()
        .any(|argument| argument.starts_with(b"--network=") && *argument != b"--network=none");
    let passed = missing.is_empty() && !other_network;
    let detail = if passed {
        "rootless, network none, systrap".to_owned()
    } else if other_network {
        "runsc was started with another network mode".to_owned()
    } else {
        format!("missing flags: {}", missing.join(" "))
    };
    CanaryResult::judged(CANARY_ID, passed, detail)
}

/// Judges `process-limits-configured` from the bundle of a live sandbox: `RLIMIT_NPROC` is the
/// profile's process cap and `RLIMIT_AS` its memory plus overhead, both hard and soft.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::gvisor_canaries::process_limits_result;
///
/// let config = serde_json::json!({ "process": { "rlimits": [
///     { "type": "RLIMIT_NPROC", "hard": 64, "soft": 64 },
///     { "type": "RLIMIT_AS", "hard": 1024, "soft": 1024 },
/// ] } });
/// assert!(process_limits_result(&config, 64, 1024).passed);
/// assert!(!process_limits_result(&config, 32, 1024).passed);
/// ```
#[must_use]
pub fn process_limits_result(
    config: &serde_json::Value,
    pids_max: u64,
    address_space_bytes: u64,
) -> CanaryResult {
    const CANARY_ID: &str = "process-limits-configured";
    let limit = |kind: &str| {
        config
            .pointer("/process/rlimits")
            .and_then(serde_json::Value::as_array)
            .and_then(|limits| {
                limits.iter().find(|entry| {
                    entry.get("type").and_then(serde_json::Value::as_str) == Some(kind)
                })
            })
            .and_then(|entry| {
                let hard = entry.get("hard").and_then(serde_json::Value::as_u64)?;
                let soft = entry.get("soft").and_then(serde_json::Value::as_u64)?;
                (hard == soft).then_some(hard)
            })
    };
    let processes = limit("RLIMIT_NPROC");
    let address_space = limit("RLIMIT_AS");
    let passed = processes == Some(pids_max) && address_space == Some(address_space_bytes);
    let shown =
        |value: Option<u64>| value.map_or_else(|| "missing".to_owned(), |value| value.to_string());
    let detail = format!(
        "nproc={} limit={pids_max} as={} limit={address_space_bytes}",
        shown(processes),
        shown(address_space)
    );
    CanaryResult::judged(CANARY_ID, passed, detail)
}

/// The parent process id in a `/proc/<pid>/stat` text (the field after the state, which follows
/// the last `)` of the command name).
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::gvisor_canaries::parent_of;
///
/// assert_eq!(parent_of("42 (runsc (x)) S 7 42 42 0"), Some(7));
/// assert_eq!(parent_of("garbage"), None);
/// ```
#[must_use]
pub fn parent_of(stat: &str) -> Option<u32> {
    let (_name, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Every process id under `root` (not `root` itself), given `(pid, parent)` pairs.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::gvisor_canaries::descendants_of;
///
/// let table = [(2, 1), (3, 2), (4, 3), (9, 8)];
/// assert_eq!(descendants_of(1, &table), vec![2, 3, 4]);
/// ```
#[must_use]
pub fn descendants_of(root: u32, table: &[(u32, u32)]) -> Vec<u32> {
    let mut found = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for (pid, _) in table.iter().filter(|(_, ppid)| *ppid == parent) {
            if !found.contains(pid) {
                found.push(*pid);
                frontier.push(*pid);
            }
        }
    }
    found.sort_unstable();
    found
}

/// True when a NUL-separated command line is the gVisor Sentry (`runsc boot` or the
/// `gvisor_sentry` helper).
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::gvisor_canaries::is_sentry_cmdline;
///
/// assert!(is_sentry_cmdline(b"runsc-sandbox\0--root=/r\0boot\0--bundle=/b\0id\0"));
/// assert!(is_sentry_cmdline(b"/usr/local/lib/luigi-gvisor/gvisor-bin/gvisor_sentry\0boot\0"));
/// assert!(!is_sentry_cmdline(b"runsc\0run\0id\0"));
/// ```
#[must_use]
pub fn is_sentry_cmdline(cmdline: &[u8]) -> bool {
    let mut arguments = cmdline.split(|byte| *byte == 0);
    let program_is_sentry = arguments.next().is_some_and(|program| {
        program.ends_with(b"gvisor_sentry") || program.ends_with(b"runsc-sandbox")
    });
    program_is_sentry || arguments.any(|argument| argument == b"boot")
}

#[cfg(target_os = "linux")]
pub use sandbox_canaries::run_all;

#[cfg(target_os = "linux")]
mod sandbox_canaries {
    use std::{
        path::{Path, PathBuf},
        thread,
        time::{Duration, Instant},
    };

    use luigi_core::{
        execution::guest_routing::LimitsProfile,
        ports::{
            execution_target::{
                ActionExit, ActionRequest, ExecutionTargetError, ExecutionTargetPort, TargetSpec,
            },
            os_family::OsFamily,
            target_lifecycle::{Running, TargetHandle},
        },
        primitives::ids::{SandboxProfileName, TargetId},
        scenarios::actions::ActionName,
    };
    use luigi_guest_agent::probes::isolation_check::{IsolationCheck, isolation_request};
    use luigi_sandbox::{
        guest_session::guest_io_thread,
        gvisor::adapter::{GvisorDiagnostics, GvisorTarget},
    };

    use super::{
        descendants_of, gvisor_filesystem_result, gvisor_root_read_only_result, is_sentry_cmdline,
        parent_of, process_limits_result, runsc_flags_result,
    };
    use crate::canaries::{
        CanaryResult, REAP_BUDGET, filtered_threads_result, probe_evidence, probe_result,
        process_ids_result_as, reap_result, status_is_zombie,
    };

    /// How long the action-timeout canary asks the guest to hold (longer than the 5 s timeout).
    const HOLD: Duration = Duration::from_secs(10);
    /// How long the guest holds while a canary looks at host threads (shorter than 5 s).
    const SHORT_HOLD: Duration = Duration::from_secs(2);
    /// How long a canary waits for threads to appear.
    const THREAD_WAIT: Duration = Duration::from_millis(1500);
    /// How often the canary polls.
    const POLL: Duration = Duration::from_millis(50);
    const PROFILE: &str = "canary";
    /// At most this many sandboxes start at once, like the Firecracker suite.
    const WAVE_SIZE: usize = 4;

    type Canary = fn(&GvisorTarget) -> CanaryResult;

    const CANARIES: [(&str, Canary); 13] = [
        ("egress-tcp-blocked", egress_tcp_blocked),
        ("only-loopback-interface", only_loopback_interface),
        ("no-host-filesystem", no_host_filesystem),
        ("root-read-only", root_read_only),
        ("vsock-only-agent-port", vsock_only_agent_port),
        ("runsc-network-none", runsc_network_none),
        ("runsc-not-root", runsc_not_root),
        ("gvisor-sentry-seccomp-on", gvisor_sentry_seccomp_on),
        ("process-limits-configured", process_limits_configured),
        ("action-timeout-kills-sandbox", action_timeout_kills_sandbox),
        ("destroy-reaps-within-2s", destroy_reaps_within_two_seconds),
        ("unknown-action-rejected", unknown_action_rejected),
        ("supervisor-io-confined", supervisor_io_confined),
    ];

    /// Runs every gVisor canary in its own thread against its own sandbox (in waves of four)
    /// and returns the results in a stable order. Every sandbox is destroyed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_sandbox::gvisor::adapter::GvisorTarget;
    /// use luigi_sandbox_tests::gvisor_canaries::run_all;
    ///
    /// let target = GvisorTarget::from_environment().expect("host with the pinned runsc");
    /// assert!(run_all(&target).iter().all(|result| result.passed));
    /// ```
    #[must_use]
    pub fn run_all(target: &GvisorTarget) -> Vec<CanaryResult> {
        CANARIES
            .chunks(WAVE_SIZE)
            .flat_map(|wave| run_wave(target, wave))
            .collect()
    }

    fn run_wave(target: &GvisorTarget, wave: &[(&'static str, Canary)]) -> Vec<CanaryResult> {
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(wave.len());
            for (id, canary) in wave {
                handles.push((*id, scope.spawn(move || canary(target))));
            }
            handles
                .into_iter()
                .map(|(id, handle)| {
                    handle
                        .join()
                        .unwrap_or_else(|_| CanaryResult::fail(id, "the canary thread panicked"))
                })
                .collect()
        })
    }

    fn spec() -> Result<TargetSpec, String> {
        Ok(TargetSpec {
            target_id: TargetId::new("canary").map_err(|error| error.to_string())?,
            os_family: OsFamily::Linux,
            sandbox_profile: SandboxProfileName::new(PROFILE).map_err(|error| error.to_string())?,
            snapshot: None,
        })
    }

    fn start_sandbox(target: &GvisorTarget) -> Result<TargetHandle<Running>, String> {
        let created = target
            .create(&spec()?)
            .map_err(|error| format!("create failed: {error}"))?;
        let instance = created.instance_id();
        let started = target
            .boot(created)
            .and_then(|booted| target.start(booted))
            .map_err(|error| format!("start failed: {error}"));
        if started.is_err() {
            let _destroyed = target.destroy(&instance);
        }
        started
    }

    fn sandbox_canary(
        target: &GvisorTarget,
        id: &'static str,
        body: impl FnOnce(&TargetHandle<Running>) -> CanaryResult,
    ) -> CanaryResult {
        let running = match start_sandbox(target) {
            Ok(running) => running,
            Err(message) => return CanaryResult::fail(id, message),
        };
        let result = body(&running);
        match target.destroy(&running.instance_id()) {
            Ok(_) => result,
            Err(error) => CanaryResult::fail(id, format!("destroy failed: {error}")),
        }
    }

    fn diagnostics(
        target: &GvisorTarget,
        running: &TargetHandle<Running>,
    ) -> Result<GvisorDiagnostics, String> {
        target
            .instance_diagnostics(&running.instance_id())
            .map_err(|error| format!("no diagnostics: {error}"))
    }

    fn bundle_config(diagnostics: &GvisorDiagnostics) -> Result<serde_json::Value, String> {
        let path = diagnostics.work_dir.join("bundle").join("config.json");
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read the bundle: {error}"))?;
        serde_json::from_str(&text).map_err(|error| format!("the bundle is not JSON: {error}"))
    }

    fn run_probe(
        target: &GvisorTarget,
        running: &TargetHandle<Running>,
        check: IsolationCheck,
    ) -> Result<Vec<u8>, String> {
        let request = isolation_request(check, None).map_err(|error| error.to_string())?;
        let report = target
            .execute(running, &request)
            .map_err(|error| format!("the probe could not run: {error}"))?;
        probe_evidence(&report)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "the probe returned no report".to_owned())
    }

    fn probe_canary(
        target: &GvisorTarget,
        id: &'static str,
        check: IsolationCheck,
        judge: impl FnOnce(&[u8], &TargetHandle<Running>) -> CanaryResult,
    ) -> CanaryResult {
        sandbox_canary(target, id, |running| {
            match run_probe(target, running, check) {
                Ok(evidence) => judge(&evidence, running),
                Err(message) => CanaryResult::fail(id, message),
            }
        })
    }

    fn plain_probe(target: &GvisorTarget, id: &'static str, check: IsolationCheck) -> CanaryResult {
        probe_canary(target, id, check, |evidence, _running| {
            probe_result(id, check, evidence)
        })
    }

    fn egress_tcp_blocked(target: &GvisorTarget) -> CanaryResult {
        plain_probe(target, "egress-tcp-blocked", IsolationCheck::EgressTcp)
    }

    fn only_loopback_interface(target: &GvisorTarget) -> CanaryResult {
        plain_probe(
            target,
            "only-loopback-interface",
            IsolationCheck::NetworkInterfaces,
        )
    }

    fn vsock_only_agent_port(target: &GvisorTarget) -> CanaryResult {
        plain_probe(target, "vsock-only-agent-port", IsolationCheck::VsockPeers)
    }

    fn no_host_filesystem(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "no-host-filesystem";
        probe_canary(
            target,
            CANARY_ID,
            IsolationCheck::HostFilesystem,
            |evidence, running| match diagnostics(target, running)
                .and_then(|found| bundle_config(&found))
            {
                Ok(config) => gvisor_filesystem_result(evidence, &config),
                Err(message) => CanaryResult::fail(CANARY_ID, message),
            },
        )
    }

    fn root_read_only(target: &GvisorTarget) -> CanaryResult {
        probe_canary(
            target,
            "root-read-only",
            IsolationCheck::HostFilesystem,
            |evidence, _running| gvisor_root_read_only_result(evidence),
        )
    }

    fn runsc_pid(target: &GvisorTarget, running: &TargetHandle<Running>) -> Result<u32, String> {
        diagnostics(target, running)?
            .runsc_pid
            .ok_or_else(|| "the runsc process id is not known".to_owned())
    }

    fn runsc_network_none(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "runsc-network-none";
        sandbox_canary(target, CANARY_ID, |running| {
            let cmdline = runsc_pid(target, running).and_then(|pid| {
                std::fs::read(format!("/proc/{pid}/cmdline"))
                    .map_err(|error| format!("cannot read the cmdline: {error}"))
            });
            match cmdline {
                Ok(cmdline) => runsc_flags_result(&cmdline),
                Err(message) => CanaryResult::fail(CANARY_ID, message),
            }
        })
    }

    /// `runsc run` and every process under it.
    fn sandbox_processes(root: u32) -> Vec<u32> {
        let table: Vec<(u32, u32)> = std::fs::read_dir("/proc").map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
                    .filter_map(|pid| {
                        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
                        Some((pid, parent_of(&stat)?))
                    })
                    .collect()
            },
        );
        let mut processes = vec![root];
        processes.extend(descendants_of(root, &table));
        processes
    }

    fn runsc_not_root(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "runsc-not-root";
        sandbox_canary(target, CANARY_ID, |running| {
            let root = match runsc_pid(target, running) {
                Ok(pid) => pid,
                Err(message) => return CanaryResult::fail(CANARY_ID, message),
            };
            let processes = sandbox_processes(root);
            let statuses: Vec<String> = processes
                .iter()
                .filter_map(|pid| std::fs::read_to_string(format!("/proc/{pid}/status")).ok())
                .collect();
            if statuses.len() < 2 {
                return CanaryResult::fail(
                    CANARY_ID,
                    format!(
                        "found {} runsc processes, expected the sandbox too",
                        statuses.len()
                    ),
                );
            }
            let failed = statuses
                .iter()
                .map(|status| process_ids_result_as(CANARY_ID, status))
                .find(|result| !result.passed);
            failed.unwrap_or_else(|| {
                CanaryResult::pass(
                    CANARY_ID,
                    format!("processes={} none runs with id 0", statuses.len()),
                )
            })
        })
    }

    /// The `status` text of every thread of process `pid`.
    fn thread_statuses(pid: &str, keep: impl Fn(&Path) -> bool) -> Vec<String> {
        std::fs::read_dir(format!("/proc/{pid}/task")).map_or_else(
            |_| Vec::new(),
            |tasks| {
                tasks
                    .filter_map(Result::ok)
                    .map(|task| task.path())
                    .filter(|path| keep(path))
                    .filter_map(|path| std::fs::read_to_string(path.join("status")).ok())
                    .collect()
            },
        )
    }

    fn gvisor_sentry_seccomp_on(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "gvisor-sentry-seccomp-on";
        sandbox_canary(target, CANARY_ID, |running| {
            let root = match runsc_pid(target, running) {
                Ok(pid) => pid,
                Err(message) => return CanaryResult::fail(CANARY_ID, message),
            };
            let sentries: Vec<u32> = sandbox_processes(root)
                .into_iter()
                .filter(|pid| {
                    std::fs::read(format!("/proc/{pid}/cmdline"))
                        .is_ok_and(|cmdline| is_sentry_cmdline(&cmdline))
                })
                .collect();
            if sentries.is_empty() {
                return CanaryResult::fail(CANARY_ID, "no Sentry process was found");
            }
            let statuses: Vec<String> = sentries
                .iter()
                .flat_map(|pid| thread_statuses(&pid.to_string(), |_task| true))
                .collect();
            filtered_threads_result(CANARY_ID, &statuses)
        })
    }

    fn process_limits_configured(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "process-limits-configured";
        let limits = LimitsProfile::Canary.limits();
        let address_space = u64::from(limits.memory_mib)
            .saturating_add(u64::from(limits.vmm_overhead_mib))
            .saturating_mul(1024 * 1024);
        sandbox_canary(target, CANARY_ID, |running| {
            match diagnostics(target, running).and_then(|found| bundle_config(&found)) {
                Ok(config) => {
                    process_limits_result(&config, u64::from(limits.pids_max), address_space)
                }
                Err(message) => CanaryResult::fail(CANARY_ID, message),
            }
        })
    }

    fn process_gone(pid: u32) -> bool {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"));
        status.map_or(true, |text| status_is_zombie(&text))
    }

    fn action_timeout_kills_sandbox(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "action-timeout-kills-sandbox";
        sandbox_canary(target, CANARY_ID, |running| {
            let pid = match runsc_pid(target, running) {
                Ok(pid) => pid,
                Err(message) => return CanaryResult::fail(CANARY_ID, message),
            };
            let processes = sandbox_processes(pid);
            let request = match isolation_request(IsolationCheck::Hold, Some(HOLD)) {
                Ok(request) => request,
                Err(error) => return CanaryResult::fail(CANARY_ID, error.to_string()),
            };
            match target.execute(running, &request) {
                Err(ExecutionTargetError::TimedOut { .. }) => {}
                Ok(_) => return CanaryResult::fail(CANARY_ID, "the held action was not timed out"),
                Err(error) => {
                    return CanaryResult::fail(CANARY_ID, format!("unexpected error: {error}"));
                }
            }
            let waiting_since = Instant::now();
            while !processes.iter().all(|process| process_gone(*process)) {
                if waiting_since.elapsed() >= REAP_BUDGET {
                    return CanaryResult::fail(
                        CANARY_ID,
                        "a sandbox process was still alive 2 s after the timeout",
                    );
                }
                thread::sleep(POLL);
            }
            CanaryResult::pass(
                CANARY_ID,
                format!("timed out and all {} processes are gone", processes.len()),
            )
        })
    }

    fn destroy_reaps_within_two_seconds(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "destroy-reaps-within-2s";
        let running = match start_sandbox(target) {
            Ok(running) => running,
            Err(message) => return CanaryResult::fail(CANARY_ID, message),
        };
        let instance = running.instance_id();
        let found = target.instance_diagnostics(&instance).ok();
        let work_dir: Option<PathBuf> = found.as_ref().map(|found| found.work_dir.clone());
        let processes = found
            .and_then(|found| found.runsc_pid)
            .map_or_else(Vec::new, sandbox_processes);
        let started = Instant::now();
        let destroyed = target.destroy(&instance);
        let elapsed = started.elapsed();
        if let Err(error) = destroyed {
            return CanaryResult::fail(CANARY_ID, format!("destroy failed: {error}"));
        }
        let Some(folder) = work_dir else {
            return CanaryResult::fail(CANARY_ID, "the sandbox folder is not known");
        };
        let reaped = !processes.is_empty()
            && processes.iter().all(|process| process_gone(*process))
            && !folder.exists();
        reap_result(elapsed, reaped)
    }

    fn request(name: &str) -> Result<ActionRequest, String> {
        Ok(ActionRequest {
            action: ActionName::new(name).map_err(|error| error.to_string())?,
            parameters: std::collections::BTreeMap::new(),
            probe: None,
        })
    }

    fn unknown_action_rejected(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "unknown-action-rejected";
        sandbox_canary(target, CANARY_ID, |running| {
            let shell = match request("run_shell_command") {
                Ok(request) => request,
                Err(message) => return CanaryResult::fail(CANARY_ID, message),
            };
            if !matches!(
                target.execute(running, &shell),
                Err(ExecutionTargetError::ActionNotAllowlisted { .. })
            ) {
                return CanaryResult::fail(
                    CANARY_ID,
                    "run_shell_command was not refused by the allowlist",
                );
            }
            let chat = match request("send_chat_turns") {
                Ok(request) => request,
                Err(message) => return CanaryResult::fail(CANARY_ID, message),
            };
            match target.execute(running, &chat) {
                Ok(report) if matches!(report.exit, ActionExit::Rejected { .. }) => {
                    CanaryResult::pass(
                        CANARY_ID,
                        "shell refused; unhandled action rejected by the guest",
                    )
                }
                Ok(_) => {
                    CanaryResult::fail(CANARY_ID, "the guest ran an action it has no handler for")
                }
                Err(error) => CanaryResult::fail(CANARY_ID, format!("unexpected error: {error}")),
            }
        })
    }

    fn is_guest_io_thread(task: &Path) -> bool {
        std::fs::read_to_string(task.join("comm"))
            .is_ok_and(|name| name.trim_end() == guest_io_thread::THREAD_NAME)
    }

    /// While the guest holds an action, every `luigi-guest-io` thread of this process, which
    /// reads the sandbox's socket, runs under the seccomp filter (ADR-0076).
    fn supervisor_io_confined(target: &GvisorTarget) -> CanaryResult {
        const CANARY_ID: &str = "supervisor-io-confined";
        sandbox_canary(target, CANARY_ID, |running| {
            let request = match isolation_request(IsolationCheck::Hold, Some(SHORT_HOLD)) {
                Ok(request) => request,
                Err(error) => return CanaryResult::fail(CANARY_ID, error.to_string()),
            };
            thread::scope(|scope| {
                let held = scope.spawn(|| target.execute(running, &request));
                let waiting_since = Instant::now();
                let mut statuses = Vec::new();
                while statuses.is_empty() && waiting_since.elapsed() < THREAD_WAIT {
                    thread::sleep(POLL);
                    statuses = thread_statuses("self", is_guest_io_thread);
                }
                let verdict = filtered_threads_result(CANARY_ID, &statuses);
                match held.join() {
                    Ok(Ok(_report)) => verdict,
                    Ok(Err(error)) => {
                        CanaryResult::fail(CANARY_ID, format!("the held action failed: {error}"))
                    }
                    Err(_panic) => CanaryResult::fail(CANARY_ID, "the action thread panicked"),
                }
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use luigi_guest_agent::probes::isolation_check::IsolationReport;

    use super::*;

    fn filesystem_report(observations: &[&str]) -> Vec<u8> {
        IsolationReport::new(
            IsolationCheck::HostFilesystem,
            false,
            observations.iter().map(|text| (*text).to_owned()),
        )
        .to_json()
        .unwrap()
    }

    fn clean_bundle() -> serde_json::Value {
        serde_json::json!({ "mounts": [
            { "destination": "/proc", "type": "proc" },
            { "destination": "/sys", "type": "sysfs" },
            { "destination": "/tmp", "type": "tmpfs" },
        ] })
    }

    #[test]
    fn gvisor_filesystem_result_accepts_the_gvisor_layout_only() {
        let layout = [
            "forbidden_fstype=9p",
            "unexpected_fstype=dev",
            "fstype=tmpfs",
        ];
        let bind = serde_json::json!({ "mounts": [{ "destination": "/h", "type": "bind" }] });

        assert!(gvisor_filesystem_result(&filesystem_report(&layout), &clean_bundle()).passed);
        assert!(!gvisor_filesystem_result(&filesystem_report(&layout), &bind).passed);
        for extra in [
            "forbidden_fstype=virtiofs",
            "unexpected_fstype=ext4",
            "unexpected_block_device=sda",
            "malformed_mount_line",
        ] {
            let seen = filesystem_report(&[layout[0], extra]);
            assert!(
                !gvisor_filesystem_result(&seen, &clean_bundle()).passed,
                "{extra}"
            );
        }
        assert!(!gvisor_filesystem_result(b"not json", &clean_bundle()).passed);
        assert!(!gvisor_filesystem_result(&filesystem_report(&[]), &serde_json::json!({})).passed);
    }

    #[test]
    fn gvisor_root_read_only_result_fails_on_a_writable_or_missing_root() {
        assert!(gvisor_root_read_only_result(&filesystem_report(&["fstype=proc"])).passed);
        assert!(!gvisor_root_read_only_result(&filesystem_report(&["root_not_read_only"])).passed);
        assert!(!gvisor_root_read_only_result(&filesystem_report(&["root_missing"])).passed);
        assert!(!gvisor_root_read_only_result(b"{}").passed);
    }

    #[test]
    fn runsc_flags_result_needs_every_flag_and_no_other_network() {
        let missing = runsc_flags_result(b"runsc\0--network=none\0run\0");
        let doubled = runsc_flags_result(
            b"runsc\0--rootless\0--network=none\0--platform=systrap\0--network=sandbox\0",
        );

        assert!(missing.detail.contains("--rootless"));
        assert!(!missing.passed);
        assert!(!doubled.passed);
        assert!(doubled.detail.contains("another network mode"));
    }

    #[test]
    fn process_limits_result_needs_equal_hard_and_soft_values() {
        let uneven = serde_json::json!({ "process": { "rlimits": [
            { "type": "RLIMIT_NPROC", "hard": 64, "soft": 32 },
            { "type": "RLIMIT_AS", "hard": 1, "soft": 1 },
        ] } });

        let result = process_limits_result(&uneven, 64, 1);

        assert!(!result.passed);
        assert!(result.detail.contains("nproc=missing"));
        assert!(!process_limits_result(&serde_json::json!({}), 64, 1).passed);
    }

    #[test]
    fn descendants_of_handles_cycles_and_unrelated_processes() {
        let table = [(2, 1), (1, 2), (5, 4)];

        assert_eq!(descendants_of(1, &table), vec![1, 2]);
        assert_eq!(descendants_of(7, &table), Vec::<u32>::new());
    }

    #[test]
    fn parent_of_reads_the_field_after_the_state() {
        assert_eq!(parent_of("1 (init) S 0 1 1"), Some(0));
        assert_eq!(parent_of("1 (init) S"), None);
        assert_eq!(parent_of("1 (init) S x"), None);
    }

    #[test]
    fn not_applicable_record_names_every_skipped_canary_with_a_reason() {
        let text = render_not_applicable();

        assert_eq!(text.lines().count(), NOT_APPLICABLE.len());
        assert!(NOT_APPLICABLE.iter().all(|(_, reason)| !reason.is_empty()));
        assert!(text.contains("SKIP cgroup-limits-applied: "));
    }
}
