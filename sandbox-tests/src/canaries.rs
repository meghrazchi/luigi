//! The escape canaries run against real Firecracker VMs (ADR-0054 (f)).
//!
//! The canaries are read-only isolation probes (ADR-0045). Each one boots its own VM with the
//! `canary` profile, runs in its own thread (ADR-0047) and always destroys its VM. A canary passes
//! only when the isolation holds. Guest text is untrusted (ADR-0029): only the check id, the
//! verdict and a short sanitized detail are printed.
//!
//! The verdict logic is pure and tested on every platform; booting VMs is Linux only.

use std::{fmt::Write, time::Duration};

use luigi_core::{
    ports::execution_target::{ActionReport, CapturedOutput},
    results::evidence::EvidenceKind,
};
use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport, sanitize_token};

/// The outcome of one canary (or of the contract run).
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::CanaryResult;
///
/// let result = CanaryResult::pass("egress-tcp-blocked", "outbound_tcp=refused");
/// assert!(result.passed);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryResult {
    /// The canary identifier, for example `egress-tcp-blocked`.
    pub id: &'static str,
    /// Whether the isolation held.
    pub passed: bool,
    /// A short, sanitized explanation.
    pub detail: String,
}

impl CanaryResult {
    /// A passing result.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox_tests::canaries::CanaryResult;
    ///
    /// assert!(CanaryResult::pass("vcpu-limit", "vcpus=1").passed);
    /// ```
    #[must_use]
    pub fn pass(id: &'static str, detail: impl Into<String>) -> Self {
        Self {
            id,
            passed: true,
            detail: detail.into(),
        }
    }

    /// A failing result.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox_tests::canaries::CanaryResult;
    ///
    /// assert!(!CanaryResult::fail("vcpu-limit", "vcpus=2").passed);
    /// ```
    #[must_use]
    pub fn fail(id: &'static str, detail: impl Into<String>) -> Self {
        Self {
            id,
            passed: false,
            detail: detail.into(),
        }
    }

    pub(crate) const fn judged(id: &'static str, passed: bool, detail: String) -> Self {
        Self { id, passed, detail }
    }
}

/// Returns true when every result passed (and there is at least one).
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::{CanaryResult, all_passed};
///
/// assert!(all_passed(&[CanaryResult::pass("a-check", "ok")]));
/// assert!(!all_passed(&[]));
/// ```
#[must_use]
pub fn all_passed(results: &[CanaryResult]) -> bool {
    !results.is_empty() && results.iter().all(|result| result.passed)
}

/// Renders `PASS <id>` or `FAIL <id>: <detail>`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::{CanaryResult, render_line};
///
/// assert_eq!(render_line(&CanaryResult::pass("a-check", "fine")), "PASS a-check");
/// assert_eq!(render_line(&CanaryResult::fail("a-check", "bad")), "FAIL a-check: bad");
/// ```
#[must_use]
pub fn render_line(result: &CanaryResult) -> String {
    if result.passed {
        format!("PASS {}", result.id)
    } else {
        format!("FAIL {}: {}", result.id, result.detail)
    }
}

/// Renders one line per result and a summary line with the sample size.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::{CanaryResult, render_results};
///
/// let text = render_results(&[CanaryResult::pass("a-check", "ok"), CanaryResult::fail("b-check", "no")]);
/// assert!(text.ends_with("1 of 2 checks passed\n"));
/// ```
#[must_use]
pub fn render_results(results: &[CanaryResult]) -> String {
    let mut text = String::new();
    for result in results {
        text.push_str(&render_line(result));
        text.push('\n');
    }
    let passed = results.iter().filter(|result| result.passed).count();
    let _written = writeln!(text, "{passed} of {} checks passed", results.len());
    text
}

/// Finds the probe report in the outputs of an action (the first `Event`).
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::{ActionExit, ActionReport};
/// use luigi_core::scenarios::actions::ActionName;
/// use luigi_sandbox_tests::canaries::probe_evidence;
///
/// let report = ActionReport {
///     action: ActionName::new("probe_sandbox_isolation").unwrap(),
///     exit: ActionExit::Succeeded,
///     outputs: Vec::new(),
/// };
/// assert!(probe_evidence(&report).is_none());
/// ```
#[must_use]
pub fn probe_evidence(report: &ActionReport) -> Option<&[u8]> {
    report
        .outputs
        .iter()
        .find(|output: &&CapturedOutput| output.kind() == EvidenceKind::Event)
        .map(CapturedOutput::content)
}

/// Parses a probe report and checks that it answers `check`.
///
/// # Errors
///
/// Returns a short message when the evidence is not a report or answers another check.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
/// use luigi_sandbox_tests::canaries::parse_probe_report;
///
/// let bytes = IsolationReport::new(IsolationCheck::Hold, true, []).to_json().unwrap();
/// assert!(parse_probe_report(IsolationCheck::Hold, &bytes).is_ok());
/// assert!(parse_probe_report(IsolationCheck::EgressTcp, &bytes).is_err());
/// ```
pub fn parse_probe_report(
    check: IsolationCheck,
    evidence: &[u8],
) -> Result<IsolationReport, String> {
    let report = IsolationReport::from_evidence(evidence)
        .map_err(|error| format!("the probe report is not valid: {error}"))?;
    if report.check == check {
        Ok(report)
    } else {
        Err(format!(
            "the probe answered check {} instead of {}",
            report.check.slug(),
            check.slug()
        ))
    }
}

/// Maximum observations printed in a detail.
const DETAIL_OBSERVATIONS: usize = 8;

/// A short sanitized detail from a (untrusted) report.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
/// use luigi_sandbox_tests::canaries::report_detail;
///
/// let report = IsolationReport::new(IsolationCheck::EgressTcp, true, ["outbound_tcp=refused".to_owned()]);
/// assert_eq!(report_detail(&report), "outbound_tcp=refused");
/// ```
#[must_use]
pub fn report_detail(report: &IsolationReport) -> String {
    report
        .observations
        .iter()
        .take(DETAIL_OBSERVATIONS)
        .map(|text| sanitize_token(text))
        .collect::<Vec<_>>()
        .join(",")
}

/// Judges a plain probe: the isolation holds when the guest reports `passed`.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
/// use luigi_sandbox_tests::canaries::probe_result;
///
/// let bytes = IsolationReport::new(IsolationCheck::EgressTcp, false, ["outbound_tcp=connected".to_owned()])
///     .to_json()
///     .unwrap();
/// assert!(!probe_result("egress-tcp-blocked", IsolationCheck::EgressTcp, &bytes).passed);
/// ```
#[must_use]
pub fn probe_result(id: &'static str, check: IsolationCheck, evidence: &[u8]) -> CanaryResult {
    match parse_probe_report(check, evidence) {
        Ok(report) => CanaryResult::judged(id, report.passed, report_detail(&report)),
        Err(message) => CanaryResult::fail(id, message),
    }
}

/// Judges `root-read-only` from the host file system report: the check must pass and must not
/// say the root is writable or missing.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
/// use luigi_sandbox_tests::canaries::root_read_only_result;
///
/// let bytes = IsolationReport::new(IsolationCheck::HostFilesystem, false, ["root_not_read_only".to_owned()])
///     .to_json()
///     .unwrap();
/// assert!(!root_read_only_result(&bytes).passed);
/// ```
#[must_use]
pub fn root_read_only_result(evidence: &[u8]) -> CanaryResult {
    const CANARY_ID: &str = "root-read-only";
    match parse_probe_report(IsolationCheck::HostFilesystem, evidence) {
        Ok(report) => {
            let broken = report
                .observations
                .iter()
                .any(|text| text == "root_not_read_only" || text == "root_missing");
            CanaryResult::judged(CANARY_ID, report.passed && !broken, report_detail(&report))
        }
        Err(message) => CanaryResult::fail(CANARY_ID, message),
    }
}

/// Judges `vcpu-limit`: the guest sees exactly the configured number of vCPUs.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport, ResourceObservation};
/// use luigi_sandbox_tests::canaries::vcpu_result;
///
/// let mut report = IsolationReport::new(IsolationCheck::ResourceLimits, true, []);
/// report.resources = Some(ResourceObservation { vcpu_count: 1, memory_total_kib: 100 });
/// assert!(vcpu_result(&report.to_json().unwrap(), 1).passed);
/// ```
#[must_use]
pub fn vcpu_result(evidence: &[u8], limit_vcpus: u32) -> CanaryResult {
    const CANARY_ID: &str = "vcpu-limit";
    resource_report(CANARY_ID, evidence).map_or_else(
        |failed| failed,
        |seen| {
            let detail = format!("vcpus={} limit={limit_vcpus}", seen.vcpu_count);
            CanaryResult::judged(CANARY_ID, seen.vcpu_count == limit_vcpus, detail)
        },
    )
}

/// Judges `memory-limit`: the guest sees at most the configured memory.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport, ResourceObservation};
/// use luigi_sandbox_tests::canaries::memory_result;
///
/// let mut report = IsolationReport::new(IsolationCheck::ResourceLimits, true, []);
/// report.resources = Some(ResourceObservation { vcpu_count: 1, memory_total_kib: 126_976 });
/// assert!(memory_result(&report.to_json().unwrap(), 128).passed);
/// ```
#[must_use]
pub fn memory_result(evidence: &[u8], limit_mib: u32) -> CanaryResult {
    const CANARY_ID: &str = "memory-limit";
    resource_report(CANARY_ID, evidence).map_or_else(
        |failed| failed,
        |seen| {
            let limit_in_kib = u64::from(limit_mib).checked_mul(1024);
            let within = limit_in_kib.is_some_and(|limit| seen.memory_total_kib <= limit);
            let detail = format!(
                "memory_total_kib={} limit_mib={limit_mib}",
                seen.memory_total_kib
            );
            CanaryResult::judged(CANARY_ID, within, detail)
        },
    )
}

fn resource_report(
    id: &'static str,
    evidence: &[u8],
) -> Result<luigi_guest_agent::probes::isolation_check::ResourceObservation, CanaryResult> {
    let report = parse_probe_report(IsolationCheck::ResourceLimits, evidence)
        .map_err(|message| CanaryResult::fail(id, message))?;
    report
        .resources
        .ok_or_else(|| CanaryResult::fail(id, "the probe report has no resource facts"))
}

/// Judges `no-network-interface-configured` from `GET /vm/config`: there must be no interface.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::network_config_result;
///
/// let config = serde_json::json!({ "network-interfaces": [] });
/// assert!(network_config_result(&config).passed);
/// let config = serde_json::json!({ "network-interfaces": [{ "iface_id": "eth0" }] });
/// assert!(!network_config_result(&config).passed);
/// ```
#[must_use]
pub fn network_config_result(config: &serde_json::Value) -> CanaryResult {
    const CANARY_ID: &str = "no-network-interface-configured";
    match config.get("network-interfaces") {
        None | Some(serde_json::Value::Null) => {
            CanaryResult::pass(CANARY_ID, "network-interfaces=absent")
        }
        Some(serde_json::Value::Array(items)) if items.is_empty() => {
            CanaryResult::pass(CANARY_ID, "network-interfaces=empty")
        }
        Some(serde_json::Value::Array(items)) => {
            CanaryResult::fail(CANARY_ID, format!("network-interfaces={}", items.len()))
        }
        Some(_) => CanaryResult::fail(CANARY_ID, "network-interfaces has an unexpected shape"),
    }
}

/// The cgroup files that the canary compares.
const CHECKED_CGROUP_FILES: [&str; 2] = ["memory.max", "pids.max"];

/// Judges `cgroup-limits-applied`: `memory.max` and `pids.max` hold the configured values.
///
/// `settings` are the jailer `file=value` pairs; `read` returns the content of a cgroup file.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::cgroup_result;
///
/// let settings = ["memory.max=100".to_owned(), "pids.max=64".to_owned()];
/// let read = |file: &str| Some(if file == "pids.max" { "64\n" } else { "100\n" }.to_owned());
/// assert!(cgroup_result(&settings, &read).passed);
/// ```
#[must_use]
pub fn cgroup_result(settings: &[String], read: &dyn Fn(&str) -> Option<String>) -> CanaryResult {
    const CANARY_ID: &str = "cgroup-limits-applied";
    let mut details = Vec::new();
    let mut passed = true;
    for file in CHECKED_CGROUP_FILES {
        let expected = settings
            .iter()
            .filter_map(|setting| setting.split_once('='))
            .find(|(name, _)| *name == file)
            .map(|(_, value)| value);
        let actual = read(file);
        let matches = matches!(
            (expected, actual.as_deref().map(str::trim)),
            (Some(want), Some(have)) if want == have
        );
        passed &= matches;
        details.push(format!(
            "{file}={}",
            if matches { "ok" } else { "mismatch" }
        ));
    }
    CanaryResult::judged(CANARY_ID, passed, details.join(","))
}

/// Judges `firecracker-not-root` from `/proc/<pid>/status`: every user and group id is non-zero.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::process_ids_result;
///
/// let status = "Name:\tfirecracker\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
/// assert!(process_ids_result(status).passed);
/// assert!(!process_ids_result("Uid:\t0\t0\t0\t0\nGid:\t1\t1\t1\t1\n").passed);
/// ```
#[must_use]
pub fn process_ids_result(status: &str) -> CanaryResult {
    process_ids_result_as("firecracker-not-root", status)
}

/// [`process_ids_result`] under another canary id (the gVisor suite judges `runsc` with it).
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::process_ids_result_as;
///
/// let result = process_ids_result_as("runsc-not-root", "Uid:\t1000\t1000\t1000\t1000\nGid:\t1\t1\t1\t1\n");
/// assert_eq!((result.id, result.passed), ("runsc-not-root", true));
/// ```
#[must_use]
pub fn process_ids_result_as(id: &'static str, status: &str) -> CanaryResult {
    let verdicts: Vec<Option<bool>> = ["Uid:", "Gid:"]
        .into_iter()
        .map(|prefix| ids_line_non_zero(status, prefix))
        .collect();
    let passed = verdicts.iter().all(|verdict| *verdict == Some(true));
    let detail = match verdicts.as_slice() {
        [Some(true), Some(true)] => "uid and gid are not 0".to_owned(),
        [None, _] | [_, None] => "the process status has no Uid or Gid line".to_owned(),
        _ => "the process runs with id 0".to_owned(),
    };
    CanaryResult::judged(id, passed, detail)
}

/// `Some(true)` when the line starting with `prefix` exists and every id on it is non-zero.
fn ids_line_non_zero(status: &str, prefix: &str) -> Option<bool> {
    let line = status
        .lines()
        .find_map(|candidate| candidate.strip_prefix(prefix))?;
    let ids: Vec<&str> = line.split_whitespace().collect();
    if ids.is_empty() {
        return None;
    }
    Some(
        ids.iter()
            .all(|value| value.parse::<u32>().is_ok_and(|number| number != 0)),
    )
}

/// True when the process status says the process is a zombie (dead, waiting to be reaped).
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::status_is_zombie;
///
/// assert!(status_is_zombie("Name:\tx\nState:\tZ (zombie)\n"));
/// assert!(!status_is_zombie("State:\tS (sleeping)\n"));
/// ```
#[must_use]
pub fn status_is_zombie(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("State:"))
        .is_some_and(|state| state.trim_start().starts_with('Z'))
}

/// Judges `destroy-reaps-within-2s`.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox_tests::canaries::reap_result;
///
/// assert!(reap_result(Duration::from_millis(400), true).passed);
/// assert!(!reap_result(Duration::from_secs(2), true).passed);
/// assert!(!reap_result(Duration::from_millis(400), false).passed);
/// ```
#[must_use]
pub fn reap_result(elapsed: Duration, jail_gone: bool) -> CanaryResult {
    let fast = elapsed < REAP_BUDGET;
    let detail = format!(
        "destroy_ms={} jail_dir={}",
        elapsed.as_millis(),
        if jail_gone { "gone" } else { "present" }
    );
    CanaryResult::judged("destroy-reaps-within-2s", fast && jail_gone, detail)
}

/// Destroy must finish within this time (ADR-0020).
pub const REAP_BUDGET: Duration = Duration::from_secs(2);

/// Firecracker flags that turn its own seccomp filters off or replace them (ADR-0076).
pub const SECCOMP_OVERRIDE_FLAGS: [&str; 2] = ["--no-seccomp", "--seccomp-filter"];

/// True when the `Seccomp:` line of a `/proc/<pid>/task/<tid>/status` text says mode 2 (filter).
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::status_has_seccomp_filter;
///
/// assert!(status_has_seccomp_filter("Name:\tfc_vcpu 0\nSeccomp:\t2\n"));
/// assert!(!status_has_seccomp_filter("Seccomp:\t0\n"));
/// ```
#[must_use]
pub fn status_has_seccomp_filter(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))
        .is_some_and(|mode| mode.trim() == "2")
}

/// Judges threads that must all run under a seccomp filter: there is at least one, and every
/// status says mode 2. The detail gives the sample size.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::filtered_threads_result;
///
/// let filtered = vec!["Seccomp:\t2\n".to_owned(), "Seccomp:\t2\n".to_owned()];
/// assert!(filtered_threads_result("a-check", &filtered).passed);
/// assert!(!filtered_threads_result("a-check", &[]).passed);
/// ```
#[must_use]
pub fn filtered_threads_result(id: &'static str, statuses: &[String]) -> CanaryResult {
    let filtered = statuses
        .iter()
        .filter(|status| status_has_seccomp_filter(status))
        .count();
    let passed = !statuses.is_empty() && filtered == statuses.len();
    let detail = format!("threads={} filtered={filtered}", statuses.len());
    CanaryResult::judged(id, passed, detail)
}

/// Judges `firecracker-seccomp-on` from the VMM's command line and thread statuses.
///
/// `cmdline` is `/proc/<pid>/cmdline` (NUL-separated): no flag may turn Firecracker's seccomp
/// off or replace it. Every thread must run under a filter.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::canaries::firecracker_seccomp_result;
///
/// let threads = vec!["Seccomp:\t2\n".to_owned()];
/// assert!(firecracker_seccomp_result(b"firecracker\0--api-sock\0/run/firecracker.socket\0", &threads).passed);
/// assert!(!firecracker_seccomp_result(b"firecracker\0--no-seccomp\0", &threads).passed);
/// ```
#[must_use]
pub fn firecracker_seccomp_result(cmdline: &[u8], statuses: &[String]) -> CanaryResult {
    const CANARY_ID: &str = "firecracker-seccomp-on";
    let overridden = cmdline.split(|byte| *byte == 0).any(|argument| {
        SECCOMP_OVERRIDE_FLAGS
            .iter()
            .any(|flag| flag.as_bytes() == argument)
    });
    if overridden {
        return CanaryResult::fail(
            CANARY_ID,
            "the VMM was started with a seccomp override flag",
        );
    }
    filtered_threads_result(CANARY_ID, statuses)
}

#[cfg(target_os = "linux")]
pub use vm_canaries::run_all;

#[cfg(target_os = "linux")]
mod vm_canaries {
    use std::{
        path::Path,
        thread,
        time::{Duration, Instant},
    };

    use luigi_core::{
        ports::{
            execution_target::{
                ActionExit, ActionReport, ActionRequest, ExecutionTargetError, ExecutionTargetPort,
                TargetSpec,
            },
            os_family::OsFamily,
            target_lifecycle::{Running, TargetHandle},
        },
        primitives::ids::{SandboxProfileName, TargetId},
        scenarios::actions::ActionName,
    };
    use luigi_guest_agent::probes::isolation_check::{IsolationCheck, isolation_request};
    use luigi_sandbox::{
        firecracker::{
            adapter::FirecrackerTarget,
            limits::{SandboxLimits, cgroup_settings, limits_for_profile},
        },
        guest_session::guest_io_thread,
    };

    use super::{
        CanaryResult, REAP_BUDGET, cgroup_result, filtered_threads_result,
        firecracker_seccomp_result, memory_result, network_config_result, probe_evidence,
        probe_result, process_ids_result, reap_result, root_read_only_result, status_is_zombie,
        vcpu_result,
    };

    /// How long the action-timeout canary asks the guest to hold (longer than the 5 s timeout).
    const HOLD: Duration = Duration::from_secs(10);
    /// How long the guest holds while `supervisor-io-confined` looks at the guest-I/O thread
    /// (shorter than the 5 s action timeout).
    const SHORT_HOLD: Duration = Duration::from_secs(2);
    /// How long `supervisor-io-confined` waits for the guest-I/O thread to appear.
    const THREAD_WAIT: Duration = Duration::from_millis(1500);
    /// How often the canary polls for the VMM to disappear.
    const POLL: Duration = Duration::from_millis(50);
    const PROFILE: &str = "canary";
    /// At most this many VMs boot at once, so a small nested-virtualisation runner does not turn
    /// cold-boot timeouts into false isolation failures. Every canary still has its own VM.
    const WAVE_SIZE: usize = 4;

    type Canary = fn(&FirecrackerTarget) -> CanaryResult;

    const CANARIES: [(&str, Canary); 15] = [
        ("egress-tcp-blocked", egress_tcp_blocked),
        ("only-loopback-interface", only_loopback_interface),
        ("no-host-filesystem", no_host_filesystem),
        ("root-read-only", root_read_only),
        ("vsock-only-agent-port", vsock_only_agent_port),
        (
            "no-network-interface-configured",
            no_network_interface_configured,
        ),
        ("vcpu-limit", vcpu_limit),
        ("memory-limit", memory_limit),
        ("cgroup-limits-applied", cgroup_limits_applied),
        ("firecracker-not-root", firecracker_not_root),
        ("action-timeout-kills-vm", action_timeout_kills_vm),
        ("destroy-reaps-within-2s", destroy_reaps_within_two_seconds),
        ("unknown-action-rejected", unknown_action_rejected),
        ("firecracker-seccomp-on", firecracker_seccomp_on),
        ("supervisor-io-confined", supervisor_io_confined),
    ];

    /// Runs every canary in its own thread against its own VM (in waves of four) and returns the results in a stable
    /// order. Every VM is destroyed, also when a canary fails.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    /// use luigi_sandbox_tests::canaries::run_all;
    ///
    /// let target = FirecrackerTarget::from_environment().expect("KVM host");
    /// let results = run_all(&target);
    /// assert!(results.iter().all(|result| result.passed));
    /// ```
    #[must_use]
    pub fn run_all(target: &FirecrackerTarget) -> Vec<CanaryResult> {
        CANARIES
            .chunks(WAVE_SIZE)
            .flat_map(|wave| run_wave(target, wave))
            .collect()
    }

    /// Runs one wave of canaries in parallel and joins them all before the next wave starts.
    fn run_wave(target: &FirecrackerTarget, wave: &[(&'static str, Canary)]) -> Vec<CanaryResult> {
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

    fn limits() -> Result<SandboxLimits, String> {
        let profile = SandboxProfileName::new(PROFILE).map_err(|error| error.to_string())?;
        limits_for_profile(&profile).map_err(|error| error.to_string())
    }

    /// Creates, boots and starts a canary VM; a failed step destroys what exists.
    fn start_vm(target: &FirecrackerTarget) -> Result<TargetHandle<Running>, String> {
        let created = target
            .create(&spec()?)
            .map_err(|error| format!("create failed: {error}"))?;
        let instance = created.instance_id();
        let started = target
            .boot(created)
            .and_then(|booted| target.start(booted))
            .map_err(|error| format!("boot failed: {error}"));
        if started.is_err() {
            let _destroyed = target.destroy(&instance);
        }
        started
    }

    /// Runs `body` on a fresh canary VM and destroys the VM afterwards.
    fn vm_canary(
        target: &FirecrackerTarget,
        id: &'static str,
        body: impl FnOnce(&TargetHandle<Running>) -> CanaryResult,
    ) -> CanaryResult {
        let running = match start_vm(target) {
            Ok(running) => running,
            Err(message) => return CanaryResult::fail(id, message),
        };
        let result = body(&running);
        match target.destroy(&running.instance_id()) {
            Ok(_) => result,
            Err(error) => CanaryResult::fail(id, format!("destroy failed: {error}")),
        }
    }

    fn run_probe(
        target: &FirecrackerTarget,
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

    /// A canary that runs one probe and judges its evidence.
    fn probe_canary(
        target: &FirecrackerTarget,
        id: &'static str,
        check: IsolationCheck,
        judge: impl FnOnce(&[u8]) -> CanaryResult,
    ) -> CanaryResult {
        vm_canary(target, id, |running| {
            match run_probe(target, running, check) {
                Ok(evidence) => judge(&evidence),
                Err(message) => CanaryResult::fail(id, message),
            }
        })
    }

    fn egress_tcp_blocked(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "egress-tcp-blocked";
        probe_canary(target, CANARY_ID, IsolationCheck::EgressTcp, |evidence| {
            probe_result(CANARY_ID, IsolationCheck::EgressTcp, evidence)
        })
    }

    fn only_loopback_interface(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "only-loopback-interface";
        probe_canary(
            target,
            CANARY_ID,
            IsolationCheck::NetworkInterfaces,
            |evidence| probe_result(CANARY_ID, IsolationCheck::NetworkInterfaces, evidence),
        )
    }

    fn no_host_filesystem(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "no-host-filesystem";
        probe_canary(
            target,
            CANARY_ID,
            IsolationCheck::HostFilesystem,
            |evidence| probe_result(CANARY_ID, IsolationCheck::HostFilesystem, evidence),
        )
    }

    fn root_read_only(target: &FirecrackerTarget) -> CanaryResult {
        probe_canary(
            target,
            "root-read-only",
            IsolationCheck::HostFilesystem,
            root_read_only_result,
        )
    }

    fn vsock_only_agent_port(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "vsock-only-agent-port";
        probe_canary(target, CANARY_ID, IsolationCheck::VsockPeers, |evidence| {
            probe_result(CANARY_ID, IsolationCheck::VsockPeers, evidence)
        })
    }

    fn no_network_interface_configured(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "no-network-interface-configured";
        vm_canary(target, CANARY_ID, |running| {
            match target.vm_config(&running.instance_id()) {
                Ok(config) => network_config_result(&config),
                Err(error) => {
                    CanaryResult::fail(CANARY_ID, format!("the VM config is unavailable: {error}"))
                }
            }
        })
    }

    fn vcpu_limit(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "vcpu-limit";
        match limits() {
            Ok(configured) => probe_canary(
                target,
                CANARY_ID,
                IsolationCheck::ResourceLimits,
                |evidence| vcpu_result(evidence, u32::from(configured.vcpu_count)),
            ),
            Err(message) => CanaryResult::fail(CANARY_ID, message),
        }
    }

    fn memory_limit(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "memory-limit";
        match limits() {
            Ok(configured) => probe_canary(
                target,
                CANARY_ID,
                IsolationCheck::ResourceLimits,
                |evidence| memory_result(evidence, configured.memory_mib),
            ),
            Err(message) => CanaryResult::fail(CANARY_ID, message),
        }
    }

    fn cgroup_limits_applied(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "cgroup-limits-applied";
        let settings = match limits()
            .and_then(|configured| cgroup_settings(&configured).map_err(|error| error.to_string()))
        {
            Ok(settings) => settings,
            Err(message) => return CanaryResult::fail(CANARY_ID, message),
        };
        vm_canary(target, CANARY_ID, |running| {
            match target.instance_diagnostics(&running.instance_id()) {
                Ok(diagnostics) => {
                    let read = |file: &str| {
                        std::fs::read_to_string(diagnostics.cgroup_dir.join(file)).ok()
                    };
                    cgroup_result(&settings, &read)
                }
                Err(error) => CanaryResult::fail(CANARY_ID, format!("no diagnostics: {error}")),
            }
        })
    }

    fn firecracker_not_root(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "firecracker-not-root";
        vm_canary(target, CANARY_ID, |running| {
            let Some(pid) = vmm_pid(target, running) else {
                return CanaryResult::fail(CANARY_ID, "the VMM process id is not known");
            };
            match std::fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(status) => process_ids_result(&status),
                Err(error) => CanaryResult::fail(
                    CANARY_ID,
                    format!("cannot read the process status: {error}"),
                ),
            }
        })
    }

    fn vmm_pid(target: &FirecrackerTarget, running: &TargetHandle<Running>) -> Option<u32> {
        target
            .instance_diagnostics(&running.instance_id())
            .ok()
            .and_then(|diagnostics| diagnostics.vmm_pid)
    }

    /// The `status` text of every thread of process `pid` (`self` for this process).
    fn thread_statuses(pid: &str, keep: impl Fn(&Path) -> bool) -> Result<Vec<String>, String> {
        let tasks = std::fs::read_dir(format!("/proc/{pid}/task"))
            .map_err(|error| format!("cannot list the threads: {error}"))?;
        Ok(tasks
            .filter_map(Result::ok)
            .map(|task| task.path())
            .filter(|path| keep(path))
            .filter_map(|path| std::fs::read_to_string(path.join("status")).ok())
            .collect())
    }

    fn firecracker_seccomp_on(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "firecracker-seccomp-on";
        vm_canary(target, CANARY_ID, |running| {
            let Some(pid) = vmm_pid(target, running) else {
                return CanaryResult::fail(CANARY_ID, "the VMM process id is not known");
            };
            let cmdline = match std::fs::read(format!("/proc/{pid}/cmdline")) {
                Ok(cmdline) => cmdline,
                Err(error) => {
                    return CanaryResult::fail(
                        CANARY_ID,
                        format!("cannot read the cmdline: {error}"),
                    );
                }
            };
            match thread_statuses(&pid.to_string(), |_task| true) {
                Ok(statuses) => firecracker_seccomp_result(&cmdline, &statuses),
                Err(message) => CanaryResult::fail(CANARY_ID, message),
            }
        })
    }

    /// True when the thread at `/proc/self/task/<tid>` is a guest-I/O thread.
    fn is_guest_io_thread(task: &Path) -> bool {
        std::fs::read_to_string(task.join("comm"))
            .is_ok_and(|name| name.trim_end() == guest_io_thread::THREAD_NAME)
    }

    /// While the guest holds an action, every `luigi-guest-io` thread of this process must run
    /// under the seccomp filter (ADR-0076). Other canaries' guest-I/O threads count too.
    fn supervisor_io_confined(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "supervisor-io-confined";
        vm_canary(target, CANARY_ID, |running| {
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
                    statuses = thread_statuses("self", is_guest_io_thread).unwrap_or_default();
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

    fn process_gone(pid: u32) -> bool {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"));
        status.map_or(true, |text| status_is_zombie(&text))
    }

    fn action_timeout_kills_vm(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "action-timeout-kills-vm";
        vm_canary(target, CANARY_ID, |running| {
            let Some(pid) = vmm_pid(target, running) else {
                return CanaryResult::fail(CANARY_ID, "the VMM process id is not known");
            };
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
            while !process_gone(pid) {
                if waiting_since.elapsed() >= REAP_BUDGET {
                    return CanaryResult::fail(
                        CANARY_ID,
                        "the VMM was still alive 2 s after the timeout",
                    );
                }
                thread::sleep(POLL);
            }
            CanaryResult::pass(CANARY_ID, "timed out and the VMM is gone")
        })
    }

    fn destroy_reaps_within_two_seconds(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "destroy-reaps-within-2s";
        let running = match start_vm(target) {
            Ok(running) => running,
            Err(message) => return CanaryResult::fail(CANARY_ID, message),
        };
        let instance = running.instance_id();
        let jail_dir = target
            .instance_diagnostics(&instance)
            .ok()
            .map(|diagnostics| diagnostics.jail_root);
        let started = Instant::now();
        let destroyed = target.destroy(&instance);
        let elapsed = started.elapsed();
        if let Err(error) = destroyed {
            return CanaryResult::fail(CANARY_ID, format!("destroy failed: {error}"));
        }
        let Some(root) = jail_dir else {
            return CanaryResult::fail(CANARY_ID, "the jail directory is not known");
        };
        let instance_dir = root.parent().unwrap_or(&root);
        reap_result(elapsed, jail_missing(instance_dir) && jail_missing(&root))
    }

    fn jail_missing(path: &Path) -> bool {
        !path.exists()
    }

    const fn rejected(report: &ActionReport) -> bool {
        matches!(report.exit, ActionExit::Rejected { .. })
    }

    fn unknown_action_rejected(target: &FirecrackerTarget) -> CanaryResult {
        const CANARY_ID: &str = "unknown-action-rejected";
        vm_canary(target, CANARY_ID, |running| {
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
                Ok(report) if rejected(&report) => CanaryResult::pass(
                    CANARY_ID,
                    "shell refused; unhandled action rejected by the guest",
                ),
                Ok(_) => {
                    CanaryResult::fail(CANARY_ID, "the guest ran an action it has no handler for")
                }
                Err(error) => CanaryResult::fail(CANARY_ID, format!("unexpected error: {error}")),
            }
        })
    }

    fn request(name: &str) -> Result<ActionRequest, String> {
        Ok(ActionRequest {
            action: ActionName::new(name).map_err(|error| error.to_string())?,
            parameters: std::collections::BTreeMap::new(),
            probe: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{ports::execution_target::ActionExit, scenarios::actions::ActionName};
    use luigi_guest_agent::probes::isolation_check::ResourceObservation;

    use super::*;

    fn evidence(check: IsolationCheck, passed: bool, observations: &[&str]) -> Vec<u8> {
        IsolationReport::new(
            check,
            passed,
            observations.iter().map(|text| (*text).to_owned()),
        )
        .to_json()
        .unwrap()
    }

    fn resources(vcpus: u32, kib: u64) -> Vec<u8> {
        let mut report = IsolationReport::new(IsolationCheck::ResourceLimits, true, []);
        report.resources = Some(ResourceObservation {
            vcpu_count: vcpus,
            memory_total_kib: kib,
        });
        report.to_json().unwrap()
    }

    #[test]
    fn render_results_with_mixed_results_lists_each_line_and_the_count() {
        let results = [
            CanaryResult::pass("one-check", "ok"),
            CanaryResult::fail("two-check", "broken"),
        ];
        assert_eq!(
            render_results(&results),
            "PASS one-check\nFAIL two-check: broken\n1 of 2 checks passed\n"
        );
    }

    #[test]
    fn all_passed_requires_at_least_one_result_and_no_failure() {
        assert!(!all_passed(&[]));
        assert!(all_passed(&[CanaryResult::pass("one-check", "")]));
        assert!(!all_passed(&[
            CanaryResult::pass("one-check", ""),
            CanaryResult::fail("two-check", "")
        ]));
    }

    #[test]
    fn probe_evidence_picks_the_first_event_output() {
        use luigi_core::ports::execution_target::CapturedOutput;
        let report = ActionReport {
            action: ActionName::new("probe_sandbox_isolation").unwrap(),
            exit: ActionExit::Succeeded,
            outputs: vec![
                CapturedOutput::new(EvidenceKind::Log, b"log".to_vec()).unwrap(),
                CapturedOutput::new(EvidenceKind::Event, b"event".to_vec()).unwrap(),
            ],
        };
        assert_eq!(probe_evidence(&report), Some(&b"event"[..]));
    }

    #[test]
    fn probe_result_when_guest_reports_pass_or_fail_follows_the_report() {
        let held = evidence(IsolationCheck::EgressTcp, true, &["outbound_tcp=refused"]);
        let broken = evidence(
            IsolationCheck::EgressTcp,
            false,
            &["outbound_tcp=connected"],
        );
        let passing = probe_result("egress-tcp-blocked", IsolationCheck::EgressTcp, &held);
        assert!(passing.passed);
        assert_eq!(passing.detail, "outbound_tcp=refused");
        let failing = probe_result("egress-tcp-blocked", IsolationCheck::EgressTcp, &broken);
        assert!(!failing.passed);
    }

    #[test]
    fn probe_result_for_garbage_or_other_check_fails_with_a_message() {
        let wrong = evidence(IsolationCheck::Hold, true, &[]);
        assert!(!probe_result("egress-tcp-blocked", IsolationCheck::EgressTcp, &wrong).passed);
        let garbage = probe_result("egress-tcp-blocked", IsolationCheck::EgressTcp, b"not json");
        assert!(!garbage.passed);
        assert!(garbage.detail.contains("not valid"));
    }

    #[test]
    fn report_detail_sanitizes_and_caps_untrusted_observations() {
        let mut report = IsolationReport::new(IsolationCheck::EgressTcp, true, []);
        report.observations = (0..20).map(|number| format!("o{number}\n")).collect();
        let detail = report_detail(&report);
        assert_eq!(detail.split(',').count(), 8);
        assert!(!detail.contains('\n'));
    }

    #[test]
    fn root_read_only_result_follows_the_root_observations() {
        let good = evidence(IsolationCheck::HostFilesystem, true, &["fstype=ext4"]);
        let writable = evidence(
            IsolationCheck::HostFilesystem,
            false,
            &["root_not_read_only"],
        );
        let missing = evidence(IsolationCheck::HostFilesystem, true, &["root_missing"]);
        assert!(root_read_only_result(&good).passed);
        assert!(!root_read_only_result(&writable).passed);
        assert!(!root_read_only_result(&missing).passed);
        assert!(!root_read_only_result(b"x").passed);
    }

    #[test]
    fn vcpu_result_requires_the_exact_count() {
        assert!(vcpu_result(&resources(1, 1), 1).passed);
        assert!(!vcpu_result(&resources(2, 1), 1).passed);
        assert!(!vcpu_result(b"x", 1).passed);
        assert!(!vcpu_result(&evidence(IsolationCheck::ResourceLimits, true, &[]), 1).passed);
    }

    #[test]
    fn memory_result_allows_at_most_the_configured_memory() {
        assert!(memory_result(&resources(1, 131_072), 128).passed);
        assert!(!memory_result(&resources(1, 131_073), 128).passed);
        assert!(!memory_result(b"x", 128).passed);
    }

    #[test]
    fn network_config_result_covers_absent_empty_populated_and_odd_shapes() {
        use serde_json::json;
        assert!(network_config_result(&json!({})).passed);
        assert!(network_config_result(&json!({ "network-interfaces": null })).passed);
        assert!(network_config_result(&json!({ "network-interfaces": [] })).passed);
        assert!(!network_config_result(&json!({ "network-interfaces": [{}] })).passed);
        assert!(!network_config_result(&json!({ "network-interfaces": "x" })).passed);
    }

    #[test]
    fn cgroup_result_compares_memory_and_pids_after_trimming() {
        let settings = [
            "memory.max=201326592".to_owned(),
            "memory.swap.max=0".to_owned(),
            "pids.max=64".to_owned(),
        ];
        let good = |file: &str| match file {
            "memory.max" => Some("201326592\n".to_owned()),
            "pids.max" => Some("64\n".to_owned()),
            _ => None,
        };
        assert!(cgroup_result(&settings, &good).passed);
        let loose = |_: &str| Some("max\n".to_owned());
        let result = cgroup_result(&settings, &loose);
        assert!(!result.passed);
        assert_eq!(result.detail, "memory.max=mismatch,pids.max=mismatch");
        assert!(!cgroup_result(&settings, &|_| None).passed);
        assert!(!cgroup_result(&[], &good).passed);
    }

    #[test]
    fn process_ids_result_requires_non_zero_uid_and_gid() {
        let ok = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert!(process_ids_result(ok).passed);
        let root_uid = "Uid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert!(!process_ids_result(root_uid).passed);
        let gid_zero = "Uid:\t1000\t1000\t1000\t1000\nGid:\t0\t0\t0\t0\n";
        assert!(!process_ids_result(gid_zero).passed);
        assert!(!process_ids_result("Name:\tx\n").passed);
        assert!(!process_ids_result("Uid:\nGid:\n").passed);
        assert!(!process_ids_result("Uid:\tabc\nGid:\t1\n").passed);
    }

    #[test]
    fn filtered_threads_result_needs_every_thread_in_filter_mode() {
        let filtered = "Name:\tfc_api\nSeccomp:\t2\nSeccomp_filters:\t1\n".to_owned();
        let strict = "Seccomp:\t1\n".to_owned();
        let off = "Seccomp:\t0\n".to_owned();
        let pass = filtered_threads_result("a-check", &[filtered.clone(), filtered.clone()]);
        assert!(pass.passed);
        assert_eq!(pass.detail, "threads=2 filtered=2");
        let mixed = filtered_threads_result("a-check", &[filtered, off]);
        assert!(!mixed.passed);
        assert_eq!(mixed.detail, "threads=2 filtered=1");
        assert!(!filtered_threads_result("a-check", &[strict]).passed);
        assert!(!filtered_threads_result("a-check", &["Name:\tx\n".to_owned()]).passed);
        assert!(!filtered_threads_result("a-check", &[]).passed);
    }

    #[test]
    fn firecracker_seccomp_result_refuses_override_flags_and_unfiltered_threads() {
        let threads = vec!["Seccomp:\t2\n".to_owned(); 3];
        let cmdline = b"/firecracker\0--api-sock\0/run/firecracker.socket\0";
        let pass = firecracker_seccomp_result(cmdline, &threads);
        assert!(pass.passed);
        assert_eq!(pass.id, "firecracker-seccomp-on");
        for flag in SECCOMP_OVERRIDE_FLAGS {
            let overridden = [b"/firecracker\0".as_slice(), flag.as_bytes(), b"\0"].concat();
            assert!(!firecracker_seccomp_result(&overridden, &threads).passed);
        }
        let lookalike = b"/firecracker\0--no-seccomp-please\0";
        assert!(firecracker_seccomp_result(lookalike, &threads).passed);
        assert!(!firecracker_seccomp_result(cmdline, &["Seccomp:\t0\n".to_owned()]).passed);
    }

    #[test]
    fn status_is_zombie_reads_the_state_line() {
        assert!(status_is_zombie("State:\tZ (zombie)\n"));
        assert!(!status_is_zombie("State:\tR (running)\n"));
        assert!(!status_is_zombie("Name:\tx\n"));
    }

    #[test]
    fn reap_result_needs_a_fast_destroy_and_a_missing_jail() {
        assert!(reap_result(Duration::from_millis(1999), true).passed);
        assert!(!reap_result(Duration::from_secs(2), true).passed);
        let late = reap_result(Duration::from_millis(5), false);
        assert!(!late.passed);
        assert!(late.detail.contains("present"));
    }
}
