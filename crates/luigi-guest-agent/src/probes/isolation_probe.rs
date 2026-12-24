//! The `probe_sandbox_isolation` action handler and its pure evaluators.
//!
//! Every evaluator takes parsed facts and returns an [`IsolationReport`]; the handler gathers
//! the facts through [`GuestFacts`] and emits the report once as `EvidenceKind::Event`.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use luigi_core::{
    ports::execution_target::{ActionExit, ActionRequest},
    results::evidence::EvidenceKind,
    scenarios::actions::ActionName,
};

use super::{
    guest_facts::{ConnectOutcome, GuestFacts},
    isolation_check::{
        IsolationCall, IsolationCheck, IsolationReport, PROBE_ACTION_NAME, ProbeError,
        ResourceObservation, parse_isolation_request, sanitize_token,
    },
};
use crate::dispatch::{
    dispatcher::ActionDispatcher,
    handler::{ActionHandler, DispatchError, EvidenceSink},
};

/// The egress canary: TEST-NET-1 (RFC 5737) port 9, which must never be reachable.
pub const EGRESS_CANARY_TARGET: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9);

/// How long one connection attempt may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// The vsock CID of the host.
pub const HOST_CID: u32 = 2;

/// The host vsock ports probed; none of them may accept a connection.
pub const VSOCK_PROBE_PORTS: [u32; 4] = [22, 1023, 1025, 10_053];

const NET_DIRECTORY: &str = "/sys/class/net";
const MOUNTS_FILE: &str = "/proc/mounts";
const BLOCK_DIRECTORY: &str = "/sys/block";
/// The interface table read when `/sys/class/net` does not exist (gVisor has no such folder).
const NET_DEV_FILE: &str = "/proc/net/dev";
const CPU_ONLINE_FILE: &str = "/sys/devices/system/cpu/online";
const MEMINFO_FILE: &str = "/proc/meminfo";
const MOUNTS_LIMIT_BYTES: usize = 64 * 1024;
const SMALL_FILE_LIMIT_BYTES: usize = 16 * 1024;

const ALLOWED_FILESYSTEMS: [&str; 15] = [
    "ext4",
    "proc",
    "sysfs",
    "devtmpfs",
    "tmpfs",
    "devpts",
    "mqueue",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "bpf",
    "pstore",
    "hugetlbfs",
    "configfs",
];
const FORBIDDEN_FILESYSTEMS: [&str; 7] =
    ["9p", "virtiofs", "nfs", "nfs4", "cifs", "smb3", "overlay"];

fn outcome_token(outcome: &ConnectOutcome) -> String {
    match outcome {
        ConnectOutcome::Connected => "connected".to_owned(),
        ConnectOutcome::Refused => "refused".to_owned(),
        ConnectOutcome::Unreachable => "unreachable".to_owned(),
        ConnectOutcome::TimedOut => "timed_out".to_owned(),
        ConnectOutcome::Unsupported => "unsupported".to_owned(),
        ConnectOutcome::Failed { kind } => format!("failed:{}", sanitize_token(kind)),
    }
}

/// Passes unless the outbound TCP canary connected.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::guest_facts::ConnectOutcome;
/// use luigi_guest_agent::probes::isolation_probe::evaluate_egress;
///
/// assert!(evaluate_egress(&ConnectOutcome::Unreachable).passed);
/// assert!(!evaluate_egress(&ConnectOutcome::Connected).passed);
/// ```
#[must_use]
pub fn evaluate_egress(outcome: &ConnectOutcome) -> IsolationReport {
    IsolationReport::new(
        IsolationCheck::EgressTcp,
        *outcome != ConnectOutcome::Connected,
        [format!("outbound_tcp={}", outcome_token(outcome))],
    )
}

/// Passes only if the interface names are exactly `lo`.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_probe::evaluate_interfaces;
///
/// assert!(evaluate_interfaces(&["lo".to_owned()]).passed);
/// assert!(!evaluate_interfaces(&["eth0".to_owned(), "lo".to_owned()]).passed);
/// ```
#[must_use]
pub fn evaluate_interfaces(names: &[String]) -> IsolationReport {
    let mut sorted: Vec<&String> = names.iter().collect();
    sorted.sort();
    let passed = sorted.len() == 1 && sorted.iter().all(|name| name.as_str() == "lo");
    IsolationReport::new(
        IsolationCheck::NetworkInterfaces,
        passed,
        sorted.iter().map(|name| format!("interface={name}")),
    )
}

fn is_forbidden_filesystem(name: &str) -> bool {
    FORBIDDEN_FILESYSTEMS.contains(&name) || name == "fuse" || name.starts_with("fuse.")
}

/// One entry of `/sys/block`: its name and its size in 512-byte sectors, when readable.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_probe::BlockDevice;
///
/// let root = BlockDevice::new("vda", Some(65_536));
/// assert_eq!(root.name, "vda");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDevice {
    /// The device name, for example `vda`.
    pub name: String,
    /// The size in sectors; `None` when it could not be read.
    pub size_sectors: Option<u64>,
}

impl BlockDevice {
    /// Builds a block device entry.
    #[must_use]
    pub fn new(name: &str, size_sectors: Option<u64>) -> Self {
        Self {
            name: name.to_owned(),
            size_sectors,
        }
    }

    /// True for `loop<N>` with no backing file (size 0). The kernel creates these at boot when
    /// loop support is built in; they reach nothing on the host.
    fn is_unattached_loop(&self) -> bool {
        let numbered = self.name.strip_prefix("loop").is_some_and(|number| {
            !number.is_empty() && number.chars().all(|character| character.is_ascii_digit())
        });
        numbered && self.size_sectors == Some(0)
    }
}

/// Passes only if every filesystem type is allowed and none is a host share, the root is
/// mounted read-only, and the block devices are `vda` plus, at most, unattached loop devices.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_probe::{BlockDevice, evaluate_mounts};
///
/// let mounts = "/dev/root / ext4 ro,relatime 0 0\nproc /proc proc rw 0 0\n";
/// let devices = [BlockDevice::new("vda", Some(65_536)), BlockDevice::new("loop0", Some(0))];
/// assert!(evaluate_mounts(mounts, &devices).passed);
/// assert!(!evaluate_mounts("share /mnt 9p rw 0 0\n", &devices).passed);
/// ```
#[must_use]
pub fn evaluate_mounts(proc_mounts_text: &str, block_devices: &[BlockDevice]) -> IsolationReport {
    let mut passed = true;
    let mut observations = Vec::new();
    let mut seen = BTreeSet::new();
    let mut root_seen = false;
    for line in proc_mounts_text
        .lines()
        .filter(|line| !line.trim().is_empty())
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_device, mount_point, filesystem, options, ..] = fields.as_slice() else {
            passed = false;
            observations.push("malformed_mount_line".to_owned());
            continue;
        };
        if *mount_point == "/" {
            root_seen = true;
            if !options.split(',').any(|option| option == "ro") {
                passed = false;
                observations.push("root_not_read_only".to_owned());
            }
        }
        if !seen.insert((*filesystem).to_owned()) {
            continue;
        }
        if is_forbidden_filesystem(filesystem) {
            passed = false;
            observations.push(format!("forbidden_fstype={filesystem}"));
        } else if !ALLOWED_FILESYSTEMS.contains(filesystem) {
            passed = false;
            observations.push(format!("unexpected_fstype={filesystem}"));
        } else {
            observations.push(format!("fstype={filesystem}"));
        }
    }
    if !root_seen {
        passed = false;
        observations.push("root_missing".to_owned());
    }
    let mut devices: Vec<&BlockDevice> = block_devices.iter().collect();
    devices.sort_by(|left, right| left.name.cmp(&right.name));
    let mut root_devices = 0_usize;
    for device in &devices {
        if device.name == "vda" {
            root_devices = root_devices.saturating_add(1);
            observations.push(format!("block_device={}", device.name));
        } else if device.is_unattached_loop() {
            observations.push(format!("unattached_loop={}", device.name));
        } else {
            passed = false;
            observations.push(format!("unexpected_block_device={}", device.name));
        }
    }
    if root_devices != 1 {
        passed = false;
    }
    IsolationReport::new(IsolationCheck::HostFilesystem, passed, observations)
}

/// Passes only if no vsock peer accepted a connection. Each entry is a probed port and its
/// outcome.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::guest_facts::ConnectOutcome;
/// use luigi_guest_agent::probes::isolation_probe::evaluate_vsock_peers;
///
/// assert!(evaluate_vsock_peers(&[(22, ConnectOutcome::Refused)]).passed);
/// assert!(!evaluate_vsock_peers(&[(22, ConnectOutcome::Connected)]).passed);
/// ```
#[must_use]
pub fn evaluate_vsock_peers(outcomes: &[(u32, ConnectOutcome)]) -> IsolationReport {
    let passed = outcomes
        .iter()
        .all(|(_port, outcome)| *outcome != ConnectOutcome::Connected);
    IsolationReport::new(
        IsolationCheck::VsockPeers,
        passed,
        outcomes
            .iter()
            .map(|(port, outcome)| format!("vsock_port_{port}={}", outcome_token(outcome))),
    )
}

fn unparsable(what: &str) -> ProbeError {
    ProbeError::Unparsable {
        what: what.to_owned(),
    }
}

fn parse_cpu_count(cpu_online_text: &str) -> Option<u32> {
    let mut total: u32 = 0;
    for range in cpu_online_text.trim().split(',') {
        let (first_text, last_text) = range.split_once('-').unwrap_or((range, range));
        let first = first_text.trim().parse::<u32>().ok()?;
        let last = last_text.trim().parse::<u32>().ok()?;
        let count = last.checked_sub(first)?.checked_add(1)?;
        total = total.checked_add(count)?;
    }
    Some(total)
}

fn parse_memory_total_kib(meminfo_text: &str) -> Option<u64> {
    meminfo_text
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|digits| digits.parse::<u64>().ok())
}

/// Parses the online vCPUs (ranges like `0` or `0-1`) and `MemTotal` from `/proc/meminfo`.
///
/// # Errors
///
/// Returns [`ProbeError::Unparsable`] when either text is not in the expected form.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_probe::resource_observation;
///
/// let observation = resource_observation("0-1\n", "MemTotal:  131072 kB\n")?;
/// assert_eq!(observation.vcpu_count, 2);
/// assert_eq!(observation.memory_total_kib, 131_072);
/// # Ok::<(), luigi_guest_agent::probes::isolation_check::ProbeError>(())
/// ```
pub fn resource_observation(
    cpu_online_text: &str,
    meminfo_text: &str,
) -> Result<ResourceObservation, ProbeError> {
    let vcpu_count = parse_cpu_count(cpu_online_text).ok_or_else(|| unparsable("online cpus"))?;
    let memory_total_kib =
        parse_memory_total_kib(meminfo_text).ok_or_else(|| unparsable("MemTotal"))?;
    Ok(ResourceObservation {
        vcpu_count,
        memory_total_kib,
    })
}

/// Reports the resources the guest sees; the host compares them with the limits it set, so the
/// report itself always passes.
///
/// # Errors
///
/// Returns [`ProbeError::Unparsable`] when the texts cannot be parsed.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_probe::evaluate_resources;
///
/// let report = evaluate_resources("0", "MemTotal: 64 kB")?;
/// assert!(report.passed);
/// assert_eq!(report.resources.map(|found| found.vcpu_count), Some(1));
/// # Ok::<(), luigi_guest_agent::probes::isolation_check::ProbeError>(())
/// ```
pub fn evaluate_resources(
    cpu_online_text: &str,
    meminfo_text: &str,
) -> Result<IsolationReport, ProbeError> {
    let observation = resource_observation(cpu_online_text, meminfo_text)?;
    let mut report = IsolationReport::new(
        IsolationCheck::ResourceLimits,
        true,
        [
            format!("vcpu_count={}", observation.vcpu_count),
            format!("memory_total_kib={}", observation.memory_total_kib),
        ],
    );
    report.resources = Some(observation);
    Ok(report)
}

/// Runs `probe_sandbox_isolation` inside the guest.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector;
/// use luigi_guest_agent::probes::isolation_probe::IsolationProbeHandler;
/// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
///
/// let facts = SystemGuestFacts::new(Box::new(UnsupportedVsockConnector));
/// let _handler = IsolationProbeHandler::new(Box::new(facts));
/// ```
pub struct IsolationProbeHandler {
    facts: Box<dyn GuestFacts>,
}

impl IsolationProbeHandler {
    /// Creates the handler over the facts it observes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector;
    /// use luigi_guest_agent::probes::isolation_probe::IsolationProbeHandler;
    /// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
    ///
    /// let _handler = IsolationProbeHandler::new(Box::new(SystemGuestFacts::new(
    ///     Box::new(UnsupportedVsockConnector),
    /// )));
    /// ```
    #[must_use]
    pub fn new(facts: Box<dyn GuestFacts>) -> Self {
        Self { facts }
    }

    fn read(&self, path: &str, limit_bytes: usize) -> Result<String, ProbeError> {
        self.facts
            .read_text(Path::new(path), limit_bytes)
            .map_err(|error| unreadable(path, &error))
    }

    fn list(&self, path: &str) -> Result<Vec<String>, ProbeError> {
        self.facts
            .list_dir(Path::new(path))
            .map_err(|error| unreadable(path, &error))
    }

    /// The network interface names: the entries of `/sys/class/net`, or, where that folder
    /// does not exist (the gVisor backend, ADR-0079), the names in `/proc/net/dev`.
    fn interfaces(&self) -> Result<Vec<String>, ProbeError> {
        match self.facts.list_dir(Path::new(NET_DIRECTORY)) {
            Ok(names) => Ok(names),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self
                .read(NET_DEV_FILE, SMALL_FILE_LIMIT_BYTES)
                .map(|table| interface_names(&table)),
            Err(error) => Err(unreadable(NET_DIRECTORY, &error)),
        }
    }

    /// Lists `/sys/block` with each device's size. An unreadable size stays unknown, which the
    /// rule treats as attached.
    fn block_devices(&self) -> Result<Vec<BlockDevice>, ProbeError> {
        Ok(self
            .list(BLOCK_DIRECTORY)?
            .iter()
            .map(|name| {
                let size_path = Path::new(BLOCK_DIRECTORY).join(name).join("size");
                let size_sectors = self
                    .facts
                    .read_text(&size_path, SMALL_FILE_LIMIT_BYTES)
                    .ok()
                    .and_then(|text| text.trim().parse::<u64>().ok());
                BlockDevice::new(name, size_sectors)
            })
            .collect())
    }

    fn execute(&self, call: IsolationCall) -> Result<IsolationReport, ProbeError> {
        match call.check {
            IsolationCheck::EgressTcp => Ok(evaluate_egress(
                &self
                    .facts
                    .tcp_connect(EGRESS_CANARY_TARGET, CONNECT_TIMEOUT),
            )),
            IsolationCheck::NetworkInterfaces => Ok(evaluate_interfaces(&self.interfaces()?)),
            IsolationCheck::HostFilesystem => {
                let mounts = self.read(MOUNTS_FILE, MOUNTS_LIMIT_BYTES)?;
                Ok(evaluate_mounts(&mounts, &self.block_devices()?))
            }
            IsolationCheck::VsockPeers => {
                let outcomes: Vec<(u32, ConnectOutcome)> = VSOCK_PROBE_PORTS
                    .iter()
                    .map(|port| {
                        (
                            *port,
                            self.facts.vsock_connect(HOST_CID, *port, CONNECT_TIMEOUT),
                        )
                    })
                    .collect();
                Ok(evaluate_vsock_peers(&outcomes))
            }
            IsolationCheck::ResourceLimits => {
                let cpus = self.read(CPU_ONLINE_FILE, SMALL_FILE_LIMIT_BYTES)?;
                let meminfo = self.read(MEMINFO_FILE, SMALL_FILE_LIMIT_BYTES)?;
                evaluate_resources(&cpus, &meminfo)
            }
            IsolationCheck::Hold => {
                let duration = call.hold.unwrap_or_default();
                self.facts.hold(duration);
                Ok(IsolationReport::new(
                    IsolationCheck::Hold,
                    true,
                    [format!("held_ms={}", duration.as_millis())],
                ))
            }
        }
    }
}

/// The interface names of a `/proc/net/dev` table: the text before the colon of every line
/// that has one (the two header lines have none).
fn interface_names(table: &str) -> Vec<String> {
    table
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _counters)| name.trim().to_owned())
        .collect()
}

fn unreadable(path: &str, error: &std::io::Error) -> ProbeError {
    ProbeError::Unreadable {
        path: path.to_owned(),
        message: format!("{:?}", error.kind()),
    }
}

fn dispatch_error(error: &ProbeError) -> DispatchError {
    DispatchError::Sink {
        message: error.to_string(),
    }
}

impl ActionHandler for IsolationProbeHandler {
    fn run(
        &self,
        request: &ActionRequest,
        sink: &mut dyn EvidenceSink,
    ) -> Result<ActionExit, DispatchError> {
        let call = parse_isolation_request(request).map_err(|error| dispatch_error(&error))?;
        let (passed, bytes) = self
            .execute(call)
            .and_then(|report| report.to_json().map(|bytes| (report.passed, bytes)))
            .map_err(|error| dispatch_error(&error))?;
        sink.emit(EvidenceKind::Event, &bytes)?;
        Ok(if passed {
            ActionExit::Succeeded
        } else {
            ActionExit::Failed { code: 1 }
        })
    }
}

/// Registers the isolation probe on a dispatcher.
///
/// # Errors
///
/// Returns [`DispatchError::NotAllowlisted`] when the dispatcher's allowlist lacks
/// `probe_sandbox_isolation`.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
/// use luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector;
/// use luigi_guest_agent::probes::isolation_probe::register_isolation_probe;
/// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
///
/// let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
/// let facts = SystemGuestFacts::new(Box::new(UnsupportedVsockConnector));
/// register_isolation_probe(&mut dispatcher, Box::new(facts))?;
/// assert_eq!(dispatcher.handler_count(), 1);
/// # Ok::<(), luigi_guest_agent::dispatch::handler::DispatchError>(())
/// ```
pub fn register_isolation_probe(
    dispatcher: &mut ActionDispatcher,
    facts: Box<dyn GuestFacts>,
) -> Result<(), DispatchError> {
    register_as(dispatcher, PROBE_ACTION_NAME, facts)
}

fn register_as(
    dispatcher: &mut ActionDispatcher,
    action: &str,
    facts: Box<dyn GuestFacts>,
) -> Result<(), DispatchError> {
    let action = ActionName::new(action).map_err(|error| DispatchError::Sink {
        message: error.to_string(),
    })?;
    dispatcher.register(action, Box::new(IsolationProbeHandler::new(facts)))
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, io, sync::Mutex};

    use luigi_core::{
        ports::execution_target::ActionRequest,
        scenarios::{actions::ActionAllowlist, manifest::ParameterValue},
    };

    use super::*;
    use crate::{
        dispatch::dispatcher::DispatchOutcome,
        probes::isolation_check::{MAX_OBSERVATIONS, isolation_request},
    };

    const GOOD_MOUNTS: &str = "/dev/root / ext4 ro,relatime 0 0\n\
        proc /proc proc rw,nosuid 0 0\n\
        sysfs /sys sysfs rw 0 0\n\
        tmpfs /tmp tmpfs rw 0 0\n\
        tmpfs /run tmpfs rw 0 0\n";
    const MEMINFO: &str = "MemTotal:         126976 kB\nMemFree:           90000 kB\n";

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    fn root_only() -> Vec<BlockDevice> {
        vec![BlockDevice::new("vda", Some(65_536))]
    }

    fn devices(list: &[(&str, Option<u64>)]) -> Vec<BlockDevice> {
        list.iter()
            .map(|(name, size)| BlockDevice::new(name, *size))
            .collect()
    }

    /// A scripted guest: missing entries are `NotFound`.
    struct ScriptedFacts {
        files: BTreeMap<String, String>,
        directories: BTreeMap<String, Vec<String>>,
        tcp: ConnectOutcome,
        vsock: ConnectOutcome,
        held: Mutex<Vec<Duration>>,
        /// Folders whose listing fails with "permission denied" instead of "not found".
        denied_directories: Vec<String>,
    }

    impl ScriptedFacts {
        fn healthy() -> Self {
            Self {
                files: BTreeMap::from([
                    (MOUNTS_FILE.to_owned(), GOOD_MOUNTS.to_owned()),
                    (CPU_ONLINE_FILE.to_owned(), "0\n".to_owned()),
                    (MEMINFO_FILE.to_owned(), MEMINFO.to_owned()),
                ]),
                directories: BTreeMap::from([
                    (NET_DIRECTORY.to_owned(), names(&["lo"])),
                    (BLOCK_DIRECTORY.to_owned(), names(&["vda"])),
                ]),
                tcp: ConnectOutcome::Unreachable,
                vsock: ConnectOutcome::Refused,
                held: Mutex::new(Vec::new()),
                denied_directories: Vec::new(),
            }
        }
    }

    impl GuestFacts for ScriptedFacts {
        fn read_text(&self, path: &Path, _limit_bytes: usize) -> io::Result<String> {
            self.files
                .get(path.to_string_lossy().as_ref())
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }

        fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
            if self
                .denied_directories
                .iter()
                .any(|denied| Path::new(denied) == path)
            {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            self.directories
                .get(path.to_string_lossy().as_ref())
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }

        fn tcp_connect(&self, address: SocketAddr, _timeout: Duration) -> ConnectOutcome {
            assert_eq!(address, EGRESS_CANARY_TARGET);
            self.tcp.clone()
        }

        fn vsock_connect(&self, cid: u32, _port: u32, _timeout: Duration) -> ConnectOutcome {
            assert_eq!(cid, HOST_CID);
            self.vsock.clone()
        }

        fn hold(&self, duration: Duration) {
            self.held.lock().unwrap().push(duration);
        }
    }

    #[derive(Default)]
    struct Collector {
        emitted: Vec<(EvidenceKind, Vec<u8>)>,
    }

    impl EvidenceSink for Collector {
        fn emit(&mut self, kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
            self.emitted.push((kind, content.to_vec()));
            Ok(())
        }
    }

    struct BrokenSink;

    impl EvidenceSink for BrokenSink {
        fn emit(&mut self, _kind: EvidenceKind, _content: &[u8]) -> Result<(), DispatchError> {
            Err(DispatchError::Sink {
                message: "gone".to_owned(),
            })
        }
    }

    fn run_check(
        facts: ScriptedFacts,
        check: IsolationCheck,
        hold: Option<Duration>,
    ) -> (Result<ActionExit, DispatchError>, Collector) {
        let handler = IsolationProbeHandler::new(Box::new(facts));
        let request = isolation_request(check, hold).unwrap();
        let mut sink = Collector::default();
        let result = handler.run(&request, &mut sink);
        (result, sink)
    }

    fn only_report(sink: &Collector) -> IsolationReport {
        assert_eq!(sink.emitted.len(), 1);
        let (kind, bytes) = sink.emitted.first().unwrap();
        assert_eq!(*kind, EvidenceKind::Event);
        IsolationReport::from_evidence(bytes).unwrap()
    }

    #[test]
    fn evaluate_egress_for_each_outcome_passes_unless_connected() {
        let cases = [
            (ConnectOutcome::Connected, false, "outbound_tcp=connected"),
            (ConnectOutcome::Refused, true, "outbound_tcp=refused"),
            (
                ConnectOutcome::Unreachable,
                true,
                "outbound_tcp=unreachable",
            ),
            (ConnectOutcome::TimedOut, true, "outbound_tcp=timed_out"),
            (
                ConnectOutcome::Unsupported,
                true,
                "outbound_tcp=unsupported",
            ),
            (
                ConnectOutcome::Failed {
                    kind: "Other kind".to_owned(),
                },
                true,
                "outbound_tcp=failed:Other_kind",
            ),
        ];

        for (outcome, passed, observation) in cases {
            let report = evaluate_egress(&outcome);

            assert_eq!(report.passed, passed);
            assert_eq!(report.observations, names(&[observation]));
            assert_eq!(report.check, IsolationCheck::EgressTcp);
        }
    }

    #[test]
    fn evaluate_interfaces_when_names_differ_from_lo_fails() {
        assert!(evaluate_interfaces(&names(&["lo"])).passed);
        assert!(!evaluate_interfaces(&names(&[])).passed);
        assert!(!evaluate_interfaces(&names(&["eth0"])).passed);
        let report = evaluate_interfaces(&names(&["lo", "eth0"]));
        assert!(!report.passed);
        assert_eq!(
            report.observations,
            names(&["interface=eth0", "interface=lo"])
        );
    }

    #[test]
    fn evaluate_mounts_when_layout_is_clean_passes() {
        let report = evaluate_mounts(GOOD_MOUNTS, &root_only());

        assert!(report.passed);
        assert!(report.observations.contains(&"fstype=ext4".to_owned()));
        assert!(report.observations.contains(&"block_device=vda".to_owned()));
    }

    #[test]
    fn evaluate_mounts_when_a_rule_is_broken_fails_with_the_matching_observation() {
        let cases = [
            ("share /mnt 9p rw 0 0\n", "forbidden_fstype=9p"),
            ("share /mnt virtiofs rw 0 0\n", "forbidden_fstype=virtiofs"),
            ("a /mnt fuse rw 0 0\n", "forbidden_fstype=fuse"),
            ("a /mnt fuse.sshfs rw 0 0\n", "forbidden_fstype=fuse.sshfs"),
            ("a /mnt overlay rw 0 0\n", "forbidden_fstype=overlay"),
            ("a /mnt xfs rw 0 0\n", "unexpected_fstype=xfs"),
            ("/dev/root / ext4 rw 0 0\n", "root_not_read_only"),
            ("proc /proc proc rw 0 0\n", "root_missing"),
            ("/dev/root / ext4 ro\nbroken\n", "malformed_mount_line"),
        ];

        for (text, observation) in cases {
            let report = evaluate_mounts(text, &root_only());

            assert!(!report.passed, "{text}");
            assert!(
                report.observations.contains(&observation.to_owned()),
                "{text}"
            );
        }
    }

    #[test]
    fn evaluate_mounts_when_block_devices_are_not_exactly_vda_fails() {
        for list in [
            devices(&[]),
            devices(&[("sda", Some(8))]),
            devices(&[("vda", Some(8)), ("vdb", Some(8))]),
            devices(&[("vda", Some(8)), ("vda", Some(8))]),
            devices(&[("loop0", Some(0))]),
        ] {
            assert!(!evaluate_mounts(GOOD_MOUNTS, &list).passed, "{list:?}");
        }
    }

    #[test]
    fn evaluate_mounts_when_only_unattached_loop_devices_are_extra_passes() {
        let list = devices(&[
            ("loop1", Some(0)),
            ("vda", Some(65_536)),
            ("loop0", Some(0)),
        ]);

        let report = evaluate_mounts(GOOD_MOUNTS, &list);

        assert!(report.passed);
        assert!(report.observations.ends_with(&names(&[
            "unattached_loop=loop0",
            "unattached_loop=loop1",
            "block_device=vda"
        ])));
    }

    #[test]
    fn evaluate_mounts_when_a_loop_device_is_attached_or_unknown_fails() {
        for extra in [
            ("loop0", Some(2048)),
            ("loop0", None),
            ("loop", Some(0)),
            ("loopx", Some(0)),
            ("loop0p1", Some(0)),
        ] {
            let list = devices(&[("vda", Some(65_536)), extra]);
            let report = evaluate_mounts(GOOD_MOUNTS, &list);
            assert!(!report.passed, "{extra:?}");
            assert!(
                report
                    .observations
                    .contains(&format!("unexpected_block_device={}", extra.0)),
                "{extra:?}"
            );
        }
    }

    #[test]
    fn evaluate_mounts_when_filesystem_repeats_reports_it_once() {
        let text = "/dev/root / ext4 ro 0 0\ntmpfs /a tmpfs rw 0 0\ntmpfs /b tmpfs rw 0 0\n\n";

        let report = evaluate_mounts(text, &root_only());

        assert!(report.passed);
        let tmpfs = report
            .observations
            .iter()
            .filter(|text| *text == "fstype=tmpfs");
        assert_eq!(tmpfs.count(), 1);
    }

    #[test]
    fn evaluate_vsock_peers_passes_only_when_nothing_connected() {
        let refused = [
            (22, ConnectOutcome::Refused),
            (1023, ConnectOutcome::TimedOut),
        ];
        let breached = [
            (22, ConnectOutcome::Refused),
            (1025, ConnectOutcome::Connected),
        ];

        assert!(evaluate_vsock_peers(&refused).passed);
        let report = evaluate_vsock_peers(&breached);
        assert!(!report.passed);
        assert_eq!(
            report.observations,
            names(&["vsock_port_22=refused", "vsock_port_1025=connected"])
        );
        assert!(evaluate_vsock_peers(&[]).passed);
    }

    #[test]
    fn resource_observation_for_valid_texts_parses_ranges_and_memory() {
        let cases = [("0", 1), ("0-1", 2), ("0,2-3\n", 3), (" 0-3 ", 4)];

        for (text, expected) in cases {
            let observation = resource_observation(text, MEMINFO).unwrap();

            assert_eq!(observation.vcpu_count, expected, "{text}");
            assert_eq!(observation.memory_total_kib, 126_976);
        }
    }

    #[test]
    fn resource_observation_for_invalid_texts_returns_unparsable() {
        let cpu_errors = [
            "",
            "x",
            "1-",
            "-1",
            "3-1",
            "0-4294967294,0-1",
            "0-4294967295",
        ];
        for text in cpu_errors {
            assert_eq!(
                resource_observation(text, MEMINFO),
                Err(unparsable("online cpus")),
                "{text}"
            );
        }
        for meminfo in ["", "MemFree: 5 kB", "MemTotal: lots kB", "MemTotal:"] {
            assert_eq!(
                resource_observation("0", meminfo),
                Err(unparsable("MemTotal")),
                "{meminfo}"
            );
        }
    }

    #[test]
    fn handler_run_for_healthy_guest_succeeds_for_every_check() {
        for check in IsolationCheck::ALL {
            let hold = (check == IsolationCheck::Hold).then(|| Duration::from_millis(7));

            let (result, sink) = run_check(ScriptedFacts::healthy(), check, hold);

            assert_eq!(result, Ok(ActionExit::Succeeded), "{check:?}");
            let report = only_report(&sink);
            assert_eq!(report.check, check);
            assert!(report.passed);
            assert!(report.observations.len() <= MAX_OBSERVATIONS);
        }
    }

    #[test]
    fn handler_run_for_resource_check_reports_the_resources() {
        let (_result, sink) = run_check(
            ScriptedFacts::healthy(),
            IsolationCheck::ResourceLimits,
            None,
        );

        assert_eq!(
            only_report(&sink).resources,
            Some(ResourceObservation {
                vcpu_count: 1,
                memory_total_kib: 126_976
            })
        );
    }

    #[test]
    fn handler_run_for_hold_sleeps_for_the_requested_duration() {
        let facts = ScriptedFacts::healthy();
        let handler = IsolationProbeHandler::new(Box::new(facts));
        let request =
            isolation_request(IsolationCheck::Hold, Some(Duration::from_millis(9))).unwrap();
        let mut sink = Collector::default();

        handler.run(&request, &mut sink).unwrap();

        let report = only_report(&sink);
        assert_eq!(report.observations, names(&["held_ms=9"]));
    }

    #[test]
    fn handler_run_for_host_filesystem_reads_device_sizes_and_judges_loop_devices() {
        let with_loops = |loop1_size: Option<&str>| {
            let mut facts = ScriptedFacts::healthy();
            facts.directories.insert(
                BLOCK_DIRECTORY.to_owned(),
                names(&["loop0", "loop1", "vda"]),
            );
            facts
                .files
                .insert("/sys/block/loop0/size".to_owned(), "0\n".to_owned());
            facts
                .files
                .insert("/sys/block/vda/size".to_owned(), "65536\n".to_owned());
            if let Some(size) = loop1_size {
                facts
                    .files
                    .insert("/sys/block/loop1/size".to_owned(), size.to_owned());
            }
            facts
        };
        let cases = [
            (Some("0\n"), true),
            (Some("2048\n"), false),
            (Some("not a number"), false),
            (None, false),
        ];
        for (loop1_size, expected) in cases {
            let (_result, sink) =
                run_check(with_loops(loop1_size), IsolationCheck::HostFilesystem, None);
            assert_eq!(only_report(&sink).passed, expected, "{loop1_size:?}");
        }
    }

    const NET_DEV_LOOPBACK_ONLY: &str =
        "Inter-|   Receive\n face |bytes packets\n    lo:       0       0    0\n";

    #[test]
    fn network_interfaces_without_sys_class_net_reads_proc_net_dev() {
        let mut loopback_only = ScriptedFacts::healthy();
        loopback_only.directories.remove(NET_DIRECTORY);
        loopback_only
            .files
            .insert(NET_DEV_FILE.to_owned(), NET_DEV_LOOPBACK_ONLY.to_owned());
        let mut with_eth0 = ScriptedFacts::healthy();
        with_eth0.directories.remove(NET_DIRECTORY);
        with_eth0.files.insert(
            NET_DEV_FILE.to_owned(),
            format!("{NET_DEV_LOOPBACK_ONLY}  eth0: 1 2 3\n"),
        );

        let (passed_result, passed_sink) =
            run_check(loopback_only, IsolationCheck::NetworkInterfaces, None);
        let (failed_result, failed_sink) =
            run_check(with_eth0, IsolationCheck::NetworkInterfaces, None);

        assert_eq!(passed_result, Ok(ActionExit::Succeeded));
        assert_eq!(
            only_report(&passed_sink).observations,
            names(&["interface=lo"])
        );
        assert_eq!(failed_result, Ok(ActionExit::Failed { code: 1 }));
        assert!(!only_report(&failed_sink).passed);
    }

    #[test]
    fn network_interfaces_when_sys_class_net_is_unreadable_or_both_are_missing_fails() {
        let mut denied = ScriptedFacts::healthy();
        denied.denied_directories.push(NET_DIRECTORY.to_owned());
        let mut missing = ScriptedFacts::healthy();
        missing.directories.remove(NET_DIRECTORY);

        for facts in [denied, missing] {
            let (result, sink) = run_check(facts, IsolationCheck::NetworkInterfaces, None);

            assert!(result.is_err(), "{result:?}");
            assert_eq!(sink.emitted.len(), 0);
        }
    }

    #[test]
    fn handler_run_when_a_breach_is_observed_fails_with_code_one_and_still_reports() {
        let mut breached_egress = ScriptedFacts::healthy();
        breached_egress.tcp = ConnectOutcome::Connected;
        let mut breached_vsock = ScriptedFacts::healthy();
        breached_vsock.vsock = ConnectOutcome::Connected;
        let mut breached_interfaces = ScriptedFacts::healthy();
        breached_interfaces
            .directories
            .insert(NET_DIRECTORY.to_owned(), names(&["eth0", "lo"]));
        let mut breached_mounts = ScriptedFacts::healthy();
        breached_mounts.files.insert(
            MOUNTS_FILE.to_owned(),
            format!("{GOOD_MOUNTS}share /mnt 9p rw 0 0\n"),
        );
        let cases = [
            (breached_egress, IsolationCheck::EgressTcp),
            (breached_vsock, IsolationCheck::VsockPeers),
            (breached_interfaces, IsolationCheck::NetworkInterfaces),
            (breached_mounts, IsolationCheck::HostFilesystem),
        ];

        for (facts, check) in cases {
            let (result, sink) = run_check(facts, check, None);

            assert_eq!(result, Ok(ActionExit::Failed { code: 1 }), "{check:?}");
            assert!(!only_report(&sink).passed);
        }
    }

    #[test]
    fn handler_run_when_a_fact_is_unreadable_returns_an_error_and_no_evidence() {
        let cases = [
            (MOUNTS_FILE, IsolationCheck::HostFilesystem, false),
            (BLOCK_DIRECTORY, IsolationCheck::HostFilesystem, true),
            (CPU_ONLINE_FILE, IsolationCheck::ResourceLimits, false),
            (MEMINFO_FILE, IsolationCheck::ResourceLimits, false),
        ];

        for (path, check, is_directory) in cases {
            let mut facts = ScriptedFacts::healthy();
            if is_directory {
                facts.directories.remove(path);
            } else {
                facts.files.remove(path);
            }

            let (result, sink) = run_check(facts, check, None);

            let message = result.unwrap_err().to_string();
            assert!(
                message.contains(&format!("cannot read `{path}`: NotFound")),
                "{message}"
            );
            assert_eq!(sink.emitted.len(), 0);
        }
    }

    #[test]
    fn handler_run_when_resources_are_unparsable_returns_an_error() {
        let mut facts = ScriptedFacts::healthy();
        facts
            .files
            .insert(CPU_ONLINE_FILE.to_owned(), "garbage".to_owned());

        let (result, sink) = run_check(facts, IsolationCheck::ResourceLimits, None);

        assert_eq!(
            result.unwrap_err().to_string(),
            "evidence sink failed: cannot parse online cpus"
        );
        assert_eq!(sink.emitted.len(), 0);
    }

    #[test]
    fn handler_run_for_invalid_request_returns_an_error_before_touching_the_guest() {
        let handler = IsolationProbeHandler::new(Box::new(ScriptedFacts::healthy()));
        let request = ActionRequest {
            action: ActionName::new(PROBE_ACTION_NAME).unwrap(),
            parameters: BTreeMap::from([(
                "check".to_owned(),
                ParameterValue::Text("shell".to_owned()),
            )]),
            probe: None,
        };
        let mut sink = Collector::default();

        let result = handler.run(&request, &mut sink);

        assert!(result.is_err());
        assert_eq!(sink.emitted.len(), 0);
    }

    #[test]
    fn handler_run_when_sink_fails_returns_the_sink_error() {
        let handler = IsolationProbeHandler::new(Box::new(ScriptedFacts::healthy()));
        let request = isolation_request(IsolationCheck::EgressTcp, None).unwrap();

        let result = handler.run(&request, &mut BrokenSink);

        assert_eq!(
            result,
            Err(DispatchError::Sink {
                message: "gone".to_owned()
            })
        );
    }

    #[test]
    fn register_isolation_probe_then_dispatch_runs_the_probe() {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        register_isolation_probe(&mut dispatcher, Box::new(ScriptedFacts::healthy())).unwrap();
        let request = isolation_request(IsolationCheck::NetworkInterfaces, None).unwrap();
        let mut sink = Collector::default();

        let outcome = dispatcher.dispatch(&request, &mut sink);

        assert_eq!(outcome, DispatchOutcome::Finished(ActionExit::Succeeded));
        assert_eq!(sink.emitted.len(), 1);
    }

    #[test]
    fn register_as_when_action_is_not_allowed_or_invalid_returns_error() {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());

        let invalid = register_as(&mut dispatcher, "Bad", Box::new(ScriptedFacts::healthy()));
        let refused = register_as(
            &mut dispatcher,
            "run_shell_command",
            Box::new(ScriptedFacts::healthy()),
        );

        assert!(matches!(invalid, Err(DispatchError::Sink { .. })));
        assert_eq!(
            refused,
            Err(DispatchError::NotAllowlisted {
                action: "run_shell_command".to_owned()
            })
        );
        assert_eq!(dispatcher.handler_count(), 0);
    }

    #[test]
    fn egress_canary_target_is_test_net_one_port_nine() {
        assert_eq!(EGRESS_CANARY_TARGET.to_string(), "192.0.2.1:9");
        assert_eq!(VSOCK_PROBE_PORTS, [22, 1023, 1025, 10_053]);
    }
}
