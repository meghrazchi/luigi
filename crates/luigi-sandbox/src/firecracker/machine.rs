//! The Firecracker half of a guest: a microVM started through the jailer (ADR-0054, ADR-0068 e).
//!
//! [`FirecrackerBackend`] routes a target to its image and limits and prepares the working
//! directory; [`FirecrackerMachine`] launches the VMM, places the kernel, the root file system,
//! the read-only data drive and the snapshot in the jail, sends the boot or restore requests,
//! opens the hybrid vsock transport and tears everything down. The shared lifecycle lives in
//! [`crate::guest_session::guest_target::GuestTarget`].

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use luigi_core::{
    execution::guest_routing::{LimitsProfile, route_target},
    ports::{
        execution_target::{CapturedOutput, MAX_CAPTURED_OUTPUT_BYTES, TargetSpec},
        os_family::OsFamily,
    },
    primitives::{content_hash::ContentHash, ids::TargetInstanceId},
};
use luigi_guest_agent::transport::{AGENT_VSOCK_PORT, hybrid_vsock::HostVsockTransport};

use super::{
    adapter::{FirecrackerSettings, InstanceDiagnostics},
    agent_link::connect_agent_transport,
    api_client::{ApiMethod, ApiRequest, FirecrackerApiClient},
    cleanup::{cleanup_unlaunched, kill_in_place, teardown},
    evidence::{
        EvidenceSummary, Timings, duration_ms, evidence_outputs, read_console_tail, summary_event,
    },
    instance::{
        InstanceRecord, StepError, action_budget, combine_link_modes, deadline_after,
        hard_link_files, io_at, link_or_copy,
    },
    jailer::{JailPaths, jailer_command},
    launcher::{VmmLauncher, VmmProcess},
    limits::{LimitsError, SandboxLimits},
    snapshot_store::{LinkMode, SnapshotStore},
    vm_config::{
        JAIL_DATA_DRIVE_PATH, JAIL_KERNEL_PATH, JAIL_ROOTFS_PATH, JAIL_SNAPSHOT_MEMORY_PATH,
        JAIL_SNAPSHOT_STATE_PATH, VmPlan, cold_boot_requests, snapshot_create_requests,
        snapshot_restore_requests,
    },
};
use crate::guest_session::guest_machine::{GuestBackend, GuestMachine};

/// Root of the cgroup v2 hierarchy.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// How long one wait for the API socket lasts before the VMM process is checked.
const API_POLL_SLICE: Duration = Duration::from_millis(25);

/// The most console bytes kept for one failed instance (the newest part).
const MAX_KEPT_CONSOLE_BYTES: usize = 64 * 1024;

/// The only operating-system family Firecracker guests run.
const LINUX_ONLY: [OsFamily; 1] = [OsFamily::Linux];

/// Resolves a routed limits profile to its limits.
pub type LimitsResolver = Arc<dyn Fn(LimitsProfile) -> SandboxLimits + Send + Sync>;

/// The Firecracker backend: it routes targets and prepares one microVM per instance.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_sandbox::{firecracker::machine::FirecrackerBackend, guest_session::guest_machine::GuestBackend};
///
/// fn linux_only(backend: &FirecrackerBackend) -> bool {
///     backend.supported_os_families() == [OsFamily::Linux]
/// }
/// # let _ = linux_only;
/// ```
pub struct FirecrackerBackend {
    settings: Arc<FirecrackerSettings>,
    launcher: Arc<dyn VmmLauncher>,
    snapshots: Arc<SnapshotStore>,
    limits_resolver: LimitsResolver,
    failed_console_dir: Option<Arc<Path>>,
}

impl FirecrackerBackend {
    /// A backend over `settings` that launches VMMs through `launcher`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use luigi_sandbox::firecracker::{
    ///     adapter::FirecrackerSettings, launcher::CommandLauncher, machine::FirecrackerBackend,
    /// };
    ///
    /// # fn build(settings: FirecrackerSettings) {
    /// let _backend = FirecrackerBackend::new(settings, Arc::new(CommandLauncher));
    /// # }
    /// ```
    #[must_use]
    pub fn new(settings: FirecrackerSettings, launcher: Arc<dyn VmmLauncher>) -> Self {
        let snapshots = SnapshotStore::new(settings.sandbox_root.join("snapshots"));
        Self {
            settings: Arc::new(settings),
            launcher,
            snapshots: Arc::new(snapshots),
            limits_resolver: Arc::new(LimitsProfile::limits),
            failed_console_dir: None,
        }
    }

    /// The host settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::firecracker::machine::FirecrackerBackend;
    ///
    /// fn root(backend: &FirecrackerBackend) -> &std::path::Path {
    ///     &backend.settings().sandbox_root
    /// }
    /// # let _ = root;
    /// ```
    #[must_use]
    pub fn settings(&self) -> &FirecrackerSettings {
        &self.settings
    }

    /// The snapshot store.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::firecracker::{machine::FirecrackerBackend, snapshot_store::SnapshotStore};
    ///
    /// fn store(backend: &FirecrackerBackend) -> &SnapshotStore {
    ///     backend.snapshots()
    /// }
    /// # let _ = store;
    /// ```
    #[must_use]
    pub fn snapshots(&self) -> &SnapshotStore {
        &self.snapshots
    }

    /// Keeps the console tail of every machine that fails to boot or start in `directory`.
    pub(crate) fn keep_failed_consoles_in(&mut self, directory: PathBuf) {
        self.failed_console_dir = Some(Arc::from(directory));
    }

    /// Replaces the profile resolver (fixed, short limits in tests).
    #[cfg(test)]
    pub(crate) fn set_limits_resolver(&mut self, resolver: LimitsResolver) {
        self.limits_resolver = resolver;
    }

    /// Creates the working directory and checks that everything the boot needs exists.
    ///
    /// The jail tree is not touched here: the base folder belongs to root and the jailer creates
    /// the per-instance tree itself (ADR-0054 (b)), so Luigi cannot plant anything in it first.
    fn populate(&self, record: &InstanceRecord) -> Result<(), StepError> {
        fs::create_dir_all(&record.work_dir)
            .map_err(io_at("create the working directory", &record.work_dir))?;
        let boot = &record.boot;
        for (action, path) in [
            ("read the kernel", Some(&boot.kernel_path)),
            ("read the root file system", Some(&boot.rootfs_path)),
            ("read the data drive", boot.read_only_data_drive.as_ref()),
        ] {
            if let Some(path) = path {
                fs::metadata(path).map_err(io_at(action, path))?;
            }
        }
        if let Some(snapshot) = &record.snapshot {
            self.snapshots.lookup(snapshot)?;
        }
        Ok(())
    }
}

impl GuestBackend for FirecrackerBackend {
    type Machine = FirecrackerMachine;

    fn supported_os_families(&self) -> &[OsFamily] {
        &LINUX_ONLY
    }

    fn prepare(
        &self,
        instance_id: TargetInstanceId,
        spec: &TargetSpec,
    ) -> Result<FirecrackerMachine, StepError> {
        let started = Instant::now();
        let route =
            route_target(&spec.target_id, &spec.sandbox_profile).map_err(LimitsError::from)?;
        let boot = self.settings.images.image(route.image)?.clone();
        let limits = (self.limits_resolver)(route.profile);
        let jail_id = instance_id.to_string();
        let paths = JailPaths::new(&self.settings.jailer.jail_base, &jail_id)?;
        let work_dir = self.settings.sandbox_root.join("work").join(&jail_id);
        let mut record = InstanceRecord {
            profile: spec.sandbox_profile.clone(),
            target_id: spec.target_id.clone(),
            jail_id,
            paths,
            work_dir,
            limits,
            boot,
            snapshot: spec.snapshot,
            link_mode: LinkMode::HardLinked,
            launched: false,
            process: None,
            timings: Timings::default(),
            boot_started: started,
        };
        if let Err(error) = self.populate(&record) {
            let _removed = cleanup_unlaunched(record.paths.instance_dir(), &record.work_dir);
            return Err(error);
        }
        record.timings.create_ms = duration_ms(started.elapsed());
        Ok(FirecrackerMachine {
            record,
            settings: Arc::clone(&self.settings),
            launcher: Arc::clone(&self.launcher),
            snapshots: Arc::clone(&self.snapshots),
            failed_console_dir: self.failed_console_dir.clone(),
        })
    }
}

/// One Firecracker microVM, from its prepared working directory to its teardown.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::machine::FirecrackerMachine;
///
/// fn pid(machine: &FirecrackerMachine) -> Option<u32> {
///     machine.diagnostics().vmm_pid
/// }
/// # let _ = pid;
/// ```
pub struct FirecrackerMachine {
    record: InstanceRecord,
    settings: Arc<FirecrackerSettings>,
    launcher: Arc<dyn VmmLauncher>,
    snapshots: Arc<SnapshotStore>,
    failed_console_dir: Option<Arc<Path>>,
}

impl FirecrackerMachine {
    /// Where the VMM, its jail and its cgroup are.
    ///
    /// # Examples
    ///
    /// See [`FirecrackerMachine`].
    #[must_use]
    pub fn diagnostics(&self) -> InstanceDiagnostics {
        let record = &self.record;
        InstanceDiagnostics {
            vmm_pid: record
                .process
                .as_ref()
                .and_then(|process| process.vmm_pid()),
            jail_root: record.paths.root().to_path_buf(),
            cgroup_dir: PathBuf::from(CGROUP_ROOT)
                .join(&self.settings.jailer.parent_cgroup)
                .join(&record.jail_id),
            api_socket: record.paths.api_socket().to_path_buf(),
        }
    }

    /// Asks Firecracker for the configuration it runs (`GET /vm/config`).
    ///
    /// # Errors
    ///
    /// Returns a [`StepError`] when the API cannot be reached or answers badly.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::firecracker::machine::FirecrackerMachine;
    ///
    /// fn has_config(machine: &FirecrackerMachine) -> bool {
    ///     machine.vm_config().is_ok()
    /// }
    /// # let _ = has_config;
    /// ```
    pub fn vm_config(&self) -> Result<serde_json::Value, StepError> {
        let request = ApiRequest {
            method: ApiMethod::Get,
            path: "/vm/config".to_owned(),
            body: None,
        };
        FirecrackerApiClient::new(
            self.record.paths.api_socket().to_path_buf(),
            self.record.limits.attempt_timeout,
        )
        .send(&request)
        .map_err(StepError::from)
        .and_then(|response| parse_vm_config(&response.body))
    }

    /// Pauses the VM and stores a full snapshot; its id is the hash of the VM state file. End the
    /// agent session first: the snapshot must not hold a half-open connection.
    ///
    /// # Errors
    ///
    /// Returns a [`StepError`] when the snapshot cannot be taken or stored.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::firecracker::machine::FirecrackerMachine;
    ///
    /// fn take(machine: &FirecrackerMachine) -> bool {
    ///     machine.snapshot().is_ok()
    /// }
    /// # let _ = take;
    /// ```
    pub fn snapshot(&self) -> Result<ContentHash, StepError> {
        let record = &self.record;
        let root = record.paths.root();
        let directory = root.join("snapshot");
        fs::create_dir_all(&directory).map_err(io_at("create", &directory))?;
        let client = FirecrackerApiClient::new(
            record.paths.api_socket().to_path_buf(),
            record.limits.attempt_timeout,
        );
        snapshot_create_requests()
            .map_err(StepError::from)
            .and_then(|requests| client.send_all(&requests).map_err(StepError::from))?;
        self.snapshots
            .register(
                &host_path(root, JAIL_SNAPSHOT_STATE_PATH),
                &host_path(root, JAIL_SNAPSHOT_MEMORY_PATH),
            )
            .map_err(StepError::from)
    }

    /// Places the kernel, the root file system, the data drive and the snapshot in the jail the
    /// jailer created.
    ///
    /// The jailer has already dropped to the Luigi user, so this runs without privilege and never
    /// follows a path that Luigi prepared before the jailer started.
    fn place_files(&mut self) -> Result<(), StepError> {
        let record = &mut self.record;
        let root = record.paths.root().to_path_buf();
        let kernel = link_or_copy(
            &record.boot.kernel_path,
            &host_path(&root, JAIL_KERNEL_PATH),
            hard_link_files,
        )
        .map_err(io_at("place the kernel in", &root))?;
        let rootfs = link_or_copy(
            &record.boot.rootfs_path,
            &host_path(&root, JAIL_ROOTFS_PATH),
            hard_link_files,
        )
        .map_err(io_at("place the root file system in", &root))?;
        record.link_mode = combine_link_modes(kernel, rootfs);
        if let Some(data_drive) = &record.boot.read_only_data_drive {
            let mode = link_or_copy(
                data_drive,
                &host_path(&root, JAIL_DATA_DRIVE_PATH),
                hard_link_files,
            )
            .map_err(io_at("place the data drive in", &root))?;
            record.link_mode = combine_link_modes(record.link_mode, mode);
        }
        if let Some(snapshot) = &record.snapshot {
            let files = self.snapshots.lookup(snapshot)?;
            let mode = self.snapshots.link_into(&files, &root)?;
            record.link_mode = combine_link_modes(record.link_mode, mode);
        }
        Ok(())
    }
}

impl GuestMachine for FirecrackerMachine {
    type Transport = HostVsockTransport;

    /// Launches the VMM, waits for its API and sends the boot or restore requests.
    fn boot(&mut self) -> Result<(), StepError> {
        self.record.boot_started = Instant::now();
        let command = jailer_command(
            &self.settings.jailer,
            &self.record.jail_id,
            &self.record.limits,
        )?;
        let process = self.launcher.launch(
            &command,
            &self.record.console_log(),
            self.record.paths.pid_file(),
        )?;
        self.record.process = Some(process);
        self.record.launched = true;
        let restoring = self.record.snapshot.is_some();
        let timeout = if restoring {
            self.record.limits.restore_timeout
        } else {
            self.record.limits.cold_boot_timeout
        };
        let client =
            FirecrackerApiClient::new(self.record.paths.api_socket().to_path_buf(), timeout);
        wait_for_api(
            &client,
            &mut self.record.process,
            deadline_after(self.record.boot_started, timeout),
        )?;
        self.place_files()?;
        let plan = if restoring {
            snapshot_restore_requests()
        } else {
            cold_boot_requests(&VmPlan::for_image(
                self.record.limits.vcpu_count,
                self.record.limits.memory_mib,
                self.record.boot.image,
                self.record.boot.agent_sessions,
                &self.record.target_id,
            ))
        };
        plan.map_err(StepError::from)
            .and_then(|requests| client.send_all(&requests).map_err(StepError::from))?;
        self.record.timings.boot_ms = duration_ms(self.record.boot_started.elapsed());
        Ok(())
    }

    fn connect_timeout(&self) -> Duration {
        self.record.limits.agent_connect_timeout
    }

    fn open_transport(&mut self, deadline: Instant) -> Result<HostVsockTransport, StepError> {
        connect_agent_transport(self.record.paths.vsock_socket(), AGENT_VSOCK_PORT, deadline)
            .map_err(StepError::from)
    }

    fn record_start(&mut self, elapsed: Duration) {
        self.record.timings.start_ms = duration_ms(elapsed);
    }

    fn action_budget(&self) -> Duration {
        action_budget(&self.record.limits, self.record.boot_started.elapsed())
    }

    fn halt(&mut self) {
        let _killed = kill_in_place(&mut self.record.process, self.record.limits.destroy_timeout);
    }

    fn outputs(&self) -> Vec<CapturedOutput> {
        let record = &self.record;
        let console = read_console_tail(&record.console_log(), MAX_CAPTURED_OUTPUT_BYTES);
        let summary = summary_event(&EvidenceSummary {
            jail_id: &record.jail_id,
            profile: &record.profile,
            timings: record.timings,
            link_mode: record.link_mode,
            limits: &record.limits,
        });
        evidence_outputs(&console, summary, MAX_CAPTURED_OUTPUT_BYTES)
    }

    /// Copies the newest 64 KiB of the console to `<directory>/<jail id>.console.log` when kept
    /// consoles are on. Best effort: a failure to copy never hides the original error.
    fn keep_failure_evidence(&self) {
        if let Some(directory) = &self.failed_console_dir {
            let tail = read_console_tail(&self.record.console_log(), MAX_KEPT_CONSOLE_BYTES);
            let target = directory.join(format!("{}.console.log", self.record.jail_id));
            let _kept = fs::create_dir_all(directory).and_then(|()| fs::write(target, tail));
        }
    }

    fn teardown(&mut self) -> Result<(), StepError> {
        let record = &mut self.record;
        let outcome = if record.launched {
            teardown(
                self.launcher.as_ref(),
                &self.settings.jailer,
                &record.jail_id,
                &record.work_dir,
                &mut record.process,
                record.limits.destroy_timeout,
            )
        } else {
            cleanup_unlaunched(record.paths.instance_dir(), &record.work_dir)
        };
        outcome.map_err(StepError::from)
    }
}

/// The host path of a path inside the jail.
fn host_path(root: &Path, jail_path: &str) -> PathBuf {
    root.join(jail_path.trim_start_matches('/'))
}

/// Waits until the API socket accepts connections, the VMM exits or the deadline passes.
fn wait_for_api(
    client: &FirecrackerApiClient,
    process: &mut Option<Box<dyn VmmProcess>>,
    deadline: Instant,
) -> Result<(), StepError> {
    loop {
        let slice_end = deadline.min(deadline_after(Instant::now(), API_POLL_SLICE));
        if client.wait_until_ready(slice_end).is_ok() {
            return Ok(());
        }
        if process
            .as_mut()
            .is_some_and(|running| running.has_exited().unwrap_or(false))
        {
            return Err(StepError::Failed(
                "the VMM exited before its API was ready; check the jailer sudo rule".to_owned(),
            ));
        }
        if Instant::now() >= deadline {
            return Err(StepError::TimedOut);
        }
    }
}

/// Parses the body of `GET /vm/config`.
fn parse_vm_config(body: &[u8]) -> Result<serde_json::Value, StepError> {
    serde_json::from_slice(body).map_err(StepError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_vm_config_with_garbage_returns_failed() {
        assert!(matches!(
            parse_vm_config(b"not json"),
            Err(StepError::Failed(_))
        ));
        assert_eq!(parse_vm_config(b"{}").unwrap(), serde_json::json!({}));
    }

    #[test]
    fn host_path_strips_the_leading_slash_of_the_jail_path() {
        assert_eq!(
            host_path(Path::new("/jail/root"), "/vmlinux"),
            PathBuf::from("/jail/root/vmlinux")
        );
    }
}
