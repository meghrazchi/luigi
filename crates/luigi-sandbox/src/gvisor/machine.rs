//! The gVisor half of a guest: one rootless `runsc` sandbox (ADR-0070, ADR-0079).
//!
//! [`GvisorBackend`] routes a target to its image and limits, builds the image's shared
//! read-only root file system once and prepares the sandbox's working folder;
//! [`GvisorMachine`] writes the OCI bundle, starts `runsc run` with one end of a Unix socket
//! pair as the agent's standard input and output, opens the agent transport on the other end,
//! and stops and removes the sandbox. Every sandbox starts fresh (there are no snapshots): no
//! state crosses attempts. The shared lifecycle lives in
//! [`crate::guest_session::guest_target::GuestTarget`], so guest frames are read on the same
//! seccomp-confined threads as for Firecracker (ADR-0076).

use std::{
    collections::BTreeMap,
    fs,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use luigi_core::{
    execution::guest_routing::{GuestImage, LimitsProfile, route_target},
    ports::{
        execution_target::{CapturedOutput, MAX_CAPTURED_OUTPUT_BYTES, TargetSpec},
        os_family::OsFamily,
    },
    primitives::ids::{SandboxProfileName, TargetInstanceId},
};
use luigi_guest_agent::transport::hybrid_vsock::{HostVsockTransport, host_vsock_transport};

use super::{
    bundle::{AGENT_FILE_IN_IMAGE, agent_arguments, build_rootfs, oci_config},
    launcher::{ContainerLauncher, ContainerProcess},
    runsc_command::RunscCommand,
};
use crate::{
    firecracker::{
        evidence::{
            EvidenceSummary, Timings, duration_ms, evidence_outputs, read_console_tail,
            summary_event,
        },
        instance::{action_budget, io_at},
        limits::{LimitsError, SandboxLimits},
        machine::LimitsResolver,
        snapshot_store::LinkMode,
    },
    guest_session::{
        guest_machine::{GuestBackend, GuestMachine},
        step_error::StepError,
    },
    images::catalog::ImageCatalog,
};

/// The only operating-system family gVisor sandboxes run.
const LINUX_ONLY: [OsFamily; 1] = [OsFamily::Linux];

/// The sandbox log (the standard error of `runsc` and of the agent) in the working folder.
pub const SANDBOX_LOG_NAME: &str = "sandbox.log";

/// The most log bytes kept for one failed sandbox (the newest part).
const MAX_KEPT_LOG_BYTES: usize = 64 * 1024;

/// What the gVisor backend needs from the host.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::gvisor::machine::GvisorSettings;
///
/// fn binary(settings: &GvisorSettings) -> &std::path::Path {
///     &settings.runsc_binary
/// }
/// # let _ = binary;
/// ```
#[derive(Clone, Debug)]
pub struct GvisorSettings {
    /// The pinned `runsc`, checked by the caller (ADR-0079 a).
    pub runsc_binary: PathBuf,
    /// This target's own folder: the root file systems and one working folder per sandbox.
    /// It is removed when the target is dropped.
    pub work_root: PathBuf,
    /// The verified guest images.
    pub images: ImageCatalog,
}

/// The gVisor backend: it routes targets and prepares one sandbox per instance.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_sandbox::{gvisor::machine::GvisorBackend, guest_session::guest_machine::GuestBackend};
///
/// fn linux_only(backend: &GvisorBackend) -> bool {
///     backend.supported_os_families() == [OsFamily::Linux]
/// }
/// # let _ = linux_only;
/// ```
pub struct GvisorBackend {
    settings: Arc<GvisorSettings>,
    launcher: Arc<dyn ContainerLauncher>,
    limits_resolver: LimitsResolver,
    /// The root file system of every image built so far.
    root_filesystems: Mutex<BTreeMap<GuestImage, PathBuf>>,
    failed_log_dir: Option<Arc<Path>>,
}

impl GvisorBackend {
    /// A backend over `settings` that starts `runsc` through `launcher`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use luigi_sandbox::gvisor::{launcher::RunscLauncher, machine::{GvisorBackend, GvisorSettings}};
    ///
    /// # fn build(settings: GvisorSettings) {
    /// let _backend = GvisorBackend::new(settings, Arc::new(RunscLauncher));
    /// # }
    /// ```
    #[must_use]
    pub fn new(settings: GvisorSettings, launcher: Arc<dyn ContainerLauncher>) -> Self {
        Self {
            settings: Arc::new(settings),
            launcher,
            limits_resolver: Arc::new(LimitsProfile::limits),
            root_filesystems: Mutex::new(BTreeMap::new()),
            failed_log_dir: None,
        }
    }

    /// The host settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::gvisor::machine::GvisorBackend;
    ///
    /// fn root(backend: &GvisorBackend) -> &std::path::Path {
    ///     &backend.settings().work_root
    /// }
    /// # let _ = root;
    /// ```
    #[must_use]
    pub fn settings(&self) -> &GvisorSettings {
        &self.settings
    }

    /// Keeps the log tail of every sandbox that fails to start in `directory`.
    pub(crate) fn keep_failed_logs_in(&mut self, directory: PathBuf) {
        self.failed_log_dir = Some(Arc::from(directory));
    }

    /// Replaces the profile resolver (fixed, short limits in tests).
    #[cfg(test)]
    pub(crate) fn set_limits_resolver(&mut self, resolver: LimitsResolver) {
        self.limits_resolver = resolver;
    }

    /// The shared root file system of `image`, built on first use from the image's agent.
    fn root_filesystem(&self, image: GuestImage) -> Result<PathBuf, StepError> {
        let mut built = self
            .root_filesystems
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(rootfs) = built.get(&image) {
            return Ok(rootfs.clone());
        }
        let boot = self.settings.images.image(image)?;
        let expected = boot.agent_sha256.ok_or_else(|| {
            StepError::Failed(format!(
                "the {image} image has no agent hash; the gVisor backend runs only the probe and \
                 AI guest images"
            ))
        })?;
        let agent = boot.rootfs_path.with_file_name(AGENT_FILE_IN_IMAGE);
        let rootfs = self
            .settings
            .work_root
            .join(format!("rootfs-{}", image.agent_role()));
        build_rootfs(&agent, &expected, &rootfs)?;
        built.insert(image, rootfs.clone());
        drop(built);
        Ok(rootfs)
    }
}

impl GuestBackend for GvisorBackend {
    type Machine = GvisorMachine;

    fn supported_os_families(&self) -> &[OsFamily] {
        &LINUX_ONLY
    }

    fn prepare(
        &self,
        instance_id: TargetInstanceId,
        spec: &TargetSpec,
    ) -> Result<GvisorMachine, StepError> {
        let started = Instant::now();
        let route =
            route_target(&spec.target_id, &spec.sandbox_profile).map_err(LimitsError::from)?;
        if spec.snapshot.is_some() {
            return Err(StepError::Failed(
                "the gVisor backend has no snapshots; every sandbox starts fresh".to_owned(),
            ));
        }
        let arguments = agent_arguments(route.image, &spec.target_id)?;
        let rootfs = self.root_filesystem(route.image)?;
        let container_id = instance_id.to_string();
        let work_dir = self.settings.work_root.join("work").join(&container_id);
        fs::create_dir_all(&work_dir).map_err(io_at("create the working directory", &work_dir))?;
        let timings = Timings {
            create_ms: duration_ms(started.elapsed()),
            ..Timings::default()
        };
        Ok(GvisorMachine {
            container_id,
            profile: spec.sandbox_profile.clone(),
            limits: (self.limits_resolver)(route.profile),
            arguments,
            rootfs,
            work_dir,
            settings: Arc::clone(&self.settings),
            launcher: Arc::clone(&self.launcher),
            failed_log_dir: self.failed_log_dir.clone(),
            process: None,
            agent_end: None,
            timings,
            boot_started: started,
        })
    }
}

/// One gVisor sandbox, from its working folder to its removal.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::gvisor::machine::GvisorMachine;
///
/// fn pid(machine: &GvisorMachine) -> Option<u32> {
///     machine.runsc_pid()
/// }
/// # let _ = pid;
/// ```
pub struct GvisorMachine {
    container_id: String,
    profile: SandboxProfileName,
    limits: SandboxLimits,
    arguments: Vec<String>,
    rootfs: PathBuf,
    work_dir: PathBuf,
    settings: Arc<GvisorSettings>,
    launcher: Arc<dyn ContainerLauncher>,
    failed_log_dir: Option<Arc<Path>>,
    process: Option<Box<dyn ContainerProcess>>,
    /// The host end of the agent's socket pair, until the transport takes it.
    agent_end: Option<UnixStream>,
    timings: Timings,
    boot_started: Instant,
}

impl GvisorMachine {
    /// The process id of `runsc run`, once it was started.
    ///
    /// # Examples
    ///
    /// See [`GvisorMachine`].
    #[must_use]
    pub fn runsc_pid(&self) -> Option<u32> {
        self.process.as_ref().map(|process| process.pid())
    }

    /// The container ID `runsc` knows the sandbox by (the instance ID).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::gvisor::machine::GvisorMachine;
    ///
    /// fn id(machine: &GvisorMachine) -> &str {
    ///     machine.container_id()
    /// }
    /// # let _ = id;
    /// ```
    #[must_use]
    pub fn container_id(&self) -> &str {
        &self.container_id
    }

    /// The sandbox's working folder (bundle, `runsc` state and log).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::gvisor::machine::GvisorMachine;
    ///
    /// fn folder(machine: &GvisorMachine) -> &std::path::Path {
    ///     machine.work_dir()
    /// }
    /// # let _ = folder;
    /// ```
    #[must_use]
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    fn bundle_dir(&self) -> PathBuf {
        self.work_dir.join("bundle")
    }

    fn state_dir(&self) -> PathBuf {
        self.work_dir.join("state")
    }

    fn log_path(&self) -> PathBuf {
        self.work_dir.join(SANDBOX_LOG_NAME)
    }

    fn command(&self, build: fn(&Path, &Path, &str) -> RunscCommand) -> RunscCommand {
        build(
            &self.settings.runsc_binary,
            &self.state_dir(),
            &self.container_id,
        )
    }

    /// Writes `config.json` and creates the state folder.
    fn write_bundle(&self) -> Result<(), StepError> {
        let bundle = self.bundle_dir();
        let state = self.state_dir();
        for folder in [&bundle, &state] {
            fs::create_dir_all(folder).map_err(io_at("create", folder))?;
        }
        let config = oci_config(&self.arguments, &self.rootfs, &self.limits);
        let path = bundle.join("config.json");
        serde_json::to_vec_pretty(&config)
            .map_err(std::io::Error::other)
            .and_then(|text| fs::write(&path, text))
            .map_err(io_at("write", &path))
    }

    /// Kills every process of the sandbox and waits for `runsc run` to end. Best effort: the
    /// last step kills `runsc run` itself.
    fn stop(&mut self) -> Result<(), StepError> {
        let Some(mut process) = self.process.take() else {
            return Ok(());
        };
        let timeout = self.limits.destroy_timeout;
        let _killed = self
            .launcher
            .run_to_completion(&self.command(RunscCommand::kill), timeout);
        let ended = process.wait_for_exit(timeout).unwrap_or(false);
        let _deleted = self
            .launcher
            .run_to_completion(&self.command(RunscCommand::delete), timeout);
        if ended {
            Ok(())
        } else {
            process.kill(timeout).map_err(StepError::from)
        }
    }
}

impl GuestMachine for GvisorMachine {
    type Transport = HostVsockTransport;

    /// Writes the bundle and starts `runsc run`; the agent answers on the socket pair.
    fn boot(&mut self) -> Result<(), StepError> {
        self.boot_started = Instant::now();
        let (host_end, guest_end) = self.write_bundle().and_then(|()| {
            UnixStream::pair().map_err(io_at("create the agent socket pair for", &self.work_dir))
        })?;
        let command = RunscCommand::run(
            &self.settings.runsc_binary,
            &self.state_dir(),
            &self.bundle_dir(),
            &self.container_id,
        );
        let process = self
            .launcher
            .launch(&command, guest_end, &self.log_path())?;
        self.process = Some(process);
        self.agent_end = Some(host_end);
        self.timings.boot_ms = duration_ms(self.boot_started.elapsed());
        Ok(())
    }

    fn connect_timeout(&self) -> Duration {
        self.limits.agent_connect_timeout
    }

    fn open_transport(&mut self, deadline: Instant) -> Result<HostVsockTransport, StepError> {
        let stream = self.agent_end.take().ok_or_else(|| {
            StepError::Failed("the sandbox's agent connection is already in use".to_owned())
        })?;
        // Bounds the hello like the hybrid-vsock connect does; actions lift it (`limit_io`).
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        stream
            .set_read_timeout(Some(left))
            .and_then(|()| stream.set_write_timeout(Some(left)))
            .map_err(io_at("bound the agent connection of", &self.work_dir))
            .map(|()| host_vsock_transport(stream))
    }

    fn record_start(&mut self, elapsed: Duration) {
        self.timings.start_ms = duration_ms(elapsed);
    }

    fn action_budget(&self) -> Duration {
        action_budget(&self.limits, self.boot_started.elapsed())
    }

    fn halt(&mut self) {
        self.agent_end = None;
        let _stopped = self.stop();
    }

    fn outputs(&self) -> Vec<CapturedOutput> {
        let log = read_console_tail(&self.log_path(), MAX_CAPTURED_OUTPUT_BYTES);
        let summary = summary_event(&EvidenceSummary {
            jail_id: &self.container_id,
            profile: &self.profile,
            timings: self.timings,
            link_mode: LinkMode::Copied,
            limits: &self.limits,
        });
        evidence_outputs(&log, summary, MAX_CAPTURED_OUTPUT_BYTES)
    }

    /// Copies the newest 64 KiB of the sandbox log to `<directory>/<container id>.sandbox.log`
    /// when kept logs are on. Best effort.
    fn keep_failure_evidence(&self) {
        if let Some(directory) = &self.failed_log_dir {
            let tail = read_console_tail(&self.log_path(), MAX_KEPT_LOG_BYTES);
            let kept = directory.join(format!("{}.sandbox.log", self.container_id));
            let _kept = fs::create_dir_all(directory).and_then(|()| fs::write(kept, tail));
        }
    }

    fn teardown(&mut self) -> Result<(), StepError> {
        self.agent_end = None;
        let stopped = self.stop();
        let removed = match fs::remove_dir_all(&self.work_dir) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(io_at("remove", &self.work_dir)(error))
            }
            _ => Ok(()),
        };
        stopped.and(removed)
    }
}

#[cfg(test)]
mod tests;
