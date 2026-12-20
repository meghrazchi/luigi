//! `FirecrackerTarget`, the `ExecutionTargetPort` implementation (ADR-0054 (a)).
//!
//! One instance is one Firecracker microVM started through the jailer. The guest has no network
//! device: everything goes over hybrid vsock to the guest agent (ADR-0006, ADR-0019). The
//! lifecycle is the shared guest session (ADR-0068 e); the Firecracker half is in
//! [`super::machine`]. Each instance has its own lock, so many instances boot in parallel
//! (ADR-0047).
//!
//! Bytes from the guest are untrusted (ADR-0029): they become evidence and never appear in error
//! messages.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use luigi_core::{
    execution::guest_routing::{GuestImage, route_target},
    ports::{
        execution_target::{
            ActionReport, ActionRequest, CollectedTarget, DestroyOutcome, ExecutionTargetError,
            ExecutionTargetPort, TargetSpec,
        },
        os_family::OsFamily,
        target_lifecycle::{Booted, Created, LifecycleStage, Running, TargetHandle},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{IdSourcePort, TargetInstanceId},
    },
    scenarios::actions::ActionAllowlist,
};
use luigi_guest_agent::protocol::messages::PROTOCOL_VERSION;

#[cfg(test)]
use super::limits::SandboxLimits;
use super::{
    fixture_snapshots::FixtureSnapshots,
    instance::StepError,
    jailer::JailerSettings,
    launcher::{CommandLauncher, VmmLauncher},
    machine::FirecrackerBackend,
};
use crate::{
    guest_session::{
        guest_target::{GuestTarget, STOPPED_MESSAGE},
        model_brokers::ModelBrokerSource,
    },
    host::{
        instance_ids::SystemIdSource,
        sandbox_config::{SandboxConfig, SandboxConfigError},
    },
    images::{
        catalog::{CatalogExpectations, ImageCatalog, ImageDirs},
        pins::{ArtifactPins, PinsError},
    },
    preflight::kvm::{KVM_DEVICE_PATH, KvmStatus, probe_kvm_device},
};

/// What the adapter needs from the host.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::adapter::FirecrackerSettings;
///
/// fn root_of(settings: &FirecrackerSettings) -> &std::path::Path {
///     &settings.sandbox_root
/// }
/// # let _ = root_of;
/// ```
#[derive(Clone, Debug)]
pub struct FirecrackerSettings {
    /// Jailer and identity settings.
    pub jailer: JailerSettings,
    /// The sandbox root (`jail/`, `snapshots/` and `work/` live below it).
    pub sandbox_root: PathBuf,
    /// The verified guest images (ADR-0068 e).
    pub images: ImageCatalog,
}

impl FirecrackerSettings {
    /// Builds the settings from the host configuration and a verified image.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::{
    ///     firecracker::adapter::FirecrackerSettings, host::sandbox_config::SandboxConfig,
    /// };
    ///
    /// fn settings(config: &SandboxConfig, images: luigi_sandbox::images::catalog::ImageCatalog) -> FirecrackerSettings {
    ///     FirecrackerSettings::from_config(config, images)
    /// }
    /// # let _ = settings;
    /// ```
    #[must_use]
    pub fn from_config(config: &SandboxConfig, images: ImageCatalog) -> Self {
        Self {
            jailer: JailerSettings {
                jailer_binary: config.jailer_binary.clone(),
                firecracker_binary: config.firecracker_binary.clone(),
                sudo_binary: config.sudo_binary.clone(),
                jail_base: config.jail_base(),
                uid: config.jail_uid,
                gid: config.jail_gid,
                parent_cgroup: config.parent_cgroup.clone(),
            },
            sandbox_root: config.sandbox_root.clone(),
            images,
        }
    }
}

/// Facts for tests and tools that look at a live instance from outside.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::adapter::InstanceDiagnostics;
///
/// fn pid(diagnostics: &InstanceDiagnostics) -> Option<u32> {
///     diagnostics.vmm_pid
/// }
/// # let _ = pid;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceDiagnostics {
    /// The Firecracker process id, once the jailer has written its pid file.
    pub vmm_pid: Option<u32>,
    /// The jail's root directory.
    pub jail_root: PathBuf,
    /// The jail's cgroup directory.
    pub cgroup_dir: PathBuf,
    /// The Firecracker API socket.
    pub api_socket: PathBuf,
}

/// An `ExecutionTargetPort` that runs each instance in a Firecracker microVM.
///
/// It is the shared [`GuestTarget`] over the [`FirecrackerBackend`], plus the Firecracker-only
/// tools: snapshots, diagnostics and the VM configuration. Dropping the target reaps every
/// instance that is still alive (the kill switch: sandboxes are reaped when the supervisor
/// exits). Guests refuse every model call unless [`Self::with_model_brokers`] wires brokers in.
///
/// With [`Self::with_fixture_snapshots`] (always on for [`Self::from_environment`]), every
/// instance of a fixture target is restored from that target's one snapshot (ADR-0068 c).
///
/// # Examples
///
/// ```
/// use luigi_core::ports::{execution_target::ExecutionTargetPort, os_family::OsFamily};
/// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
///
/// // Without a guest image or KVM the target is unavailable, with a short reason.
/// if let Ok(target) = FirecrackerTarget::from_environment() {
///     assert_eq!(target.supported_os_families(), &[OsFamily::Linux]);
/// }
/// ```
pub struct FirecrackerTarget {
    // Declared first, so dropping the target reaps the guests before their snapshots go.
    guests: GuestTarget<FirecrackerBackend>,
    fixture_snapshots: Option<FixtureSnapshots>,
}

/// Why this host cannot run Firecracker sandboxes, as a short message (ADR-0053).
const fn unavailable(reason: String) -> ExecutionTargetError {
    ExecutionTargetError::Unavailable { reason }
}

/// The reason KVM cannot be used, or `None` when it can.
fn kvm_problem(status: &KvmStatus) -> Option<String> {
    match status {
        KvmStatus::Available => None,
        KvmStatus::Missing => Some(
            "KVM is not available on this host; sandbox runs need Linux with /dev/kvm".to_owned(),
        ),
        KvmStatus::PermissionDenied => {
            Some("KVM is not usable by this user; add the user to the kvm group".to_owned())
        }
        KvmStatus::NotAccessible { reason } => {
            Some(format!("KVM cannot be opened ({reason}); check /dev/kvm"))
        }
    }
}

/// Checks everything a sandbox run needs from the host, in order: the configuration, the pins,
/// the guest images (the probe image must verify; the AI guest and model images are verified
/// when present) and KVM. The first problem is returned as a short message.
fn check_host(
    config: Result<SandboxConfig, SandboxConfigError>,
    pins: Result<ArtifactPins, PinsError>,
    kvm: &KvmStatus,
) -> Result<(SandboxConfig, ImageCatalog), String> {
    let config = config.map_err(|error| error.to_string())?;
    let pins = pins.map_err(|error| error.to_string())?;
    let images = ImageCatalog::verify(
        &ImageDirs::from_config(&config),
        &CatalogExpectations::bundled(&pins, PROTOCOL_VERSION),
    )
    .map_err(|error| error.to_string())?;
    kvm_problem(kvm).map_or(Ok((config, images)), Err)
}

impl FirecrackerTarget {
    /// Creates a target over an injected launcher and identifier source.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_sandbox::{
    ///     firecracker::{adapter::{FirecrackerSettings, FirecrackerTarget}, launcher::CommandLauncher},
    ///     host::instance_ids::SystemIdSource,
    /// };
    ///
    /// # fn build(settings: FirecrackerSettings) {
    /// let _target = FirecrackerTarget::new(
    ///     settings,
    ///     Arc::new(CommandLauncher),
    ///     Arc::new(SystemIdSource),
    ///     ActionAllowlist::standard(),
    /// );
    /// # }
    /// ```
    #[must_use]
    pub fn new(
        settings: FirecrackerSettings,
        launcher: Arc<dyn VmmLauncher>,
        id_source: Arc<dyn IdSourcePort>,
        allowlist: ActionAllowlist,
    ) -> Self {
        Self {
            guests: GuestTarget::new(
                FirecrackerBackend::new(settings, launcher),
                id_source,
                allowlist,
            ),
            fixture_snapshots: None,
        }
    }

    /// Restores every instance of a fixture target (one routed to the AI guest image) from that
    /// target's one snapshot (ADR-0068 c). The first instance of a target cold-boots a guest,
    /// starts it (its fixture is up before the agent answers), snapshots it and destroys it;
    /// a spec that names a snapshot keeps it. Dropping the target removes these snapshots.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    ///
    /// # fn build() -> Result<(), Box<dyn std::error::Error>> {
    /// // `from_environment` already turns this on.
    /// let _target = FirecrackerTarget::from_environment()?.with_fixture_snapshots();
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_fixture_snapshots(mut self) -> Self {
        let store = self.backend().snapshots().clone();
        self.fixture_snapshots = Some(FixtureSnapshots::new(store));
        self
    }

    /// The fixture snapshots, when `spec` is a fixture target that names no snapshot and they
    /// are on.
    fn fixture_snapshots_for(&self, spec: &TargetSpec) -> Option<&FixtureSnapshots> {
        let is_fresh_fixture = spec.snapshot.is_none()
            && route_target(&spec.target_id, &spec.sandbox_profile)
                .is_ok_and(|route| route.image == GuestImage::AiGuest);
        self.fixture_snapshots.as_ref().filter(|_| is_fresh_fixture)
    }

    /// Cold-boots and starts one guest of `spec`, snapshots it and destroys it.
    fn take_fixture_snapshot(
        &self,
        spec: &TargetSpec,
    ) -> Result<ContentHash, ExecutionTargetError> {
        self.guests.create(spec).and_then(|created| {
            let instance_id = created.instance_id();
            let snapshot = self
                .guests
                .boot(created)
                .and_then(|booted| self.guests.start(booted))
                .and_then(|running| self.create_snapshot(&running));
            let destroyed = self.guests.destroy(&instance_id);
            snapshot.and_then(|taken| destroyed.map(|_outcome| taken))
        })
    }

    /// Gives every guest created from now on a model broker from `brokers` (ADR-0068 d). Without
    /// it every model call of a guest is refused.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use luigi_sandbox::{
    ///     firecracker::adapter::FirecrackerTarget, guest_session::model_brokers::RefusingBrokers,
    /// };
    ///
    /// # fn build() -> Result<(), Box<dyn std::error::Error>> {
    /// let _target = FirecrackerTarget::from_environment()?.with_model_brokers(Arc::new(RefusingBrokers));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_model_brokers(self, brokers: Arc<dyn ModelBrokerSource>) -> Self {
        Self {
            guests: self.guests.with_model_brokers(brokers),
            fixture_snapshots: self.fixture_snapshots,
        }
    }

    /// The Firecracker backend (settings and snapshot store).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    ///
    /// fn root(target: &FirecrackerTarget) -> &std::path::Path {
    ///     &target.backend().settings().sandbox_root
    /// }
    /// # let _ = root;
    /// ```
    #[must_use]
    pub const fn backend(&self) -> &FirecrackerBackend {
        self.guests.backend()
    }

    /// Keeps the console log of every instance that fails to boot or start: the newest 64 KiB
    /// are copied to `<directory>/<jail id>.console.log` before the instance is removed. Off by
    /// default; meant for diagnosing a host. The text comes from the guest and Firecracker and is
    /// untrusted (ADR-0029): show it to people, never put it in a prompt.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    ///
    /// # fn build() -> Result<(), Box<dyn std::error::Error>> {
    /// let _target = FirecrackerTarget::from_environment()?
    ///     .keep_failed_consoles_in("/srv/luigi/reports/consoles".into());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn keep_failed_consoles_in(mut self, directory: PathBuf) -> Self {
        self.guests.backend_mut().keep_failed_consoles_in(directory);
        self
    }

    /// Creates a target from the process environment: the configuration, the pinned and verified
    /// guest images and a usable `/dev/kvm`. Fixture targets are restored from their snapshots
    /// ([`Self::with_fixture_snapshots`]).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::Unavailable`] with a short reason when the host cannot run
    /// sandboxes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    ///
    /// let _result = FirecrackerTarget::from_environment();
    /// ```
    pub fn from_environment() -> Result<Self, ExecutionTargetError> {
        check_host(
            SandboxConfig::from_environment(),
            ArtifactPins::bundled(),
            &probe_kvm_device(Path::new(KVM_DEVICE_PATH)),
        )
        .map(Self::from_checked)
        .map_err(unavailable)
    }

    /// Builds the real target from a checked configuration and images, with fixture snapshots.
    fn from_checked(checked: (SandboxConfig, ImageCatalog)) -> Self {
        let (config, images) = checked;
        Self::new(
            FirecrackerSettings::from_config(&config, images),
            Arc::new(CommandLauncher),
            Arc::new(SystemIdSource),
            ActionAllowlist::standard(),
        )
        .with_fixture_snapshots()
    }

    /// Replaces the profile resolver with one fixed set of limits (short timeouts in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_limits(mut self, limits: SandboxLimits) -> Self {
        self.guests
            .backend_mut()
            .set_limits_resolver(Arc::new(move |_| limits.clone()));
        self
    }

    /// Ends the session of a running instance, pauses it and stores a full snapshot.
    ///
    /// The snapshot id is the hash of the VM state file. The instance stays paused: destroy it
    /// afterwards. Restore from the snapshot by creating an instance whose spec names the id.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::AdapterFailure`] or a timeout when the snapshot cannot be
    /// taken or stored.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_core::ports::target_lifecycle::{Running, TargetHandle};
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    ///
    /// # fn take(target: &FirecrackerTarget, running: &TargetHandle<Running>) -> Result<(), Box<dyn std::error::Error>> {
    /// let snapshot_id = target.create_snapshot(running)?;
    /// println!("{snapshot_id}");
    /// # Ok(())
    /// # }
    /// ```
    pub fn create_snapshot(
        &self,
        target: &TargetHandle<Running>,
    ) -> Result<ContentHash, ExecutionTargetError> {
        self.guests
            .with_instance(target.instance_id(), |instance| {
                instance.expect_stage(LifecycleStage::Running)?;
                let Some(session) = instance.take_session() else {
                    return Err(StepError::Failed(STOPPED_MESSAGE.to_owned()).into_running());
                };
                session.end();
                instance
                    .machine()
                    .snapshot()
                    .map_err(StepError::into_running)
            })
            .and_then(|outcome| outcome)
    }

    /// Reports where the VMM, its jail and its cgroup are.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::UnknownInstance`] for an instance that does not exist.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_core::primitives::ids::TargetInstanceId;
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    ///
    /// # fn look(target: &FirecrackerTarget, id: &TargetInstanceId) -> Result<(), Box<dyn std::error::Error>> {
    /// let diagnostics = target.instance_diagnostics(id)?;
    /// println!("{}", diagnostics.cgroup_dir.display());
    /// # Ok(())
    /// # }
    /// ```
    pub fn instance_diagnostics(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<InstanceDiagnostics, ExecutionTargetError> {
        self.guests
            .with_instance(*instance_id, |instance| instance.machine().diagnostics())
    }

    /// Asks Firecracker for the configuration it runs (`GET /vm/config`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::UnknownInstance`] or an
    /// [`ExecutionTargetError::AdapterFailure`] when the API cannot be reached or answers badly.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_core::primitives::ids::TargetInstanceId;
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    ///
    /// # fn look(target: &FirecrackerTarget, id: &TargetInstanceId) -> Result<(), Box<dyn std::error::Error>> {
    /// let config = target.vm_config(id)?;
    /// assert!(config["network-interfaces"].as_array().is_none_or(Vec::is_empty));
    /// # Ok(())
    /// # }
    /// ```
    pub fn vm_config(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<serde_json::Value, ExecutionTargetError> {
        self.guests
            .with_instance(*instance_id, |instance| {
                instance
                    .machine()
                    .vm_config()
                    .map_err(StepError::into_running)
            })
            .and_then(|outcome| outcome)
    }
}

impl ExecutionTargetPort for FirecrackerTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        self.guests.supported_os_families()
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        let Some(snapshots) = self.fixture_snapshots_for(spec) else {
            return self.guests.create(spec);
        };
        let snapshot = snapshots
            .snapshot_for(&spec.target_id, || self.take_fixture_snapshot(spec))
            .map_err(|error| ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Created,
                message: format!(
                    "the snapshot of fixture target {} could not be taken: {error}",
                    spec.target_id.as_str()
                ),
            })?;
        self.guests.create(&TargetSpec {
            snapshot: Some(snapshot),
            ..spec.clone()
        })
    }

    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
        self.guests.boot(target)
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        self.guests.start(target)
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        self.guests.execute(target, request)
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        self.guests.collect(target)
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        self.guests.destroy(instance_id)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs, path::Path, sync::Arc, time::Duration};

    use luigi_core::{
        execution::guest_routing::{GuestImage, LimitsProfile},
        ports::{
            execution_target::{ActionExit, ActionRequest, DestroyOutcome, ExecutionTargetError},
            os_family::OsFamily,
            target_lifecycle::{LifecycleStage, TargetHandle},
        },
        primitives::ids::{SandboxProfileName, TargetId},
        results::evidence::EvidenceKind,
        scenarios::actions::{ActionAllowlist, ActionName},
    };
    use luigi_guest_agent::probes::isolation_check::{IsolationCheck, isolation_request};
    use luigi_test_support::{
        contracts::execution_target::verify_execution_target_contract,
        fakes::hybrid_vsock_agent::FakeAgentBehaviour, sequential_id_source::SequentialIdSource,
    };

    use super::*;
    use crate::{
        firecracker::{
            limits::cgroup_settings,
            testing::{
                FakeVmmLauncher, LaunchMode, VMM_PID, breached_dispatcher, slow_dispatcher,
                test_manifest, test_settings,
            },
        },
        guest_session::model_brokers::RefusingBrokers,
    };

    /// Holds the target before the launcher and the directory so the target reaps first.
    struct Fixture {
        target: FirecrackerTarget,
        launcher: Arc<FakeVmmLauncher>,
        directory: tempfile::TempDir,
    }

    fn port_of(launcher: &Arc<FakeVmmLauncher>) -> Arc<dyn VmmLauncher> {
        let port: Arc<dyn VmmLauncher> = launcher.clone();
        port
    }

    fn default_limits() -> SandboxLimits {
        LimitsProfile::Default.limits()
    }

    fn profile(name: &str) -> SandboxProfileName {
        SandboxProfileName::new(name).unwrap()
    }

    fn build(directory: tempfile::TempDir, launcher: Arc<FakeVmmLauncher>) -> Fixture {
        let target = FirecrackerTarget::new(
            test_settings(directory.path()),
            port_of(&launcher),
            Arc::new(SequentialIdSource::new(1)),
            ActionAllowlist::standard(),
        );
        Fixture {
            target,
            launcher,
            directory,
        }
    }

    fn fixture() -> Fixture {
        build(
            tempfile::tempdir().unwrap(),
            Arc::new(FakeVmmLauncher::new()),
        )
    }

    fn fixture_with_limits(adjust: impl FnOnce(&mut SandboxLimits)) -> Fixture {
        let mut limits = default_limits();
        adjust(&mut limits);
        let Fixture {
            target,
            launcher,
            directory,
        } = fixture();
        Fixture {
            target: target.with_limits(limits),
            launcher,
            directory,
        }
    }

    fn jail_id_of(counter: u64) -> String {
        ulid::Ulid::from_parts(1, u128::from(counter)).to_string()
    }

    fn spec(profile_name: &str, snapshot: Option<ContentHash>) -> TargetSpec {
        TargetSpec {
            target_id: TargetId::new("demo").unwrap(),
            os_family: OsFamily::Linux,
            sandbox_profile: profile(profile_name),
            snapshot,
        }
    }

    fn probe(check: IsolationCheck) -> ActionRequest {
        let hold = (check == IsolationCheck::Hold).then_some(Duration::from_millis(5));
        isolation_request(check, hold).unwrap()
    }

    fn shell_request() -> ActionRequest {
        ActionRequest {
            action: ActionName::new("run_shell_command").unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        }
    }

    fn booted(sandbox: &Fixture) -> TargetHandle<Booted> {
        let created = sandbox.target.create(&spec("default", None)).unwrap();
        sandbox.target.boot(created).unwrap()
    }

    fn running(sandbox: &Fixture) -> TargetHandle<Running> {
        sandbox.target.start(booted(sandbox)).unwrap()
    }

    fn forged(instance_id: TargetInstanceId) -> TargetHandle<Created> {
        TargetHandle::new(instance_id, TargetId::new("demo").unwrap(), OsFamily::Linux)
    }

    fn unknown_id() -> TargetInstanceId {
        TargetInstanceId::from_ulid(ulid::Ulid::from_parts(9, 9))
    }

    fn paths_of(launcher: &FakeVmmLauncher, jail_id: &str) -> Vec<String> {
        launcher
            .requests()
            .into_iter()
            .filter(|(jail, _)| jail == jail_id)
            .map(|(_, request)| format!("{} {}", request.method, request.path))
            .collect()
    }

    fn work_dir(sandbox: &Fixture, jail_id: &str) -> PathBuf {
        sandbox.directory.path().join("work").join(jail_id)
    }

    fn assert_adapter_failure(
        error: &ExecutionTargetError,
        expected_operation: LifecycleStage,
        expected_text: &str,
    ) {
        assert!(
            matches!(
                error,
                ExecutionTargetError::AdapterFailure { operation, message }
                    if *operation == expected_operation && message.contains(expected_text)
            ),
            "unexpected error: {error:?}"
        );
    }

    fn destroyed(outcome: &DestroyOutcome) -> bool {
        matches!(outcome, DestroyOutcome::Destroyed(_))
    }

    // --- contract and safety -------------------------------------------------------------

    #[test]
    fn contract_suite_with_fake_launcher_passes() {
        let sandbox = fixture();

        let result = verify_execution_target_contract(
            &sandbox.target,
            &spec("default", None),
            &probe(IsolationCheck::NetworkInterfaces),
            &shell_request(),
        );

        assert_eq!(result, Ok(()));
        assert_eq!(sandbox.launcher.live_count(), 0);
    }

    #[test]
    fn supported_os_families_is_linux_only_and_windows_is_rejected() {
        let sandbox = fixture();
        let mut windows = spec("default", None);
        windows.os_family = OsFamily::Windows;

        let error = sandbox.target.create(&windows).unwrap_err();

        assert_eq!(sandbox.target.supported_os_families(), &[OsFamily::Linux]);
        assert_eq!(
            error,
            ExecutionTargetError::OsFamilyUnsupported {
                requested: OsFamily::Windows
            }
        );
    }

    #[test]
    fn boot_requests_never_mention_network_or_mmds_and_mount_the_drive_read_only() {
        let sandbox = fixture();
        let handle = running(&sandbox);
        let jail_id = handle.instance_id().to_string();

        let paths = paths_of(&sandbox.launcher, &jail_id);

        assert_eq!(
            paths,
            [
                "PUT /machine-config",
                "PUT /boot-source",
                "PUT /drives/rootfs",
                "PUT /vsock",
                "PUT /actions"
            ]
        );
        for (_, request) in sandbox.launcher.requests() {
            assert!(!request.path.contains("network"), "{}", request.path);
            assert!(!request.path.contains("mmds"), "{}", request.path);
        }
        let drive = sandbox
            .launcher
            .requests()
            .into_iter()
            .find(|(_, request)| request.path == "/drives/rootfs")
            .and_then(|(_, request)| request.body)
            .unwrap();
        assert_eq!(drive["is_read_only"], true);
    }

    #[test]
    fn jailer_command_uses_a_non_root_identity_and_the_profile_cgroup_limits() {
        let sandbox = fixture();
        let handle = running(&sandbox);

        let command = sandbox.launcher.launched_commands().remove(0);
        let arguments: Vec<String> = command
            .arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();

        assert_eq!(command.program, PathBuf::from("/usr/bin/sudo"));
        assert_eq!(&arguments[..2], ["-n", "--"]);
        let value_after = |flag: &str| {
            let position = arguments
                .iter()
                .position(|argument| argument == flag)
                .unwrap();
            arguments[position + 1].clone()
        };
        assert_eq!(value_after("--uid"), "1000");
        assert_eq!(value_after("--gid"), "1000");
        assert_eq!(value_after("--id"), handle.instance_id().to_string());
        for setting in cgroup_settings(&default_limits()).unwrap() {
            let position = arguments.iter().position(|argument| *argument == setting);
            assert!(position.is_some(), "missing cgroup setting {setting}");
        }
    }

    #[test]
    fn execute_with_isolated_guest_passes_every_check() {
        let sandbox = fixture();
        let handle = running(&sandbox);

        for check in IsolationCheck::ALL {
            let report = sandbox.target.execute(&handle, &probe(check)).unwrap();
            assert_eq!(report.exit, ActionExit::Succeeded, "check {check:?}");
            assert_eq!(report.outputs.len(), 1);
            assert_eq!(report.outputs[0].kind(), EvidenceKind::Event);
        }
    }

    #[test]
    fn execute_with_a_breach_in_one_check_fails_that_check_with_code_one() {
        for check in [
            IsolationCheck::EgressTcp,
            IsolationCheck::NetworkInterfaces,
            IsolationCheck::HostFilesystem,
            IsolationCheck::VsockPeers,
        ] {
            let sandbox = fixture();
            sandbox.launcher.set_dispatcher(breached_dispatcher(check));
            let handle = running(&sandbox);

            let report = sandbox.target.execute(&handle, &probe(check)).unwrap();

            assert_eq!(
                report.exit,
                ActionExit::Failed { code: 1 },
                "check {check:?}"
            );
        }
    }

    #[test]
    fn execute_with_wired_model_brokers_still_runs_probe_actions() {
        let Fixture {
            target,
            launcher,
            directory,
        } = fixture();
        let sandbox = Fixture {
            target: target.with_model_brokers(Arc::new(RefusingBrokers)),
            launcher,
            directory,
        };
        let handle = running(&sandbox);

        let report = sandbox
            .target
            .execute(&handle, &probe(IsolationCheck::NetworkInterfaces))
            .unwrap();

        assert_eq!(report.exit, ActionExit::Succeeded);
    }

    #[test]
    fn execute_with_unlisted_action_is_rejected_before_reaching_the_guest() {
        let sandbox = fixture();
        let handle = running(&sandbox);

        let error = sandbox
            .target
            .execute(&handle, &shell_request())
            .unwrap_err();

        assert!(matches!(
            error,
            ExecutionTargetError::ActionNotAllowlisted { .. }
        ));
    }

    // --- create --------------------------------------------------------------------------

    #[test]
    fn create_with_unknown_profile_returns_adapter_failure() {
        let sandbox = fixture();

        let error = sandbox.target.create(&spec("huge", None)).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "huge");
    }

    #[test]
    fn create_builds_only_the_work_dir_and_never_touches_the_jail_tree() {
        let sandbox = fixture();

        let created = sandbox.target.create(&spec("default", None)).unwrap();

        let jail_id = created.instance_id().to_string();
        assert!(work_dir(&sandbox, &jail_id).is_dir());
        assert!(!sandbox.directory.path().join("jail").exists());
        assert_eq!(sandbox.launcher.launched_commands().len(), 0);
    }

    #[test]
    fn boot_places_the_kernel_and_root_file_system_in_the_jailer_made_tree() {
        let sandbox = fixture();
        let created = sandbox.target.create(&spec("default", None)).unwrap();
        let jail_id = created.instance_id().to_string();

        let _booted = sandbox.target.boot(created).unwrap();

        let root = sandbox
            .directory
            .path()
            .join("jail/firecracker")
            .join(&jail_id)
            .join("root");
        assert_eq!(std::fs::read(root.join("vmlinux")).unwrap(), b"kernel");
        assert_eq!(std::fs::read(root.join("rootfs.ext4")).unwrap(), b"rootfs");
    }

    // --- routing, images and the data drive (ADR-0068 e) ----------------------------------

    fn routed_spec(target: &str, profile_name: &str) -> TargetSpec {
        TargetSpec {
            target_id: TargetId::new(target).unwrap(),
            ..spec(profile_name, None)
        }
    }

    fn request_body(sandbox: &Fixture, jail_id: &str, path: &str) -> serde_json::Value {
        sandbox
            .launcher
            .requests()
            .into_iter()
            .find(|(jail, request)| jail == jail_id && request.path == path)
            .and_then(|(_, request)| request.body)
            .unwrap()
    }

    fn launched_arguments(sandbox: &Fixture) -> Vec<String> {
        sandbox
            .launcher
            .launched_commands()
            .remove(0)
            .arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn create_of_a_fixture_target_boots_the_ai_guest_with_the_ai_fixture_limits() {
        let sandbox = fixture();
        let created = sandbox
            .target
            .create(&routed_spec("fixture-chatbot", "fixture-chatbot"))
            .unwrap();
        let jail_id = created.instance_id().to_string();

        let _running = sandbox
            .target
            .start(sandbox.target.boot(created).unwrap())
            .unwrap();

        let boot = request_body(&sandbox, &jail_id, "/boot-source");
        assert!(
            boot["boot_args"]
                .as_str()
                .unwrap()
                .ends_with("-- init --role ai-fixture --fixture fixture-chatbot")
        );
        let machine = request_body(&sandbox, &jail_id, "/machine-config");
        assert_eq!(machine["mem_size_mib"], 256);
        assert!(launched_arguments(&sandbox).contains(&"memory.max=335544320".to_owned()));
        let root = sandbox
            .directory
            .path()
            .join("jail/firecracker")
            .join(&jail_id)
            .join("root");
        assert!(!root.join("data.ext4").exists());
    }

    #[test]
    fn create_of_the_model_server_attaches_the_weights_read_only_and_gets_four_vcpus() {
        let sandbox = fixture();
        let created = sandbox
            .target
            .create(&routed_spec("model-server", "default"))
            .unwrap();
        let jail_id = created.instance_id().to_string();

        let _booted = sandbox.target.boot(created).unwrap();

        assert_eq!(
            paths_of(&sandbox.launcher, &jail_id),
            [
                "PUT /machine-config",
                "PUT /boot-source",
                "PUT /drives/rootfs",
                "PUT /drives/data",
                "PUT /vsock",
                "PUT /actions"
            ]
        );
        let drive = request_body(&sandbox, &jail_id, "/drives/data");
        assert_eq!(drive["is_read_only"], true);
        assert_eq!(drive["is_root_device"], false);
        let machine = request_body(&sandbox, &jail_id, "/machine-config");
        assert_eq!(machine["vcpu_count"], 4);
        assert!(launched_arguments(&sandbox).contains(&"cpu.max=400000 100000".to_owned()));
        let root = sandbox
            .directory
            .path()
            .join("jail/firecracker")
            .join(&jail_id)
            .join("root");
        assert_eq!(std::fs::read(root.join("data.ext4")).unwrap(), b"weights");
    }

    #[test]
    fn create_of_a_probe_target_naming_a_route_only_profile_is_refused() {
        let sandbox = fixture();

        let error = sandbox
            .target
            .create(&routed_spec("demo", "model-server"))
            .unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "only AI fixture and model");
        assert_eq!(sandbox.launcher.launched_commands().len(), 0);
    }

    #[test]
    fn create_when_the_routed_image_is_not_in_the_catalog_fails_with_a_build_hint() {
        let directory = tempfile::tempdir().unwrap();
        let mut settings = test_settings(directory.path());
        settings.images = settings.images.clone().with_entry(
            GuestImage::AiGuest,
            Err(crate::images::manifest::ImageError::NotInCatalog { image: "ai-guest" }),
        );
        let target = FirecrackerTarget::new(
            settings,
            Arc::new(FakeVmmLauncher::new()),
            Arc::new(SequentialIdSource::new(1)),
            ActionAllowlist::standard(),
        );

        let error = target
            .create(&routed_spec("fixture-rag.local", "fixture-rag"))
            .unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "build-guest-image.py");
    }

    #[test]
    fn create_when_the_data_drive_is_missing_fails_and_names_it() {
        let sandbox = fixture();
        std::fs::remove_file(sandbox.directory.path().join("model-images/weights.ext4")).unwrap();

        let error = sandbox
            .target
            .create(&routed_spec("model-server", "default"))
            .unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "read the data drive");
    }

    #[test]
    fn boot_when_the_data_drive_cannot_be_placed_fails_and_cleans_up() {
        let sandbox = fixture();
        let created = sandbox
            .target
            .create(&routed_spec("model-server", "default"))
            .unwrap();
        std::fs::remove_file(sandbox.directory.path().join("model-images/weights.ext4")).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "place the data drive");
        assert_eq!(sandbox.launcher.live_count(), 0);
    }

    #[test]
    fn create_when_the_work_directory_is_blocked_fails_and_leaves_no_jail() {
        let sandbox = fixture();
        std::fs::write(sandbox.directory.path().join("work"), b"x").unwrap();

        let error = sandbox.target.create(&spec("default", None)).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "working directory");
        let jail = sandbox
            .directory
            .path()
            .join("jail/firecracker")
            .join(jail_id_of(0));
        assert!(!jail.exists());
    }

    #[test]
    fn create_when_the_kernel_is_missing_fails_with_a_message_naming_the_kernel() {
        let sandbox = fixture();
        std::fs::remove_file(sandbox.directory.path().join("images/vmlinux")).unwrap();

        let error = sandbox.target.create(&spec("default", None)).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "kernel");
    }

    #[test]
    fn create_when_the_root_file_system_is_missing_fails_with_a_message_naming_it() {
        let sandbox = fixture();
        std::fs::remove_file(sandbox.directory.path().join("images/rootfs.ext4")).unwrap();

        let error = sandbox.target.create(&spec("default", None)).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "root file system");
    }

    #[test]
    fn create_with_unregistered_snapshot_fails_and_cleans_up() {
        let sandbox = fixture();
        let unknown = ContentHash::of_bytes(b"not a snapshot");

        let error = sandbox
            .target
            .create(&spec("default", Some(unknown)))
            .unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "not registered");
        assert!(!work_dir(&sandbox, &jail_id_of(0)).exists());
    }

    #[test]
    fn boot_when_the_snapshot_cannot_be_linked_into_the_jail_fails() {
        let sandbox = fixture();
        let source = sandbox.directory.path().join("incoming");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("vmstate"), b"state").unwrap();
        std::fs::write(source.join("memory"), b"memory").unwrap();
        let id = sandbox
            .target
            .backend()
            .snapshots()
            .register(&source.join("vmstate"), &source.join("memory"))
            .unwrap();
        let root = sandbox
            .directory
            .path()
            .join("jail/firecracker")
            .join(jail_id_of(0))
            .join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("snapshot"), b"x").unwrap();

        let created = sandbox.target.create(&spec("default", Some(id))).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "snapshot");
    }

    #[test]
    fn boot_when_the_kernel_vanishes_after_create_fails_and_cleans_up() {
        let sandbox = fixture();
        let created = sandbox.target.create(&spec("default", None)).unwrap();
        let jail_id = created.instance_id().to_string();
        std::fs::remove_file(sandbox.directory.path().join("images/vmlinux")).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "place the kernel in");
        assert!(!work_dir(&sandbox, &jail_id).exists());
        assert_eq!(sandbox.launcher.live_count(), 0);
    }

    #[test]
    fn boot_when_the_root_file_system_vanishes_after_create_fails_and_cleans_up() {
        let sandbox = fixture();
        let created = sandbox.target.create(&spec("default", None)).unwrap();
        let jail_id = created.instance_id().to_string();
        std::fs::remove_file(sandbox.directory.path().join("images/rootfs.ext4")).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(
            &error,
            LifecycleStage::Booted,
            "place the root file system in",
        );
        assert!(!work_dir(&sandbox, &jail_id).exists());
        assert_eq!(sandbox.launcher.live_count(), 0);
    }

    #[test]
    fn boot_when_the_snapshot_vanishes_after_create_fails_and_cleans_up() {
        let sandbox = fixture();
        let source = sandbox.directory.path().join("incoming");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("vmstate"), b"state").unwrap();
        std::fs::write(source.join("memory"), b"memory").unwrap();
        let id = sandbox
            .target
            .backend()
            .snapshots()
            .register(&source.join("vmstate"), &source.join("memory"))
            .unwrap();
        let created = sandbox.target.create(&spec("default", Some(id))).unwrap();
        let jail_id = created.instance_id().to_string();
        std::fs::remove_dir_all(sandbox.directory.path().join("snapshots")).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "not registered");
        assert!(!work_dir(&sandbox, &jail_id).exists());
        assert_eq!(sandbox.launcher.live_count(), 0);
    }

    #[test]
    fn create_when_socket_path_would_be_too_long_fails_before_touching_the_disk() {
        let directory = tempfile::tempdir().unwrap();
        let long_base = directory.path().join("x".repeat(90));
        let target = FirecrackerTarget::new(
            test_settings(&long_base),
            Arc::new(FakeVmmLauncher::new()),
            Arc::new(SequentialIdSource::new(1)),
            ActionAllowlist::standard(),
        );

        let error = target.create(&spec("default", None)).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Created, "107");
        assert!(!long_base.join("work").exists());
    }

    // --- boot ----------------------------------------------------------------------------

    #[test]
    fn boot_when_launch_fails_returns_adapter_failure_without_privileged_cleanup() {
        let sandbox = fixture();
        sandbox.launcher.set_mode(LaunchMode::SpawnFails);
        let created = sandbox.target.create(&spec("default", None)).unwrap();
        let instance_id = created.instance_id();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "could not start");
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 0);
        assert!(!work_dir(&sandbox, &instance_id.to_string()).exists());
        assert_eq!(
            sandbox.target.destroy(&instance_id).unwrap(),
            DestroyOutcome::AlreadyGone
        );
    }

    #[test]
    fn boot_with_root_identity_is_refused_before_anything_is_launched() {
        let directory = tempfile::tempdir().unwrap();
        let mut settings = test_settings(directory.path());
        settings.jailer.uid = 0;
        let launcher = Arc::new(FakeVmmLauncher::new());
        let target = FirecrackerTarget::new(
            settings,
            port_of(&launcher),
            Arc::new(SequentialIdSource::new(1)),
            ActionAllowlist::standard(),
        );
        let created = target.create(&spec("default", None)).unwrap();

        let error = target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "root");
        assert_eq!(launcher.launched_commands().len(), 0);
    }

    #[test]
    fn boot_when_the_vmm_exits_before_its_api_is_ready_fails_and_reaps() {
        let sandbox = fixture();
        sandbox.launcher.set_mode(LaunchMode::ExitsEarly);
        let created = sandbox.target.create(&spec("default", None)).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "exited");
        assert_eq!(sandbox.launcher.kill_count(), 1);
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 2);
    }

    #[test]
    fn boot_when_the_launcher_is_done_but_the_vmm_lives_waits_for_the_api() {
        let sandbox = fixture();
        sandbox.launcher.set_mode(LaunchMode::ApiOpensLate);
        let created = sandbox.target.create(&spec("default", None)).unwrap();

        let booted = sandbox.target.boot(created);

        assert!(booted.is_ok(), "{:?}", booted.err());
        assert_eq!(sandbox.launcher.kill_count(), 0);
    }

    #[test]
    fn boot_when_the_api_never_opens_times_out_and_reaps() {
        let sandbox =
            fixture_with_limits(|limits| limits.cold_boot_timeout = Duration::from_millis(120));
        sandbox.launcher.set_mode(LaunchMode::NoApi);
        let created = sandbox.target.create(&spec("default", None)).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_eq!(
            error,
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Booted
            }
        );
        assert_eq!(sandbox.launcher.kill_count(), 1);
    }

    #[test]
    fn boot_when_an_api_request_fails_kills_cleans_up_and_forgets_the_instance() {
        let sandbox = fixture();
        sandbox.launcher.fail_api_path("/drives", 400);
        let created = sandbox.target.create(&spec("default", None)).unwrap();
        let instance_id = created.instance_id();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Booted, "/drives");
        assert_eq!(sandbox.launcher.kill_count(), 1);
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 2);
        assert_eq!(sandbox.launcher.live_count(), 0);
        assert!(!work_dir(&sandbox, &instance_id.to_string()).exists());
        assert_eq!(
            sandbox.target.destroy(&instance_id).unwrap(),
            DestroyOutcome::AlreadyGone
        );
    }

    #[test]
    fn boot_when_the_api_answers_too_slowly_times_out_and_reaps() {
        let sandbox =
            fixture_with_limits(|limits| limits.cold_boot_timeout = Duration::from_millis(150));
        sandbox
            .launcher
            .delay_api_path("/actions", Duration::from_millis(700));
        let created = sandbox.target.create(&spec("default", None)).unwrap();

        let error = sandbox.target.boot(created).unwrap_err();

        assert_eq!(
            error,
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Booted
            }
        );
        assert_eq!(sandbox.launcher.kill_count(), 1);
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 2);
    }

    // --- start ---------------------------------------------------------------------------

    #[test]
    fn start_when_the_agent_never_answers_the_connect_times_out_and_reaps() {
        let sandbox = fixture_with_limits(|limits| {
            limits.agent_connect_timeout = Duration::from_millis(200);
        });
        sandbox
            .launcher
            .set_agent_behaviour(FakeAgentBehaviour::IgnoreConnect);
        let booted_handle = booted(&sandbox);
        let instance_id = booted_handle.instance_id();

        let error = sandbox.target.start(booted_handle).unwrap_err();

        assert_eq!(
            error,
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Running
            }
        );
        assert_eq!(sandbox.launcher.kill_count(), 1);
        assert_eq!(
            sandbox.target.destroy(&instance_id).unwrap(),
            DestroyOutcome::AlreadyGone
        );
    }

    #[test]
    fn start_when_it_fails_with_kept_consoles_copies_the_console_tail_before_cleanup() {
        let mut sandbox = fixture_with_limits(|limits| {
            limits.agent_connect_timeout = Duration::from_millis(200);
        });
        let kept = sandbox.directory.path().join("kept");
        sandbox.target = sandbox.target.keep_failed_consoles_in(kept.clone());
        sandbox
            .launcher
            .set_agent_behaviour(FakeAgentBehaviour::IgnoreConnect);
        let booted_handle = booted(&sandbox);

        let _error = sandbox.target.start(booted_handle).unwrap_err();

        let files: Vec<PathBuf> = fs::read_dir(&kept)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        assert!(files[0].to_string_lossy().ends_with(".console.log"));
        assert_eq!(
            fs::read_to_string(&files[0]).unwrap(),
            crate::firecracker::testing::CONSOLE_TEXT
        );
    }

    #[test]
    fn start_when_it_fails_and_the_kept_console_folder_is_blocked_still_returns_the_error() {
        let mut sandbox = fixture_with_limits(|limits| {
            limits.agent_connect_timeout = Duration::from_millis(200);
        });
        let blocker = sandbox.directory.path().join("blocker");
        fs::write(&blocker, b"a file, not a folder").unwrap();
        sandbox.target = sandbox.target.keep_failed_consoles_in(blocker.join("kept"));
        sandbox
            .launcher
            .set_agent_behaviour(FakeAgentBehaviour::IgnoreConnect);
        let booted_handle = booted(&sandbox);

        let error = sandbox.target.start(booted_handle).unwrap_err();

        assert_eq!(
            error,
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Running
            }
        );
    }

    // --- execute -------------------------------------------------------------------------

    #[test]
    fn execute_when_a_hold_outlasts_the_action_timeout_times_out_and_kills_the_vm() {
        let sandbox =
            fixture_with_limits(|limits| limits.action_timeout = Duration::from_millis(150));
        sandbox.launcher.set_dispatcher(slow_dispatcher());
        let handle = running(&sandbox);
        let instance_id = handle.instance_id();

        let error = sandbox
            .target
            .execute(&handle, &probe(IsolationCheck::Hold))
            .unwrap_err();

        assert_eq!(
            error,
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Running
            }
        );
        assert_eq!(sandbox.launcher.kill_count(), 1);
        assert_eq!(sandbox.launcher.live_count(), 0);
        assert_eq!(
            sandbox
                .target
                .instance_diagnostics(&instance_id)
                .unwrap()
                .vmm_pid,
            None
        );
        let again = sandbox
            .target
            .execute(&handle, &probe(IsolationCheck::Hold))
            .unwrap_err();
        assert_adapter_failure(&again, LifecycleStage::Running, "stopped");
        assert!(sandbox.target.vm_config(&instance_id).is_err());
    }

    #[test]
    fn collect_after_a_timeout_still_returns_evidence_and_destroy_cleans_up() {
        let sandbox =
            fixture_with_limits(|limits| limits.action_timeout = Duration::from_millis(150));
        sandbox.launcher.set_dispatcher(slow_dispatcher());
        let handle = running(&sandbox);
        let instance_id = handle.instance_id();
        let _timed_out = sandbox
            .target
            .execute(&handle, &probe(IsolationCheck::Hold));

        let collected = sandbox.target.collect(handle).unwrap();

        assert_eq!(collected.outputs.len(), 2);
        let outcome = sandbox.target.destroy(&instance_id).unwrap();
        assert!(destroyed(&outcome));
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 2);
    }

    #[test]
    fn execute_when_the_attempt_budget_is_spent_times_out_and_kills_the_vm() {
        let sandbox = fixture_with_limits(|limits| limits.attempt_timeout = Duration::ZERO);
        let handle = running(&sandbox);

        let error = sandbox
            .target
            .execute(&handle, &probe(IsolationCheck::EgressTcp))
            .unwrap_err();

        assert_eq!(
            error,
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Running
            }
        );
        assert_eq!(sandbox.launcher.kill_count(), 1);
    }

    // --- collect and evidence --------------------------------------------------------------

    #[test]
    fn collect_returns_the_console_tail_and_a_summary_event() {
        let sandbox = fixture();
        let handle = running(&sandbox);
        let jail_id = handle.instance_id().to_string();

        let collected = sandbox.target.collect(handle).unwrap();

        assert_eq!(collected.outputs.len(), 2);
        assert_eq!(collected.outputs[0].kind(), EvidenceKind::Log);
        assert_eq!(
            collected.outputs[0].content(),
            crate::firecracker::testing::CONSOLE_TEXT.as_bytes()
        );
        assert_eq!(collected.outputs[1].kind(), EvidenceKind::Event);
        let event: serde_json::Value =
            serde_json::from_slice(collected.outputs[1].content()).unwrap();
        assert_eq!(event["jail_id"], jail_id.as_str());
        assert_eq!(event["profile"], "default");
        assert_eq!(event["link_mode"], "hard-linked");
        assert_eq!(event["limits"]["memory_mib"], 128);
        assert!(event["timings_ms"]["boot"].is_u64());
    }

    // --- destroy -------------------------------------------------------------------------

    #[test]
    fn destroy_of_a_created_instance_needs_no_privileged_cleanup_and_is_idempotent() {
        let sandbox = fixture();
        let created = sandbox.target.create(&spec("default", None)).unwrap();
        let instance_id = created.instance_id();

        let first = sandbox.target.destroy(&instance_id).unwrap();
        let second = sandbox.target.destroy(&instance_id).unwrap();

        assert!(destroyed(&first));
        assert_eq!(second, DestroyOutcome::AlreadyGone);
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 0);
        assert!(!work_dir(&sandbox, &instance_id.to_string()).exists());
    }

    #[test]
    fn destroy_of_a_booted_instance_kills_and_cleans_up_once() {
        let sandbox = fixture();
        let handle = booted(&sandbox);
        let instance_id = handle.instance_id();

        let first = sandbox.target.destroy(&instance_id).unwrap();
        let second = sandbox.target.destroy(&instance_id).unwrap();

        assert!(destroyed(&first));
        assert_eq!(second, DestroyOutcome::AlreadyGone);
        assert_eq!(sandbox.launcher.kill_count(), 1);
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 2);
    }

    #[test]
    fn destroy_of_running_and_collected_instances_returns_a_destroyed_handle() {
        let sandbox = fixture();
        let handle = running(&sandbox);
        let running_id = handle.instance_id();
        let collected = sandbox.target.collect(running(&sandbox)).unwrap();
        let collected_id = collected.handle.instance_id();

        let running_outcome = sandbox.target.destroy(&running_id).unwrap();
        let collected_outcome = sandbox.target.destroy(&collected_id).unwrap();

        assert!(matches!(
            &running_outcome,
            DestroyOutcome::Destroyed(handle)
                if handle.instance_id() == running_id && handle.stage() == LifecycleStage::Destroyed
        ));
        assert!(destroyed(&collected_outcome));
        assert_eq!(sandbox.launcher.kill_count(), 2);
        assert_eq!(sandbox.launcher.live_count(), 0);
    }

    #[test]
    fn destroy_when_cleanup_fails_reports_the_failure_once() {
        let sandbox = fixture();
        let handle = running(&sandbox);
        let instance_id = handle.instance_id();
        sandbox.launcher.set_cleanup_fails(true);

        let first = sandbox.target.destroy(&instance_id).unwrap_err();
        let second = sandbox.target.destroy(&instance_id);

        assert_adapter_failure(&first, LifecycleStage::Destroyed, "cleanup command failed");
        assert_eq!(second, Ok(DestroyOutcome::AlreadyGone));
    }

    #[test]
    fn destroy_when_the_kill_fails_still_runs_cleanup_and_reports_the_kill() {
        let sandbox = fixture();
        let handle = running(&sandbox);
        let instance_id = handle.instance_id();
        sandbox.launcher.set_kill_fails(true);

        let error = sandbox.target.destroy(&instance_id).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Destroyed, "could not stop the VMM");
        assert_eq!(sandbox.launcher.cleanup_commands().len(), 2);
        sandbox.launcher.set_kill_fails(false);
    }

    #[test]
    fn dropping_the_target_reaps_every_remaining_instance() {
        let Fixture {
            target,
            launcher,
            directory,
        } = fixture();
        let created = target.create(&spec("default", None)).unwrap();
        let created_dir = directory
            .path()
            .join("work")
            .join(created.instance_id().to_string());
        let live = target
            .start(
                target
                    .boot(target.create(&spec("default", None)).unwrap())
                    .unwrap(),
            )
            .unwrap();
        let live_dir = directory
            .path()
            .join("work")
            .join(live.instance_id().to_string());
        assert!(created_dir.is_dir() && live_dir.is_dir());

        drop(target);

        assert_eq!(launcher.kill_count(), 1);
        assert_eq!(launcher.cleanup_commands().len(), 2);
        assert!(!created_dir.exists());
        assert!(!live_dir.exists());
    }

    // --- snapshots -----------------------------------------------------------------------

    #[test]
    fn snapshot_round_trip_restores_the_next_instance_through_snapshot_load() {
        let sandbox = fixture();
        let source = running(&sandbox);
        let snapshot_id = sandbox.target.create_snapshot(&source).unwrap();
        sandbox.target.destroy(&source.instance_id()).unwrap();

        let created = sandbox
            .target
            .create(&spec("default", Some(snapshot_id)))
            .unwrap();
        let restored_id = created.instance_id();
        let restored = sandbox
            .target
            .start(sandbox.target.boot(created).unwrap())
            .unwrap();
        let report = sandbox
            .target
            .execute(&restored, &probe(IsolationCheck::NetworkInterfaces))
            .unwrap();

        assert_eq!(report.exit, ActionExit::Succeeded);
        assert_eq!(
            paths_of(&sandbox.launcher, &restored_id.to_string()),
            ["PUT /snapshot/load"]
        );
        let source_paths = paths_of(&sandbox.launcher, &source.instance_id().to_string());
        assert_eq!(
            &source_paths[source_paths.len() - 2..],
            ["PATCH /vm", "PUT /snapshot/create"]
        );
        let collected = sandbox.target.collect(restored).unwrap();
        assert_eq!(
            collected.outputs.len(),
            report.outputs.len() + 2,
            "the action's outputs, then the console tail and the summary event"
        );
        assert_eq!(collected.outputs[0], report.outputs[0]);
        let event: serde_json::Value =
            serde_json::from_slice(collected.outputs.last().unwrap().content()).unwrap();
        assert_eq!(event["link_mode"], "hard-linked");
    }

    fn with_fixture_snapshots(sandbox: Fixture) -> Fixture {
        Fixture {
            target: sandbox.target.with_fixture_snapshots(),
            ..sandbox
        }
    }

    fn snapshot_folders(sandbox: &Fixture) -> usize {
        std::fs::read_dir(sandbox.directory.path().join("snapshots")).map_or(0, Iterator::count)
    }

    #[test]
    fn create_with_fixture_snapshots_restores_every_fixture_instance_from_one_snapshot() {
        let sandbox = with_fixture_snapshots(fixture());
        let chatbot = routed_spec("fixture-chatbot", "fixture-chatbot");

        let instances: Vec<_> = (0..2)
            .map(|_| {
                let created = sandbox.target.create(&chatbot).unwrap();
                let instance_id = created.instance_id();
                let running = sandbox
                    .target
                    .start(sandbox.target.boot(created).unwrap())
                    .unwrap();
                (instance_id, running)
            })
            .collect();

        let launched = sandbox.launcher.launched_commands().len();
        assert_eq!(
            launched, 3,
            "one cold boot for the snapshot, then two restores"
        );
        for (instance_id, _running) in &instances {
            assert_eq!(
                paths_of(&sandbox.launcher, &instance_id.to_string()),
                ["PUT /snapshot/load"]
            );
        }
        assert_eq!(snapshot_folders(&sandbox), 1);
        let Fixture {
            target,
            launcher,
            directory,
        } = sandbox;
        drop(target);
        assert_eq!(launcher.live_count(), 0);
        assert_eq!(
            std::fs::read_dir(directory.path().join("snapshots"))
                .unwrap()
                .count(),
            0,
            "dropping the target removes the fixture snapshots"
        );
    }

    #[test]
    fn create_with_fixture_snapshots_cold_boots_probe_targets_and_keeps_a_named_snapshot() {
        let sandbox = with_fixture_snapshots(fixture());
        let source = running(&sandbox);
        let snapshot_id = sandbox.target.create_snapshot(&source).unwrap();
        sandbox.target.destroy(&source.instance_id()).unwrap();
        let named = TargetSpec {
            snapshot: Some(snapshot_id),
            ..routed_spec("fixture-rag", "fixture-rag")
        };

        let probe = sandbox.target.create(&spec("default", None)).unwrap();
        let restored = sandbox.target.create(&named).unwrap();
        let _booted = sandbox.target.boot(probe).unwrap();
        let restored_id = restored.instance_id();
        let _restored = sandbox.target.boot(restored).unwrap();

        assert_eq!(sandbox.launcher.launched_commands().len(), 3);
        assert_eq!(
            paths_of(&sandbox.launcher, &restored_id.to_string()),
            ["PUT /snapshot/load"]
        );
        assert_eq!(snapshot_folders(&sandbox), 1);
    }

    #[test]
    fn create_with_fixture_snapshots_when_the_snapshot_fails_names_the_target_and_reaps() {
        let sandbox = with_fixture_snapshots(fixture());
        sandbox.launcher.fail_api_path("/snapshot/create", 400);

        let error = sandbox
            .target
            .create(&routed_spec("fixture-chatbot", "fixture-chatbot"))
            .unwrap_err();

        assert_adapter_failure(
            &error,
            LifecycleStage::Created,
            "the snapshot of fixture target fixture-chatbot could not be taken",
        );
        assert_eq!(sandbox.launcher.live_count(), 0);
        assert_eq!(snapshot_folders(&sandbox), 0);
    }

    #[test]
    fn create_with_fixture_snapshots_when_the_ai_guest_is_missing_fails_before_any_launch() {
        let directory = tempfile::tempdir().unwrap();
        let mut settings = test_settings(directory.path());
        settings.images = settings.images.clone().with_entry(
            GuestImage::AiGuest,
            Err(crate::images::manifest::ImageError::NotInCatalog { image: "ai-guest" }),
        );
        let launcher = Arc::new(FakeVmmLauncher::new());
        let target = FirecrackerTarget::new(
            settings,
            port_of(&launcher),
            Arc::new(SequentialIdSource::new(1)),
            ActionAllowlist::standard(),
        )
        .with_fixture_snapshots();

        let error = target
            .create(&routed_spec("fixture-rag", "fixture-rag"))
            .unwrap_err();

        assert_adapter_failure(
            &error,
            LifecycleStage::Created,
            "fixture target fixture-rag",
        );
        assert_eq!(launcher.launched_commands().len(), 0);
    }

    #[test]
    fn create_snapshot_after_the_vm_was_stopped_returns_adapter_failure() {
        let sandbox = fixture_with_limits(|limits| limits.attempt_timeout = Duration::ZERO);
        let handle = running(&sandbox);
        let _timed_out = sandbox
            .target
            .execute(&handle, &probe(IsolationCheck::EgressTcp));

        let error = sandbox.target.create_snapshot(&handle).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Running, "stopped");
    }

    #[test]
    fn create_snapshot_when_the_snapshot_directory_is_blocked_fails() {
        let sandbox = fixture();
        let handle = running(&sandbox);
        let root = sandbox
            .target
            .instance_diagnostics(&handle.instance_id())
            .unwrap()
            .jail_root;
        std::fs::write(root.join("snapshot"), b"x").unwrap();

        let error = sandbox.target.create_snapshot(&handle).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Running, "create");
    }

    #[test]
    fn create_snapshot_when_firecracker_rejects_it_returns_adapter_failure() {
        let sandbox = fixture();
        sandbox.launcher.fail_api_path("/snapshot/create", 400);
        let handle = running(&sandbox);

        let error = sandbox.target.create_snapshot(&handle).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Running, "/snapshot/create");
    }

    #[test]
    fn create_snapshot_when_the_files_are_not_written_fails_to_register() {
        let sandbox = fixture();
        sandbox.launcher.set_write_snapshot_files(false);
        let handle = running(&sandbox);

        let error = sandbox.target.create_snapshot(&handle).unwrap_err();

        assert_adapter_failure(&error, LifecycleStage::Running, "snapshot");
    }

    // --- diagnostics, unknown instances and stage mismatches -------------------------------

    #[test]
    fn instance_diagnostics_for_a_running_instance_names_pid_jail_cgroup_and_socket() {
        let sandbox = fixture();
        let handle = running(&sandbox);
        let jail_id = handle.instance_id().to_string();

        let diagnostics = sandbox
            .target
            .instance_diagnostics(&handle.instance_id())
            .unwrap();

        assert_eq!(diagnostics.vmm_pid, Some(VMM_PID));
        assert_eq!(
            diagnostics.cgroup_dir,
            PathBuf::from("/sys/fs/cgroup/luigi").join(&jail_id)
        );
        assert!(diagnostics.jail_root.ends_with(format!("{jail_id}/root")));
        assert!(
            diagnostics
                .api_socket
                .ends_with("root/run/firecracker.socket")
        );
    }

    #[test]
    fn vm_config_for_a_running_instance_lists_no_network_interfaces() {
        let sandbox = fixture();
        let handle = running(&sandbox);

        let config = sandbox.target.vm_config(&handle.instance_id()).unwrap();

        assert_eq!(config["network-interfaces"], serde_json::json!([]));
    }

    #[test]
    fn operations_on_an_unknown_instance_return_unknown_instance() {
        let sandbox = fixture();
        let expected = ExecutionTargetError::UnknownInstance {
            instance_id: unknown_id(),
        };
        let created = forged(unknown_id());
        let running_handle = forged(unknown_id()).into_booted().into_running();

        assert_eq!(sandbox.target.boot(created).unwrap_err(), expected);
        assert_eq!(
            sandbox
                .target
                .start(forged(unknown_id()).into_booted())
                .unwrap_err(),
            expected
        );
        assert_eq!(
            sandbox
                .target
                .execute(&running_handle, &probe(IsolationCheck::EgressTcp))
                .unwrap_err(),
            expected
        );
        assert_eq!(
            sandbox.target.create_snapshot(&running_handle).unwrap_err(),
            expected
        );
        assert_eq!(
            sandbox
                .target
                .instance_diagnostics(&unknown_id())
                .unwrap_err(),
            expected
        );
        assert_eq!(
            sandbox.target.vm_config(&unknown_id()).unwrap_err(),
            expected
        );
        assert_eq!(
            sandbox.target.collect(running_handle).unwrap_err(),
            expected
        );
        assert_eq!(
            sandbox.target.destroy(&unknown_id()).unwrap(),
            DestroyOutcome::AlreadyGone
        );
    }

    #[test]
    fn operations_with_a_handle_at_the_wrong_stage_return_adapter_failure() {
        let sandbox = fixture();
        let running_handle = running(&sandbox);
        let running_id = running_handle.instance_id();
        let created_handle = sandbox.target.create(&spec("default", None)).unwrap();
        let created_id = created_handle.instance_id();

        let boot_error = sandbox.target.boot(forged(running_id)).unwrap_err();
        let start_error = sandbox
            .target
            .start(forged(created_id).into_booted())
            .unwrap_err();
        let execute_error = sandbox
            .target
            .execute(
                &forged(created_id).into_booted().into_running(),
                &probe(IsolationCheck::EgressTcp),
            )
            .unwrap_err();
        let collect_error = sandbox
            .target
            .collect(forged(created_id).into_booted().into_running())
            .unwrap_err();
        let snapshot_error = sandbox
            .target
            .create_snapshot(&forged(created_id).into_booted().into_running())
            .unwrap_err();

        assert_adapter_failure(&boot_error, LifecycleStage::Created, "running");
        assert_adapter_failure(&start_error, LifecycleStage::Booted, "created");
        assert_adapter_failure(&execute_error, LifecycleStage::Running, "created");
        assert_adapter_failure(&collect_error, LifecycleStage::Running, "created");
        assert_adapter_failure(&snapshot_error, LifecycleStage::Running, "created");
    }

    // --- parallelism -----------------------------------------------------------------------

    #[test]
    fn eight_instances_in_parallel_give_independent_results() {
        let sandbox = fixture();

        let outcomes: Vec<(String, ActionExit)> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8_usize)
                .map(|index| {
                    let target = &sandbox.target;
                    scope.spawn(move || {
                        let check = IsolationCheck::ALL[index % IsolationCheck::ALL.len()];
                        let handle = target
                            .start(
                                target
                                    .boot(target.create(&spec("default", None)).unwrap())
                                    .unwrap(),
                            )
                            .unwrap();
                        let report = target.execute(&handle, &probe(check)).unwrap();
                        let instance_id = handle.instance_id();
                        target.collect(handle).unwrap();
                        assert!(destroyed(&target.destroy(&instance_id).unwrap()));
                        (instance_id.to_string(), report.exit)
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect()
        });

        let mut ids: Vec<&String> = outcomes.iter().map(|(id, _)| id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 8);
        assert!(
            outcomes
                .iter()
                .all(|(_, exit)| *exit == ActionExit::Succeeded)
        );
        assert_eq!(sandbox.launcher.kill_count(), 8);
        assert_eq!(sandbox.launcher.live_count(), 0);
    }

    // --- host checks and construction --------------------------------------------------------

    fn valid_config(base: &Path) -> SandboxConfig {
        let _images = test_settings(base);
        let manifest = serde_json::to_string(&test_manifest()).unwrap();
        std::fs::write(base.join("images/guest-image.json"), manifest).unwrap();
        let root = base.to_string_lossy().into_owned();
        let images = base.join("images").to_string_lossy().into_owned();
        SandboxConfig::from_lookup(
            &|name| match name {
                "LUIGI_SANDBOX_ROOT" => Some(root.clone()),
                "LUIGI_GUEST_IMAGE_DIR" => Some(images.clone()),
                _ => None,
            },
            1000,
            1000,
        )
        .unwrap()
    }

    #[test]
    fn check_host_when_everything_is_in_place_returns_config_and_image() {
        let directory = tempfile::tempdir().unwrap();
        let config = valid_config(directory.path());

        let (checked_config, images) =
            check_host(Ok(config), ArtifactPins::bundled(), &KvmStatus::Available).unwrap();

        assert_eq!(checked_config.jail_uid, 1000);
        let probe = images.image(GuestImage::Probe).unwrap();
        assert!(probe.kernel_path.ends_with("images/vmlinux"));
        assert!(images.image(GuestImage::AiGuest).is_err());
    }

    #[test]
    fn check_host_reports_the_first_problem_as_a_short_message() {
        let directory = tempfile::tempdir().unwrap();
        let pins = || ArtifactPins::bundled();

        let config_error = check_host(
            Err(SandboxConfigError::RootIdentity),
            pins(),
            &KvmStatus::Available,
        );
        let pins_error = check_host(
            Ok(valid_config(directory.path())),
            Err(PinsError::UnsupportedSchema { found: 9 }),
            &KvmStatus::Available,
        );
        let image_error = check_host(
            SandboxConfig::from_lookup(&|_| None, 1000, 1000),
            pins(),
            &KvmStatus::Available,
        );
        let kvm_error = check_host(
            Ok(valid_config(directory.path())),
            pins(),
            &KvmStatus::Missing,
        );

        assert!(config_error.unwrap_err().contains("root"));
        assert!(pins_error.unwrap_err().contains('9'));
        assert!(image_error.unwrap_err().contains("guest image"));
        assert!(kvm_error.unwrap_err().contains("KVM"));
    }

    #[test]
    fn kvm_problem_explains_every_unusable_status() {
        assert_eq!(kvm_problem(&KvmStatus::Available), None);
        assert!(
            kvm_problem(&KvmStatus::Missing)
                .unwrap()
                .contains("/dev/kvm")
        );
        assert!(
            kvm_problem(&KvmStatus::PermissionDenied)
                .unwrap()
                .contains("kvm group")
        );
        let other = KvmStatus::NotAccessible {
            reason: "busy".to_owned(),
        };
        assert!(kvm_problem(&other).unwrap().contains("busy"));
    }

    #[test]
    fn from_environment_without_a_guest_image_is_unavailable() {
        let result = FirecrackerTarget::from_environment();

        assert!(matches!(
            result,
            Err(ExecutionTargetError::Unavailable { .. })
        ));
    }

    #[test]
    fn from_checked_builds_a_linux_target_over_the_real_launcher() {
        let directory = tempfile::tempdir().unwrap();
        let config = valid_config(directory.path());
        let images = test_settings(directory.path()).images;

        let target = FirecrackerTarget::from_checked((config, images));

        assert_eq!(target.supported_os_families(), &[OsFamily::Linux]);
        assert_eq!(
            target.backend().settings().jailer.jail_base,
            directory.path().join("jail")
        );
    }

    #[test]
    fn from_config_copies_the_host_configuration_into_the_jailer_settings() {
        let directory = tempfile::tempdir().unwrap();
        let config = valid_config(directory.path());
        let images = test_settings(directory.path()).images;

        let settings = FirecrackerSettings::from_config(&config, images.clone());

        assert_eq!(settings.jailer.uid, 1000);
        assert_eq!(settings.jailer.parent_cgroup, "luigi");
        assert_eq!(settings.jailer.jail_base, config.jail_base());
        assert_eq!(settings.sandbox_root, config.sandbox_root);
        assert_eq!(settings.images, images);
    }
}
