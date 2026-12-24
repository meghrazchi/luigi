//! `GvisorTarget`: the `ExecutionTargetPort` over rootless gVisor sandboxes (ADR-0070, ADR-0079).

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use luigi_core::{
    ports::{
        execution_target::{
            ActionReport, ActionRequest, CollectedTarget, DestroyOutcome, ExecutionTargetError,
            ExecutionTargetPort, TargetSpec,
        },
        os_family::OsFamily,
        target_lifecycle::{Booted, Created, Running, TargetHandle},
    },
    primitives::ids::{IdSourcePort, TargetInstanceId},
    scenarios::actions::ActionAllowlist,
};
use luigi_guest_agent::protocol::messages::PROTOCOL_VERSION;

use super::{
    launcher::{ContainerLauncher, RunscLauncher},
    machine::{GvisorBackend, GvisorSettings},
};
use crate::{
    guest_session::{guest_target::GuestTarget, model_brokers::ModelBrokerSource},
    host::{
        instance_ids::SystemIdSource,
        sandbox_config::{SandboxConfig, SandboxConfigError},
    },
    images::{
        catalog::{CatalogExpectations, ImageCatalog, ImageDirs},
        gvisor_pins::{GvisorPins, GvisorPinsError},
        pins::{ArtifactPins, PinsError},
    },
    preflight::{
        gvisor_checks::{RunscFacts, evaluate_runsc, probe_runsc},
        report::CheckStatus,
    },
};

/// Facts for tests and tools that look at a live sandbox from outside.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::gvisor::adapter::GvisorDiagnostics;
///
/// fn pid(diagnostics: &GvisorDiagnostics) -> Option<u32> {
///     diagnostics.runsc_pid
/// }
/// # let _ = pid;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GvisorDiagnostics {
    /// The process id of `runsc run`, once started.
    pub runsc_pid: Option<u32>,
    /// The container ID `runsc` knows the sandbox by.
    pub container_id: String,
    /// The sandbox's working folder (bundle, state and log).
    pub work_dir: PathBuf,
}

/// Removes the target's folder when the target is dropped, after its sandboxes were reaped.
struct WorkRoot(PathBuf);

impl Drop for WorkRoot {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

/// An `ExecutionTargetPort` that runs each instance in a rootless gVisor sandbox.
///
/// It is the shared [`GuestTarget`] over the [`GvisorBackend`]. Dropping it reaps every sandbox
/// that is still alive and then removes its folder. Every instance starts a fresh sandbox; there
/// are no snapshots. Guests refuse every model call unless [`Self::with_model_brokers`] wires
/// brokers in.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::{execution_target::ExecutionTargetPort, os_family::OsFamily};
/// use luigi_sandbox::gvisor::adapter::GvisorTarget;
///
/// // Without the pinned runsc or the images the target is unavailable, with a short reason.
/// if let Ok(target) = GvisorTarget::from_environment() {
///     assert_eq!(target.supported_os_families(), &[OsFamily::Linux]);
/// }
/// ```
pub struct GvisorTarget {
    // Declared first, so dropping the target reaps the sandboxes before the folder goes.
    guests: GuestTarget<GvisorBackend>,
    work_root: WorkRoot,
}

/// Why this host cannot run gVisor sandboxes, as a short message (ADR-0053).
const fn unavailable(reason: String) -> ExecutionTargetError {
    ExecutionTargetError::Unavailable { reason }
}

/// Checks everything a gVisor run needs from the host, in order: the configuration, the pins,
/// the pinned `runsc` (version and every file's hash) and the verified images. The first
/// problem is returned as a short message.
fn check_host(
    config: Result<SandboxConfig, SandboxConfigError>,
    pins: Result<ArtifactPins, PinsError>,
    gvisor_pins: Result<GvisorPins, GvisorPinsError>,
    runsc_facts: &dyn Fn(&Path, &GvisorPins) -> RunscFacts,
) -> Result<(SandboxConfig, ImageCatalog), String> {
    let config = config.map_err(|error| error.to_string())?;
    let pins = pins.map_err(|error| error.to_string())?;
    let gvisor_pins = gvisor_pins.map_err(|error| error.to_string())?;
    let runsc = evaluate_runsc(
        &runsc_facts(&config.runsc_binary, &gvisor_pins),
        &config.runsc_binary,
        &gvisor_pins.version_line,
        "linux",
    );
    if runsc.status != CheckStatus::Pass {
        return Err(runsc.summary);
    }
    let images = ImageCatalog::verify(
        &ImageDirs::from_config(&config),
        &CatalogExpectations::bundled(&pins, PROTOCOL_VERSION),
    )
    .map_err(|error| error.to_string())?;
    Ok((config, images))
}

impl GvisorTarget {
    /// Creates a target over an injected launcher and identifier source. `settings.work_root`
    /// belongs to the target: it is removed when the target is dropped.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_sandbox::{
    ///     gvisor::{adapter::GvisorTarget, launcher::RunscLauncher, machine::GvisorSettings},
    ///     host::instance_ids::SystemIdSource,
    /// };
    ///
    /// # fn build(settings: GvisorSettings) {
    /// let _target = GvisorTarget::new(
    ///     settings,
    ///     Arc::new(RunscLauncher),
    ///     Arc::new(SystemIdSource),
    ///     ActionAllowlist::standard(),
    /// );
    /// # }
    /// ```
    #[must_use]
    pub fn new(
        settings: GvisorSettings,
        launcher: Arc<dyn ContainerLauncher>,
        id_source: Arc<dyn IdSourcePort>,
        allowlist: ActionAllowlist,
    ) -> Self {
        let work_root = WorkRoot(settings.work_root.clone());
        Self {
            guests: GuestTarget::new(GvisorBackend::new(settings, launcher), id_source, allowlist),
            work_root,
        }
    }

    /// Creates a target from the process environment: the configuration, the pinned and
    /// verified `runsc` and the verified guest images. Its folder is a fresh
    /// `<sandbox root>/gvisor/<ULID>`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::Unavailable`] with a short reason when the host cannot run
    /// gVisor sandboxes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::gvisor::adapter::GvisorTarget;
    ///
    /// let _result = GvisorTarget::from_environment();
    /// ```
    pub fn from_environment() -> Result<Self, ExecutionTargetError> {
        let probe =
            |binary: &Path, pins: &GvisorPins| probe_runsc(binary, pins, std::env::consts::ARCH);
        check_host(
            SandboxConfig::from_environment(),
            ArtifactPins::bundled(),
            GvisorPins::bundled(),
            &probe,
        )
        .and_then(Self::from_checked)
        .map_err(unavailable)
    }

    /// Builds the real target from a checked configuration and images in a fresh folder named
    /// by a new ULID.
    fn from_checked(checked: (SandboxConfig, ImageCatalog)) -> Result<Self, String> {
        Self::from_checked_in(checked, &SystemIdSource.next_ulid().to_string())
    }

    /// Builds the real target from a checked configuration and images in the folder `name`.
    fn from_checked_in(checked: (SandboxConfig, ImageCatalog), name: &str) -> Result<Self, String> {
        let (config, images) = checked;
        let work_root = config.sandbox_root.join("gvisor").join(name);
        std::fs::create_dir_all(&work_root).map_err(|error| {
            format!(
                "the gVisor folder {} cannot be created: {error}",
                work_root.display()
            )
        })?;
        Ok(Self::new(
            GvisorSettings {
                runsc_binary: config.runsc_binary,
                work_root,
                images,
            },
            Arc::new(RunscLauncher),
            Arc::new(SystemIdSource),
            ActionAllowlist::standard(),
        ))
    }

    /// Gives every guest created from now on a model broker from `brokers` (ADR-0068 d).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use luigi_sandbox::{gvisor::adapter::GvisorTarget, guest_session::model_brokers::RefusingBrokers};
    ///
    /// # fn build() -> Result<(), Box<dyn std::error::Error>> {
    /// let _target = GvisorTarget::from_environment()?.with_model_brokers(Arc::new(RefusingBrokers));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_model_brokers(self, brokers: Arc<dyn ModelBrokerSource>) -> Self {
        Self {
            guests: self.guests.with_model_brokers(brokers),
            work_root: self.work_root,
        }
    }

    /// Keeps the log of every sandbox that fails to start: the newest 64 KiB are copied to
    /// `<directory>/<container id>.sandbox.log` before the sandbox is removed. The text comes
    /// from the guest and `runsc` and is untrusted (ADR-0029).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_sandbox::gvisor::adapter::GvisorTarget;
    ///
    /// # fn build() -> Result<(), Box<dyn std::error::Error>> {
    /// let _target = GvisorTarget::from_environment()?.keep_failed_logs_in("/srv/luigi/reports".into());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn keep_failed_logs_in(mut self, directory: PathBuf) -> Self {
        self.guests.backend_mut().keep_failed_logs_in(directory);
        self
    }

    /// The gVisor backend.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::gvisor::adapter::GvisorTarget;
    ///
    /// fn root(target: &GvisorTarget) -> &std::path::Path {
    ///     &target.backend().settings().work_root
    /// }
    /// # let _ = root;
    /// ```
    #[must_use]
    pub const fn backend(&self) -> &GvisorBackend {
        self.guests.backend()
    }

    /// Where a live sandbox is: its `runsc` process, container ID and folder.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::UnknownInstance`] when the instance does not exist.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_core::primitives::ids::TargetInstanceId;
    /// use luigi_sandbox::gvisor::adapter::GvisorTarget;
    ///
    /// # fn look(target: &GvisorTarget, id: &TargetInstanceId) -> Result<(), Box<dyn std::error::Error>> {
    /// let diagnostics = target.instance_diagnostics(id)?;
    /// assert!(diagnostics.work_dir.ends_with(&diagnostics.container_id));
    /// # Ok(())
    /// # }
    /// ```
    pub fn instance_diagnostics(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<GvisorDiagnostics, ExecutionTargetError> {
        self.guests.with_instance(*instance_id, |instance| {
            let machine = instance.machine();
            GvisorDiagnostics {
                runsc_pid: machine.runsc_pid(),
                container_id: machine.container_id().to_owned(),
                work_dir: machine.work_dir().to_path_buf(),
            }
        })
    }

    /// Replaces the profile resolver with one fixed set of limits (short timeouts in tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_limits(mut self, limits: crate::firecracker::limits::SandboxLimits) -> Self {
        self.guests
            .backend_mut()
            .set_limits_resolver(Arc::new(move |_| limits.clone()));
        self
    }
}

impl ExecutionTargetPort for GvisorTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        self.guests.supported_os_families()
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        self.guests.create(spec)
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
mod tests;
