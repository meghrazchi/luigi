//! The target a sandbox run drives, and how its backend is chosen (ADR-0068 f, ADR-0070 b).
//!
//! The use cases and the adapters never name a concrete target type: they hold a
//! [`RunTarget`]: the loopback fixtures, or any [`ExecutionTargetPort`] of an isolating backend.
//! [`select_backend`] reads `LUIGI_SANDBOX_BACKEND` and asks what the host offers: Firecracker
//! when the host preflight's `sandbox-runs` capability is ready (Linux with KVM, the pinned
//! `firecracker` and `jailer`, the verified probe and AI guest images and sudo), and gVisor
//! when its `gvisor-runs` capability is ready (Linux, the pinned rootless `runsc`, user
//! namespaces and the same images; ADR-0070, ADR-0079). So `auto` takes Firecracker, then
//! gVisor, then loopback, which every output labels "no VM isolation". A named backend that is
//! not available is refused, never replaced.

use std::{future::Future, pin::Pin, sync::Arc};

use luigi_ai_targets::loopback_target::LoopbackFixtureTarget;
use luigi_core::{
    execution::{
        mode::ExecutionMode,
        run_model::RunModel,
        sandbox_backend::{
            BackendProbes, BackendRequest, BackendSelectionError, SANDBOX_BACKEND_VARIABLE,
            SandboxBackend, select_sandbox_backend,
        },
    },
    ports::{
        evidence_sealer::EvidenceSealerPort,
        execution_target::{
            ActionReport, ActionRequest, CollectedTarget, DestroyOutcome, ExecutionTargetError,
            ExecutionTargetPort, TargetSpec,
        },
        os_family::OsFamily,
        target_lifecycle::{Booted, Created, Running, TargetHandle},
    },
    primitives::ids::{IdSourcePort, TargetInstanceId},
};
use luigi_sandbox::preflight::{
    capabilities::{firecracker_availability, gvisor_availability},
    host_probe::{SystemHostProbe, run_preflight},
};

use super::RunError;
use crate::setup::Environment;

/// The target of a sandbox run: the fixtures behind one backend.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use luigi_app::running::run_target::RunTarget;
/// use luigi_core::execution::sandbox_backend::SandboxBackend;
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_test_support::{
///     fakes::execution_target::InMemoryExecutionTarget, sequential_id_source::SequentialIdSource,
/// };
///
/// let fake = InMemoryExecutionTarget::new(
///     Arc::new(SequentialIdSource::new(1)),
///     ActionAllowlist::standard(),
/// );
/// let target = RunTarget::sandbox(SandboxBackend::Firecracker, Box::new(fake));
/// assert_eq!(target.backend(), SandboxBackend::Firecracker);
/// ```
pub enum RunTarget {
    /// The fixture apps and the mock LLM on host loopback, with no VM isolation.
    Loopback(Box<LoopbackFixtureTarget>),
    /// The fixtures inside an isolating backend's guests.
    Sandbox {
        /// The backend, as the run records and shows it.
        backend: SandboxBackend,
        /// The backend's execution target.
        target: Box<dyn ExecutionTargetPort>,
    },
}

impl RunTarget {
    /// A target that runs the fixtures through `target`, on `backend`.
    ///
    /// # Examples
    ///
    /// See [`RunTarget`].
    #[must_use]
    pub fn sandbox(backend: SandboxBackend, target: Box<dyn ExecutionTargetPort>) -> Self {
        Self::Sandbox { backend, target }
    }

    /// The backend the run records and shows.
    ///
    /// # Examples
    ///
    /// See [`RunTarget`].
    #[must_use]
    pub const fn backend(&self) -> SandboxBackend {
        match *self {
            Self::Loopback(_) => SandboxBackend::Loopback,
            Self::Sandbox { backend, .. } => backend,
        }
    }

    /// The execution target behind it.
    fn port(&self) -> &dyn ExecutionTargetPort {
        match self {
            Self::Loopback(target) => target.as_ref(),
            Self::Sandbox { target, .. } => target.as_ref(),
        }
    }

    /// Stops the target. The loopback fixtures listen on loopback only and end with the
    /// process anyway, so a failed stop is not reported; a backend's target ends when dropped.
    fn shut_down(self) {
        match self {
            Self::Loopback(target) => {
                target.shutdown().ok();
            }
            Self::Sandbox { .. } => {}
        }
    }
}

impl ExecutionTargetPort for RunTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        self.port().supported_os_families()
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        self.port().create(spec)
    }

    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
        self.port().boot(target)
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        self.port().start(target)
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        self.port().execute(target, request)
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        self.port().collect(target)
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        self.port().destroy(instance_id)
    }

    fn execution_mode(&self) -> ExecutionMode {
        self.port().execution_mode()
    }

    fn evidence_sealer(&self) -> Option<&dyn EvidenceSealerPort> {
        self.port().evidence_sealer()
    }
}

/// A started run target, or why it did not start.
pub type TargetStart = Pin<Box<dyn Future<Output = Result<RunTarget, RunError>> + Send>>;

/// What a run target runs on: the sandbox backend and the model behind the fixtures.
///
/// # Examples
///
/// ```
/// use luigi_app::running::run_target::TargetChoice;
/// use luigi_core::execution::{run_model::RunModel, sandbox_backend::SandboxBackend};
///
/// let choice = TargetChoice::mock(SandboxBackend::Loopback);
/// assert_eq!(choice.model, RunModel::Mock);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetChoice {
    /// The sandbox backend.
    pub backend: SandboxBackend,
    /// The model that answers the fixtures (ADR-0069 e).
    pub model: RunModel,
}

impl TargetChoice {
    /// `backend` with the mock model, as every resume and demo uses.
    ///
    /// # Examples
    ///
    /// See [`TargetChoice`].
    #[must_use]
    pub const fn mock(backend: SandboxBackend) -> Self {
        Self {
            backend,
            model: RunModel::Mock,
        }
    }
}

/// Starts the run target of a backend and model; tests pass one that fails or a fake-backed
/// one.
pub type TargetStarter = dyn Fn(TargetChoice, Arc<dyn IdSourcePort>) -> TargetStart + Sync;

/// What the host offers: Firecracker when `luigi doctor` finds sandbox runs ready, and gVisor
/// when it finds gVisor runs ready.
///
/// Those are the host preflight's `sandbox-runs` and `gvisor-runs` capabilities, from one
/// preflight; free space is measured in the current folder, as there.
///
/// # Examples
///
/// ```
/// use luigi_app::running::run_target::backend_probes;
///
/// let probes = backend_probes();
/// if cfg!(not(target_os = "linux")) {
///     assert!(!probes.firecracker.is_available());
///     assert!(!probes.gvisor.is_available());
/// }
/// ```
#[must_use]
pub fn backend_probes() -> BackendProbes {
    let data_directory = std::env::current_dir().unwrap_or_default();
    let report = run_preflight(&SystemHostProbe::new(data_directory));
    BackendProbes {
        firecracker: firecracker_availability(&report),
        gvisor: gvisor_availability(&report),
    }
}

/// Chooses the backend of a new run from `LUIGI_SANDBOX_BACKEND` and what the host offers
/// ([`backend_probes`]).
///
/// # Errors
///
/// [`RunError::Backend`] for an unknown value, or a named backend that is not available: it
/// is never replaced by another.
///
/// # Examples
///
/// ```
/// use luigi_app::running::run_target::select_backend;
/// use luigi_core::execution::sandbox_backend::SandboxBackend;
///
/// assert_eq!(select_backend(&|_| Some("loopback".to_owned()))?, SandboxBackend::Loopback);
/// if cfg!(not(target_os = "linux")) {
///     assert!(select_backend(&|_| Some("gvisor".to_owned())).is_err());
/// }
/// # Ok::<(), luigi_app::running::RunError>(())
/// ```
pub fn select_backend(environment: Environment<'_>) -> Result<SandboxBackend, RunError> {
    select_backend_with(environment, &backend_probes)
}

/// [`select_backend`] with the host's offer from `probes`. The host is only probed when the
/// request can take an isolating backend: `loopback` needs no probe.
///
/// # Errors
///
/// As [`select_backend`].
///
/// # Examples
///
/// ```
/// use luigi_app::running::run_target::select_backend_with;
/// use luigi_core::execution::sandbox_backend::{
///     BackendAvailability, BackendProbes, SandboxBackend,
/// };
///
/// let kvm_host = || BackendProbes {
///     firecracker: BackendAvailability::Available,
///     ..BackendProbes::not_wired()
/// };
/// assert_eq!(select_backend_with(&|_| None, &kvm_host)?, SandboxBackend::Firecracker);
/// # Ok::<(), luigi_app::running::RunError>(())
/// ```
pub fn select_backend_with(
    environment: Environment<'_>,
    probes: &dyn Fn() -> BackendProbes,
) -> Result<SandboxBackend, RunError> {
    let request =
        BackendRequest::from_environment_value(environment(SANDBOX_BACKEND_VARIABLE).as_deref())
            .map_err(RunError::Backend)?;
    let offer = if request == BackendRequest::Named(SandboxBackend::Loopback) {
        BackendProbes::not_wired()
    } else {
        probes()
    };
    select_sandbox_backend(request, &offer).map_err(RunError::Backend)
}

/// The run target of an isolating backend's target, or why the backend cannot run: a target
/// that cannot be built leaves the backend unavailable, never replaced (ADR-0068 f).
fn sandbox_target<T: ExecutionTargetPort + 'static>(
    backend: SandboxBackend,
    built: Result<T, ExecutionTargetError>,
) -> Result<RunTarget, RunError> {
    match built {
        Ok(target) => Ok(RunTarget::sandbox(backend, Box::new(target))),
        Err(error) => Err(RunError::Backend(BackendSelectionError::Unavailable {
            backend,
            reason: error.to_string(),
        })),
    }
}

/// Starts the Firecracker target: its guests run the fixtures, each attempt in a fresh guest
/// restored from its fixture target's snapshot (ADR-0068 c). With the local model, the run's
/// model guest starts first and brokers the fixtures' model calls (ADR-0068 d). Checking the
/// host and the images reads files and the model guest boots, so it runs on a blocking thread.
#[cfg(target_os = "linux")]
async fn start_firecracker(
    model: RunModel,
    ids: Arc<dyn IdSourcePort>,
) -> Result<RunTarget, RunError> {
    use luigi_sandbox::firecracker::{adapter::FirecrackerTarget, local_model::with_run_model};

    tokio::task::spawn_blocking(move || {
        with_run_model(FirecrackerTarget::from_environment(), model, ids.as_ref())
    })
    .await
    .map_err(RunError::TargetThread)
    .and_then(|built| sandbox_target(SandboxBackend::Firecracker, built))
}

/// Firecracker needs Linux with KVM, so it never starts on this host.
#[cfg(not(target_os = "linux"))]
fn start_firecracker(
    _model: RunModel,
    _ids: Arc<dyn IdSourcePort>,
) -> std::future::Ready<Result<RunTarget, RunError>> {
    std::future::ready(sandbox_target::<RunTarget>(
        SandboxBackend::Firecracker,
        Err(ExecutionTargetError::Unavailable {
            reason: "Firecracker sandboxes need Linux with KVM".to_owned(),
        }),
    ))
}

/// Starts the gVisor target: each attempt in a fresh rootless `runsc` sandbox (ADR-0079).
/// Checking `runsc` and the images reads and hashes files, so it runs on a blocking thread.
#[cfg(target_os = "linux")]
async fn start_gvisor() -> Result<RunTarget, RunError> {
    use luigi_sandbox::gvisor::adapter::GvisorTarget;

    tokio::task::spawn_blocking(GvisorTarget::from_environment)
        .await
        .map_err(RunError::TargetThread)
        .and_then(|built| sandbox_target(SandboxBackend::Gvisor, built))
}

/// gVisor sandboxes need Linux, so they never start on this host.
#[cfg(not(target_os = "linux"))]
fn start_gvisor() -> std::future::Ready<Result<RunTarget, RunError>> {
    std::future::ready(sandbox_target::<RunTarget>(
        SandboxBackend::Gvisor,
        Err(ExecutionTargetError::Unavailable {
            reason: "gVisor sandboxes need Linux".to_owned(),
        }),
    ))
}

/// The production [`TargetStarter`]: starts the fixtures of the chosen backend and model. The
/// loopback fixtures start on a blocking thread, as they require. Call it inside the runtime.
///
/// A backend that cannot start fails with [`RunError::Backend`] and is never replaced by
/// another. The local model runs on Firecracker only
/// ([`RunError::LocalModelNeedsFirecracker`]), which planning already checks.
pub fn start_run_target(choice: TargetChoice, ids: Arc<dyn IdSourcePort>) -> TargetStart {
    let handle = tokio::runtime::Handle::current();
    Box::pin(async move {
        match (choice.backend, choice.model) {
            (SandboxBackend::Firecracker, model) => start_firecracker(model, ids).await,
            (selected, RunModel::Local) => Err(RunError::LocalModelNeedsFirecracker { selected }),
            (SandboxBackend::Gvisor, RunModel::Mock) => start_gvisor().await,
            (SandboxBackend::Loopback, RunModel::Mock) => {
                tokio::task::spawn_blocking(move || LoopbackFixtureTarget::start(&handle, ids))
                    .await
                    .map_err(RunError::TargetThread)
                    .and_then(|started| started.map_err(RunError::Target))
                    .map(|target| RunTarget::Loopback(Box::new(target)))
            }
        }
    })
}

/// Stops the target when nothing else holds it.
pub(crate) async fn stop_target(target: Arc<RunTarget>) {
    tokio::task::spawn_blocking(move || Arc::into_inner(target).map(RunTarget::shut_down))
        .await
        .ok();
}

#[cfg(test)]
mod tests;
