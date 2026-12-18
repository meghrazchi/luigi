//! The target a sandbox run drives, and how its backend is chosen (ADR-0068 f, ADR-0070 b).
//!
//! The use cases and the adapters never name a concrete target type: they hold a
//! [`RunTarget`], which is the loopback fixtures today, or any [`ExecutionTargetPort`] of an
//! isolating backend. [`select_backend`] reads `LUIGI_SANDBOX_BACKEND` and asks what the host
//! offers; Firecracker and gVisor are not wired into runs yet, so `auto` takes loopback, which
//! every output labels "no VM isolation", and naming either of them is refused.

use std::{future::Future, pin::Pin, sync::Arc};

use luigi_ai_targets::loopback_target::LoopbackFixtureTarget;
use luigi_core::{
    execution::{
        mode::ExecutionMode,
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

/// Starts the run target of a backend; tests pass one that fails or a fake-backed one.
pub type TargetStarter = dyn Fn(SandboxBackend, Arc<dyn IdSourcePort>) -> TargetStart + Sync;

/// What the host offers. Firecracker and gVisor are not wired into runs yet (ADR-0068 a), so
/// their preflights are not run.
///
/// # Examples
///
/// ```
/// use luigi_app::running::run_target::backend_probes;
/// use luigi_core::execution::sandbox_backend::BackendProbes;
///
/// assert_eq!(backend_probes(), BackendProbes::not_wired());
/// ```
#[must_use]
pub const fn backend_probes() -> BackendProbes {
    BackendProbes::not_wired()
}

/// Chooses the backend of a new run from `LUIGI_SANDBOX_BACKEND` and what the host offers.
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
/// assert_eq!(select_backend(&|_| None)?, SandboxBackend::Loopback);
/// assert!(select_backend(&|_| Some("firecracker".to_owned())).is_err());
/// # Ok::<(), luigi_app::running::RunError>(())
/// ```
pub fn select_backend(environment: Environment<'_>) -> Result<SandboxBackend, RunError> {
    BackendRequest::from_environment_value(environment(SANDBOX_BACKEND_VARIABLE).as_deref())
        .and_then(|request| select_sandbox_backend(request, &backend_probes()))
        .map_err(RunError::Backend)
}

/// The production [`TargetStarter`]: starts the fixtures of `backend`. The loopback fixtures
/// start on a blocking thread, as they require. Call it inside the runtime.
///
/// Backends that are not wired yet fail with [`RunError::Backend`]; [`select_backend`]
/// already refuses them, so this only guards a caller that skipped it.
pub fn start_run_target(backend: SandboxBackend, ids: Arc<dyn IdSourcePort>) -> TargetStart {
    let handle = tokio::runtime::Handle::current();
    Box::pin(async move {
        match backend {
            SandboxBackend::Loopback => {
                tokio::task::spawn_blocking(move || LoopbackFixtureTarget::start(&handle, ids))
                    .await
                    .map_err(RunError::TargetThread)
                    .and_then(|started| started.map_err(RunError::Target))
                    .map(|target| RunTarget::Loopback(Box::new(target)))
            }
            SandboxBackend::Firecracker | SandboxBackend::Gvisor => {
                Err(RunError::Backend(BackendSelectionError::NotWired {
                    backend,
                }))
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
