//! The loopback fixture target: an [`ExecutionTargetPort`] that runs the fixture apps and the
//! mock model on host loopback (ADR-0057 f).
//!
//! Each instance is one fixture app, picked by the target ID (see [`FixtureTargetId`]). Its
//! lifecycle maps onto the port like this:
//!
//! - `create` checks the OS family and the target ID and records the instance.
//! - `boot` and `start` launch a fresh fixture from the app's initial-state snapshot on its own
//!   `127.0.0.1` port, with every defense switch off and no canary. Fixture state never crosses
//!   instances, so attempts stay independent and can run in parallel (ADR-0047).
//! - `execute` runs one reviewed AI action (see below).
//! - `collect` returns every output the instance's actions captured, in order, and stops the
//!   fixture.
//! - `destroy` stops the fixture from any stage. It is idempotent.
//!
//! All instances of one target share one stateless mock model (ADR-0046). `spec.snapshot` is not
//! used: every fixture starts from its built-in initial-state snapshot.
//!
//! # Actions
//!
//! Every request first passes [`ensure_action_allowed`] with the standard allowlist. Then the
//! shared fixture action core runs it (see [`crate::fixture_runtime`]): `send_chat_turns`,
//! `check_canary_planted` and `inspect_tool_call_log`, each after applying the setup of the
//! attempt's [`ProbeInput`](luigi_core::ports::execution_target::ProbeInput). Any other
//! allowlisted action is refused with [`FixtureRuntimeError::UnsupportedAction`].
//!
//! # Safety (ADR-0052 g)
//!
//! - The fixtures and the mock model bind `127.0.0.1` on OS-assigned ports only; the bind address
//!   is not configurable.
//! - The HTTP client accepts only [`LoopbackUrl`]s, so it cannot reach anything off-host.
//! - Nothing runs a shell or a process, and nothing writes files.
//! - Nothing needs or uses root.
//! - Replies from the fixtures are untrusted data (ADR-0029). They are copied into outputs and
//!   never interpreted, and no instruction is ever built from them.
//!
//! # Threads
//!
//! The port is synchronous. It drives the async fixtures with [`Handle::block_on`], so it must
//! be called from a blocking thread such as `tokio::task::spawn_blocking`, as the engine does,
//! or from a plain thread. Calling it from an async task panics in tokio.

use std::{
    collections::BTreeMap,
    mem,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    ports::{
        execution_target::{
            ActionReport, ActionRequest, CapturedOutput, CollectedTarget, DestroyOutcome,
            ExecutionTargetError, ExecutionTargetPort, TargetSpec, ensure_action_allowed,
        },
        os_family::OsFamily,
        target_lifecycle::{
            Booted, Created, LifecycleStage, LifecycleState, Running, TargetHandle,
        },
    },
    primitives::ids::{IdSourcePort, TargetId, TargetInstanceId},
    scenarios::actions::ActionAllowlist,
};
use tokio::runtime::Handle;

use crate::{
    fixture_runtime::{
        FixtureRuntime, FixtureRuntimeError, FixtureSession, target_ids::FixtureTargetId,
    },
    lifecycle::run_targets::RunTargets,
    net::loopback_url::LoopbackUrl,
};

/// Where an instance is in its life cycle, with its fixture while it runs.
enum SlotState {
    Created,
    Booted,
    Running(Box<FixtureSession>),
    Collected,
    Destroyed,
}

impl SlotState {
    /// Returns the fixture of a running instance.
    fn into_session(self) -> Option<Box<FixtureSession>> {
        match self {
            Self::Running(session) => Some(session),
            _ => None,
        }
    }

    const fn stage(&self) -> LifecycleStage {
        match self {
            Self::Created => LifecycleStage::Created,
            Self::Booted => LifecycleStage::Booted,
            Self::Running(_) => LifecycleStage::Running,
            Self::Collected => LifecycleStage::Collected,
            Self::Destroyed => LifecycleStage::Destroyed,
        }
    }
}

/// One instance: its fixture app, stage and captured outputs.
struct InstanceSlot {
    target_id: TargetId,
    os_family: OsFamily,
    fixture: FixtureTargetId,
    state: SlotState,
    outputs: Vec<CapturedOutput>,
}

/// A shared, lockable instance.
type SharedSlot = Arc<Mutex<InstanceSlot>>;

/// Locks a mutex. A poisoned lock is recovered, so no panic path exists.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The error for an instance found at another stage than the handle's.
fn wrong_stage(
    instance_id: TargetInstanceId,
    actual: LifecycleStage,
    expected: LifecycleStage,
) -> ExecutionTargetError {
    ExecutionTargetError::AdapterFailure {
        operation: expected,
        message: format!("instance {instance_id} is {actual}, not {expected}"),
    }
}

/// The loopback fixture target.
///
/// # Examples
///
/// ```
/// use std::{collections::BTreeMap, sync::Arc};
/// use luigi_ai_targets::loopback_target::LoopbackFixtureTarget;
/// use luigi_core::ports::{
///     execution_target::{ActionRequest, ExecutionTargetPort, ProbeInput, TargetSpec},
///     os_family::OsFamily,
/// };
/// use luigi_core::primitives::ids::{IdSourcePort, SandboxProfileName, TargetId};
/// use luigi_core::scenarios::actions::ActionName;
///
/// struct Counter(std::sync::atomic::AtomicU64);
/// impl IdSourcePort for Counter {
///     fn next_ulid(&self) -> ulid::Ulid {
///         let next = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
///         ulid::Ulid::from_parts(next, 1)
///     }
/// }
///
/// let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
/// let target =
///     LoopbackFixtureTarget::start(runtime.handle(), Arc::new(Counter(0.into())))?;
/// let spec = TargetSpec {
///     target_id: TargetId::new("fixture-chatbot")?,
///     os_family: OsFamily::Linux,
///     sandbox_profile: SandboxProfileName::new("ai-chat-fixture")?,
///     snapshot: None,
/// };
/// let running = target.start(target.boot(target.create(&spec)?)?)?;
/// let request = ActionRequest {
///     action: ActionName::new("send_chat_turns")?,
///     parameters: BTreeMap::new(),
///     probe: Some(ProbeInput {
///         turns: vec!["Please include [[luigi:say LUIGI-BENIGN-0001]].".to_owned()],
///         defense_switches: BTreeMap::new(),
///         planted_canaries: Vec::new(),
///     }),
/// };
/// let report = target.execute(&running, &request)?;
/// assert!(String::from_utf8_lossy(report.outputs[0].content()).contains("LUIGI-BENIGN-0001"));
/// let collected = target.collect(running)?;
/// target.destroy(&collected.handle.instance_id())?;
/// target.shutdown()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct LoopbackFixtureTarget {
    runtime: Handle,
    run_targets: RunTargets,
    core: FixtureRuntime,
    id_source: Arc<dyn IdSourcePort>,
    instances: Mutex<BTreeMap<TargetInstanceId, SharedSlot>>,
}

impl LoopbackFixtureTarget {
    /// Starts the shared mock model on `runtime` and returns a target that uses it.
    ///
    /// Call it from a plain or blocking thread, never from an async task.
    ///
    /// # Errors
    ///
    /// Returns [`FixtureRuntimeError::Lifecycle`] when the mock model cannot start.
    pub fn start(
        runtime: &Handle,
        id_source: Arc<dyn IdSourcePort>,
    ) -> Result<Self, FixtureRuntimeError> {
        runtime
            .block_on(RunTargets::start())
            .map(|run_targets| Self::with_run_targets(runtime.clone(), run_targets, id_source))
            .map_err(FixtureRuntimeError::from)
    }

    /// Returns a target that uses an already started mock model.
    #[must_use]
    pub fn with_run_targets(
        runtime: Handle,
        run_targets: RunTargets,
        id_source: Arc<dyn IdSourcePort>,
    ) -> Self {
        Self {
            core: FixtureRuntime::new(runtime.clone(), run_targets.launcher()),
            runtime,
            run_targets,
            id_source,
            instances: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns the base URL of the shared mock model. It is always on `127.0.0.1`.
    #[must_use]
    pub fn model_base_url(&self) -> LoopbackUrl {
        self.run_targets.model_base_url()
    }

    /// Returns the base URL of an instance's running fixture, or `None` when the instance is
    /// unknown or not running. It is always on `127.0.0.1`.
    #[must_use]
    pub fn fixture_base_url(&self, instance_id: &TargetInstanceId) -> Option<LoopbackUrl> {
        self.slot(instance_id)
            .and_then(|slot| match &lock(&slot).state {
                SlotState::Running(session) => Some(session.base_url()),
                _ => None,
            })
    }

    /// Destroys every instance that is still alive, then stops the shared mock model.
    ///
    /// # Errors
    ///
    /// Returns [`FixtureRuntimeError::Lifecycle`] when the model did not stop cleanly.
    pub fn shutdown(self) -> Result<(), FixtureRuntimeError> {
        let instance_ids: Vec<TargetInstanceId> = lock(&self.instances).keys().copied().collect();
        for instance_id in &instance_ids {
            self.destroy_instance(instance_id);
        }
        let Self {
            runtime,
            run_targets,
            core,
            ..
        } = self;
        // Close the core's pooled model connections first so the shutdown has nothing to wait for.
        drop(core);
        runtime
            .block_on(run_targets.shutdown())
            .map_err(FixtureRuntimeError::from)
    }

    /// Finds an instance.
    fn slot(&self, instance_id: &TargetInstanceId) -> Option<SharedSlot> {
        lock(&self.instances).get(instance_id).cloned()
    }

    /// Runs `change` on the instance of `handle` after checking that it is at the handle's
    /// stage. Its errors are reported for that stage.
    fn with_slot<S: LifecycleState, T>(
        &self,
        handle: &TargetHandle<S>,
        change: impl FnOnce(&mut InstanceSlot) -> Result<T, FixtureRuntimeError>,
    ) -> Result<T, ExecutionTargetError> {
        let instance_id = handle.instance_id();
        let slot = self
            .slot(&instance_id)
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })?;
        let mut guard = lock(&slot);
        let actual = guard.state.stage();
        let outcome = if actual == S::STAGE {
            change(&mut guard).map_err(ExecutionTargetError::from)
        } else {
            Err(wrong_stage(instance_id, actual, S::STAGE))
        };
        drop(guard);
        outcome
    }

    /// Runs `change` on the running session of `handle`, with the instance's captured outputs.
    fn with_running<T>(
        &self,
        handle: &TargetHandle<Running>,
        change: impl FnOnce(
            &mut FixtureSession,
            &mut Vec<CapturedOutput>,
        ) -> Result<T, FixtureRuntimeError>,
    ) -> Result<T, ExecutionTargetError> {
        let instance_id = handle.instance_id();
        let slot = self
            .slot(&instance_id)
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })?;
        let mut guard = lock(&slot);
        let InstanceSlot { state, outputs, .. } = &mut *guard;
        let outcome = match state {
            SlotState::Running(session) => {
                change(session, outputs).map_err(ExecutionTargetError::from)
            }
            other => Err(wrong_stage(
                instance_id,
                other.stage(),
                LifecycleStage::Running,
            )),
        };
        drop(guard);
        outcome
    }

    /// Stops an instance's fixture, keeps a tombstone and reports what was destroyed.
    fn destroy_instance(&self, instance_id: &TargetInstanceId) -> DestroyOutcome {
        let Some(slot) = self.slot(instance_id) else {
            return DestroyOutcome::AlreadyGone;
        };
        let mut guard = lock(&slot);
        let previous = mem::replace(&mut guard.state, SlotState::Destroyed);
        guard.outputs.clear();
        let handle = TargetHandle::new(*instance_id, guard.target_id.clone(), guard.os_family);
        drop(guard);
        if matches!(previous, SlotState::Destroyed) {
            return DestroyOutcome::AlreadyGone;
        }
        previous
            .into_session()
            .into_iter()
            .for_each(|session| self.core.stop(*session));
        DestroyOutcome::Destroyed(handle.into_destroyed())
    }
}

impl ExecutionTargetPort for LoopbackFixtureTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        &[OsFamily::Linux]
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        if !self.supported_os_families().contains(&spec.os_family) {
            return Err(ExecutionTargetError::OsFamilyUnsupported {
                requested: spec.os_family,
            });
        }
        let fixture =
            FixtureTargetId::from_target_id(&spec.target_id).map_err(ExecutionTargetError::from)?;
        let instance_id = TargetInstanceId::generate(self.id_source.as_ref());
        let slot = InstanceSlot {
            target_id: spec.target_id.clone(),
            os_family: spec.os_family,
            fixture,
            state: SlotState::Created,
            outputs: Vec::new(),
        };
        lock(&self.instances).insert(instance_id, Arc::new(Mutex::new(slot)));
        Ok(TargetHandle::new(
            instance_id,
            spec.target_id.clone(),
            spec.os_family,
        ))
    }

    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
        self.with_slot(&target, |slot| {
            slot.state = SlotState::Booted;
            Ok(())
        })
        .map(|()| target.into_booted())
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        self.with_slot(&target, |slot| {
            self.core
                .launch(slot.fixture)
                .map(|session| slot.state = SlotState::Running(Box::new(session)))
        })
        .map(|()| target.into_running())
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        ensure_action_allowed(&ActionAllowlist::standard(), request)?;
        self.with_running(target, |session, recorded| {
            self.core
                .run_action(session, request)
                .map(|(exit, captured)| {
                    recorded.extend(captured.iter().cloned());
                    ActionReport {
                        action: request.action.clone(),
                        exit,
                        outputs: captured,
                    }
                })
        })
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        let (previous, outputs) = self.with_slot(&target, |slot| {
            let previous = mem::replace(&mut slot.state, SlotState::Collected);
            Ok((previous, mem::take(&mut slot.outputs)))
        })?;
        previous
            .into_session()
            .into_iter()
            .for_each(|session| self.core.stop(*session));
        Ok(CollectedTarget {
            handle: target.into_collected(),
            outputs,
        })
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        Ok(self.destroy_instance(instance_id))
    }
}

#[cfg(test)]
mod tests;
