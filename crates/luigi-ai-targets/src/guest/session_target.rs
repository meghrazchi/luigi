//! An execution target that runs each instance as an in-memory AI guest (ADR-0068 g).
//!
//! Each instance is an agent session on a plain thread, serving the [`AiFixtureGuest`]
//! handlers, reached over the in-memory transport with protocol v2.
//!
//! It is the guest path without a VM: the host side is the same [`HostSession`] the Firecracker
//! and gVisor backends use, and the guest side is the same allowlisted dispatcher and handlers
//! the AI guest binary registers. So it runs the fixture-defense contract on macOS, where no VM
//! backend runs.
//!
//! - `create` checks the OS family and the target ID.
//! - `boot` starts a fresh guest (its model endpoint and its fixture on `127.0.0.1`), serves an
//!   agent session for it on its own thread and connects the host session.
//! - `start` marks the instance running.
//! - `execute` checks the allowlist on the host, then runs the action over the session. With a
//!   brokered guest, the host answers its model calls with the [`MockModelBroker`]; otherwise
//!   every model call is refused.
//! - `collect` returns every output, ends the session and stops the guest.
//! - `destroy` stops the guest from any stage. It is idempotent.
//!
//! Like the loopback target, it must be called from plain or blocking threads.

use std::{
    collections::BTreeMap,
    fmt::Display,
    mem,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread::{self, JoinHandle},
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
use luigi_guest_agent::{
    dispatch::dispatcher::ActionDispatcher,
    session::{
        agent_session::serve_agent,
        host_session::HostSession,
        model_broker::{ModelBroker, RefusingBroker},
    },
    transport::in_memory::{InMemoryHostEnd, in_memory_pair},
};
use tokio::runtime::Handle;

use super::{
    handlers::{AiFixtureGuest, GuestModel},
    mock_broker::MockModelBroker,
};
use crate::fixture_runtime::target_ids::FixtureTargetId;

/// A running in-memory guest: the host session, the agent thread and the guest itself.
struct GuestLink {
    session: HostSession<InMemoryHostEnd>,
    agent: JoinHandle<()>,
    guest: AiFixtureGuest,
}

impl GuestLink {
    /// Ends the session, waits for the agent and stops the guest. The guest is going away, so
    /// failures change nothing and are not reported.
    fn stop(self) {
        drop(self.session.shutdown());
        drop(self.agent.join());
        self.guest.shutdown();
    }
}

/// Where an instance is in its life cycle, with its guest while it is up.
enum SlotState {
    Created,
    Booted(Box<GuestLink>),
    Running(Box<GuestLink>),
    Collected,
    Destroyed,
}

impl SlotState {
    /// Returns the guest of a booted or running instance.
    fn into_link(self) -> Option<Box<GuestLink>> {
        match self {
            Self::Booted(link) | Self::Running(link) => Some(link),
            _ => None,
        }
    }

    const fn stage(&self) -> LifecycleStage {
        match self {
            Self::Created => LifecycleStage::Created,
            Self::Booted(_) => LifecycleStage::Booted,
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

/// Maps any error of `operation` to an adapter failure with its message.
fn adapter_failure<E: Display>(operation: LifecycleStage) -> impl Fn(E) -> ExecutionTargetError {
    move |error| ExecutionTargetError::AdapterFailure {
        operation,
        message: error.to_string(),
    }
}

/// The error for an instance found at another stage than the handle's.
fn wrong_stage(
    instance_id: TargetInstanceId,
    actual: LifecycleStage,
    expected: LifecycleStage,
) -> ExecutionTargetError {
    adapter_failure(expected)(format!(
        "instance {instance_id} is {actual}, not {expected}"
    ))
}

/// The in-memory agent-session target.
///
/// # Examples
///
/// ```
/// use std::{collections::BTreeMap, sync::Arc};
/// use luigi_ai_targets::guest::{handlers::GuestModel, session_target::AgentSessionTarget};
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
/// let target = AgentSessionTarget::new(
///     runtime.handle().clone(),
///     GuestModel::InGuestMock,
///     Arc::new(Counter(0.into())),
/// );
/// let spec = TargetSpec {
///     target_id: TargetId::new("fixture-chatbot")?,
///     os_family: OsFamily::Linux,
///     sandbox_profile: SandboxProfileName::new("ai-fixture")?,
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
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AgentSessionTarget {
    runtime: Handle,
    model: GuestModel,
    id_source: Arc<dyn IdSourcePort>,
    instances: Mutex<BTreeMap<TargetInstanceId, SharedSlot>>,
}

impl AgentSessionTarget {
    /// Returns a target whose guests drive their fixtures on `runtime` and reach the model as
    /// `model` says.
    #[must_use]
    pub fn new(runtime: Handle, model: GuestModel, id_source: Arc<dyn IdSourcePort>) -> Self {
        Self {
            runtime,
            model,
            id_source,
            instances: Mutex::new(BTreeMap::new()),
        }
    }

    /// Finds an instance.
    fn slot(&self, instance_id: &TargetInstanceId) -> Option<SharedSlot> {
        lock(&self.instances).get(instance_id).cloned()
    }

    /// Runs `change` on the instance of `handle` after checking that it is at the handle's
    /// stage.
    fn with_slot<S: LifecycleState, T>(
        &self,
        handle: &TargetHandle<S>,
        change: impl FnOnce(&mut InstanceSlot) -> Result<T, ExecutionTargetError>,
    ) -> Result<T, ExecutionTargetError> {
        let instance_id = handle.instance_id();
        let slot = self
            .slot(&instance_id)
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })?;
        let mut guard = lock(&slot);
        let actual = guard.state.stage();
        let outcome = if actual == S::STAGE {
            change(&mut guard)
        } else {
            Err(wrong_stage(instance_id, actual, S::STAGE))
        };
        drop(guard);
        outcome
    }

    /// Starts a fresh guest of `fixture` and connects a host session to it.
    fn boot_guest(&self, fixture: FixtureTargetId) -> Result<GuestLink, ExecutionTargetError> {
        let booted = LifecycleStage::Booted;
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        AiFixtureGuest::start(&self.runtime, fixture, &self.model)
            .map_err(adapter_failure(booted))
            .and_then(|guest| {
                dispatcher
                    .register_all(guest.handlers())
                    .map_err(adapter_failure(booted))
                    .map(|()| guest)
            })
            .and_then(move |guest| {
                let (host_end, mut guest_end) = in_memory_pair();
                let agent = thread::spawn(move || {
                    // The session's outcome reaches the host as its messages; nothing else to
                    // report.
                    drop(serve_agent(&mut guest_end, &dispatcher, OsFamily::Linux));
                });
                HostSession::connect(host_end, OsFamily::Linux)
                    .map_err(adapter_failure(booted))
                    .map(|session| GuestLink {
                        session,
                        agent,
                        guest,
                    })
            })
    }

    /// Stops an instance's guest, keeps a tombstone and reports what was destroyed.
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
            .into_link()
            .into_iter()
            .for_each(|link| link.stop());
        DestroyOutcome::Destroyed(handle.into_destroyed())
    }
}

impl ExecutionTargetPort for AgentSessionTarget {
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
            self.boot_guest(slot.fixture)
                .map(|link| slot.state = SlotState::Booted(Box::new(link)))
        })
        .map(|()| target.into_booted())
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        self.with_slot(&target, |slot| {
            let previous = mem::replace(&mut slot.state, SlotState::Created);
            slot.state = previous
                .into_link()
                .map_or(SlotState::Created, SlotState::Running);
            Ok(())
        })
        .map(|()| target.into_running())
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        ensure_action_allowed(&ActionAllowlist::standard(), request)?;
        let mut broker: Box<dyn ModelBroker> = match self.model {
            GuestModel::InGuestMock => Box::new(RefusingBroker),
            GuestModel::Brokered { .. } => Box::new(MockModelBroker),
        };
        let instance_id = target.instance_id();
        let slot = self
            .slot(&instance_id)
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })?;
        let mut guard = lock(&slot);
        let InstanceSlot { state, outputs, .. } = &mut *guard;
        let report = match state {
            SlotState::Running(link) => link
                .session
                .run_action_with(request, broker.as_mut())
                .map_err(adapter_failure(LifecycleStage::Running))
                .inspect(|report| outputs.extend(report.outputs.iter().cloned())),
            other => Err(wrong_stage(
                instance_id,
                other.stage(),
                LifecycleStage::Running,
            )),
        };
        drop(guard);
        report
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
            .into_link()
            .into_iter()
            .for_each(|link| link.stop());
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
