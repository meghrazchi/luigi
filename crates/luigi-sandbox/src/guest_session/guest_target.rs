//! `GuestTarget`: the backend-neutral `ExecutionTargetPort` over guests (ADR-0068 e, f).
//!
//! It owns the flow every isolating backend shares: create (route and prepare), boot, start
//! (open the agent session with the guest's model broker), execute (allowlist check, budget,
//! watchdog, brokered model calls), collect (end the session, gather evidence) and destroy. A
//! failed boot or start tears the guest down at once; a broken action stops it; dropping the
//! target reaps every guest that is left. Only [`GuestMachine`] differs between backends.
//!
//! Each instance has its own lock, so many guests boot and run in parallel (ADR-0047).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use luigi_core::{
    ports::{
        execution_target::{
            ActionReport, ActionRequest, CapturedOutput, CollectedTarget, DestroyOutcome,
            ExecutionTargetError, ExecutionTargetPort, TargetSpec, ensure_action_allowed,
        },
        os_family::OsFamily,
        target_lifecycle::{Booted, Created, LifecycleStage, Running, TargetHandle},
    },
    primitives::ids::{IdSourcePort, TargetId, TargetInstanceId},
    scenarios::actions::ActionAllowlist,
};
use luigi_guest_agent::session::model_broker::{ModelBroker, RefusingBroker};

use super::{
    brokered_session::BrokeredSession,
    guest_machine::{GuestBackend, GuestMachine},
    model_brokers::{ModelBrokerSource, RefusingBrokers},
    step_error::StepError,
};

/// The text of the error for a guest whose session was stopped after a failure.
pub const STOPPED_MESSAGE: &str = "the VM was stopped after an earlier failure";

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One guest: its lifecycle stage, its machine, its broker and its open session.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::{guest_machine::GuestMachine, guest_target::GuestInstance};
///
/// fn budget<M: GuestMachine>(instance: &GuestInstance<M>) -> std::time::Duration {
///     instance.machine().action_budget()
/// }
/// ```
pub struct GuestInstance<M: GuestMachine> {
    stage: LifecycleStage,
    target_id: TargetId,
    os_family: OsFamily,
    machine: M,
    broker: Box<dyn ModelBroker + Send>,
    session: Option<BrokeredSession<M::Transport>>,
    /// The outputs of every action so far; `collect` returns them before the machine's own.
    action_outputs: Vec<CapturedOutput>,
}

impl<M: GuestMachine> GuestInstance<M> {
    /// The backend's machine.
    ///
    /// # Examples
    ///
    /// See [`GuestInstance`].
    #[must_use]
    pub const fn machine(&self) -> &M {
        &self.machine
    }

    /// The backend's machine, mutably.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::guest_session::{guest_machine::GuestMachine, guest_target::GuestInstance};
    ///
    /// fn stop<M: GuestMachine>(instance: &mut GuestInstance<M>) {
    ///     instance.machine_mut().halt();
    /// }
    /// ```
    pub const fn machine_mut(&mut self) -> &mut M {
        &mut self.machine
    }

    /// Fails unless the guest is at `expected`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::AdapterFailure`] naming both stages.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::target_lifecycle::LifecycleStage;
    /// use luigi_sandbox::guest_session::{guest_machine::GuestMachine, guest_target::GuestInstance};
    ///
    /// fn running<M: GuestMachine>(instance: &GuestInstance<M>) -> bool {
    ///     instance.expect_stage(LifecycleStage::Running).is_ok()
    /// }
    /// ```
    pub fn expect_stage(&self, expected: LifecycleStage) -> Result<(), ExecutionTargetError> {
        if self.stage == expected {
            Ok(())
        } else {
            Err(ExecutionTargetError::AdapterFailure {
                operation: expected,
                message: format!("instance is {}, not {expected}", self.stage),
            })
        }
    }

    /// Takes the open session away (to end it before a snapshot, for example).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::guest_session::{guest_machine::GuestMachine, guest_target::GuestInstance};
    ///
    /// fn end<M: GuestMachine>(instance: &mut GuestInstance<M>) {
    ///     if let Some(session) = instance.take_session() {
    ///         session.end();
    ///     }
    /// }
    /// ```
    pub const fn take_session(&mut self) -> Option<BrokeredSession<M::Transport>> {
        self.session.take()
    }

    /// Opens the agent session with the guest's broker.
    fn start(&mut self) -> Result<(), StepError> {
        let started = Instant::now();
        let deadline = started
            .checked_add(self.machine.connect_timeout())
            .unwrap_or(started);
        let transport = self.machine.open_transport(deadline)?;
        let broker = std::mem::replace(&mut self.broker, Box::new(RefusingBroker));
        self.session = Some(BrokeredSession::open(transport, self.os_family, broker)?);
        self.machine.record_start(started.elapsed());
        Ok(())
    }

    /// Runs one action on the open session within the machine's budget.
    fn run_action(&mut self, request: &ActionRequest) -> Result<ActionReport, StepError> {
        let budget = self.machine.action_budget();
        let Some(session) = self.session.as_mut() else {
            return Err(StepError::Failed(STOPPED_MESSAGE.to_owned()));
        };
        session.run_action(request, budget)
    }

    /// Ends the session politely, if one is open.
    fn end_session(&mut self) {
        if let Some(session) = self.session.take() {
            session.end();
        }
    }

    /// Drops the session and stops the guest.
    fn stop(&mut self) {
        self.session = None;
        self.machine.halt();
    }

    /// Drops the session and removes everything the guest owns.
    fn teardown(&mut self) -> Result<(), StepError> {
        self.session = None;
        self.machine.teardown()
    }
}

/// The shared, per-instance slot.
type Slot<M> = Arc<Mutex<GuestInstance<M>>>;

/// An `ExecutionTargetPort` that runs each instance in a guest of backend `B`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::{guest_machine::GuestBackend, guest_target::GuestTarget};
///
/// fn families<B: GuestBackend>(target: &GuestTarget<B>) -> usize {
///     target.backend().supported_os_families().len()
/// }
/// ```
pub struct GuestTarget<B: GuestBackend> {
    backend: B,
    id_source: Arc<dyn IdSourcePort>,
    allowlist: ActionAllowlist,
    brokers: Arc<dyn ModelBrokerSource>,
    instances: Mutex<BTreeMap<TargetInstanceId, Slot<B::Machine>>>,
}

impl<B: GuestBackend> GuestTarget<B> {
    /// A target over `backend` whose guests refuse every model call.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_core::{primitives::ids::IdSourcePort, scenarios::actions::ActionAllowlist};
    /// use luigi_sandbox::guest_session::{guest_machine::GuestBackend, guest_target::GuestTarget};
    ///
    /// fn build<B: GuestBackend>(backend: B, ids: Arc<dyn IdSourcePort>) -> GuestTarget<B> {
    ///     GuestTarget::new(backend, ids, ActionAllowlist::standard())
    /// }
    /// ```
    #[must_use]
    pub fn new(backend: B, id_source: Arc<dyn IdSourcePort>, allowlist: ActionAllowlist) -> Self {
        Self {
            backend,
            id_source,
            allowlist,
            brokers: Arc::new(RefusingBrokers),
            instances: Mutex::new(BTreeMap::new()),
        }
    }

    /// Gives every guest created from now on a broker from `brokers`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_sandbox::guest_session::{
    ///     guest_machine::GuestBackend, guest_target::GuestTarget, model_brokers::RefusingBrokers,
    /// };
    ///
    /// fn wire<B: GuestBackend>(target: GuestTarget<B>) -> GuestTarget<B> {
    ///     target.with_model_brokers(Arc::new(RefusingBrokers))
    /// }
    /// ```
    #[must_use]
    pub fn with_model_brokers(mut self, brokers: Arc<dyn ModelBrokerSource>) -> Self {
        self.brokers = brokers;
        self
    }

    /// The backend.
    ///
    /// # Examples
    ///
    /// See [`GuestTarget`].
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, mutably (to configure it before any guest exists).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::guest_session::{guest_machine::GuestBackend, guest_target::GuestTarget};
    ///
    /// fn configure<B: GuestBackend>(target: &mut GuestTarget<B>) -> &mut B {
    ///     target.backend_mut()
    /// }
    /// ```
    pub const fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Runs `action` on the guest `instance_id` under its lock.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::UnknownInstance`] when the guest does not exist.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::TargetInstanceId;
    /// use luigi_sandbox::guest_session::{guest_machine::GuestBackend, guest_target::GuestTarget};
    ///
    /// fn exists<B: GuestBackend>(target: &GuestTarget<B>, id: TargetInstanceId) -> bool {
    ///     target.with_instance(id, |_instance| ()).is_ok()
    /// }
    /// ```
    pub fn with_instance<R>(
        &self,
        instance_id: TargetInstanceId,
        action: impl FnOnce(&mut GuestInstance<B::Machine>) -> R,
    ) -> Result<R, ExecutionTargetError> {
        let slot = self.slot_of(instance_id)?;
        let mut instance = locked(&slot);
        Ok(action(&mut instance))
    }

    fn slot_of(
        &self,
        instance_id: TargetInstanceId,
    ) -> Result<Slot<B::Machine>, ExecutionTargetError> {
        locked(&self.instances)
            .get(&instance_id)
            .cloned()
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })
    }

    /// Forgets a failed guest, keeps its failure evidence and reaps it.
    fn abort(&self, instance_id: TargetInstanceId, instance: &mut GuestInstance<B::Machine>) {
        locked(&self.instances).remove(&instance_id);
        instance.machine.keep_failure_evidence();
        let _reaped = instance.teardown();
    }
}

impl<B: GuestBackend> ExecutionTargetPort for GuestTarget<B> {
    fn supported_os_families(&self) -> &[OsFamily] {
        self.backend.supported_os_families()
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        if !self.supported_os_families().contains(&spec.os_family) {
            return Err(ExecutionTargetError::OsFamilyUnsupported {
                requested: spec.os_family,
            });
        }
        let instance_id = TargetInstanceId::generate(self.id_source.as_ref());
        let machine = self
            .backend
            .prepare(instance_id, spec)
            .map_err(StepError::into_created)?;
        let instance = GuestInstance {
            stage: LifecycleStage::Created,
            target_id: spec.target_id.clone(),
            os_family: spec.os_family,
            machine,
            broker: self.brokers.broker_for(&spec.target_id),
            session: None,
            action_outputs: Vec::new(),
        };
        locked(&self.instances).insert(instance_id, Arc::new(Mutex::new(instance)));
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
        let instance_id = target.instance_id();
        let slot = self.slot_of(instance_id)?;
        let mut instance = locked(&slot);
        instance.expect_stage(LifecycleStage::Created)?;
        if let Err(error) = instance.machine.boot() {
            self.abort(instance_id, &mut instance);
            return Err(error.into_booted());
        }
        instance.stage = LifecycleStage::Booted;
        drop(instance);
        Ok(target.into_booted())
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        let instance_id = target.instance_id();
        let slot = self.slot_of(instance_id)?;
        let mut instance = locked(&slot);
        instance.expect_stage(LifecycleStage::Booted)?;
        if let Err(error) = instance.start() {
            self.abort(instance_id, &mut instance);
            return Err(error.into_running());
        }
        instance.stage = LifecycleStage::Running;
        drop(instance);
        Ok(target.into_running())
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        ensure_action_allowed(&self.allowlist, request)?;
        let slot = self.slot_of(target.instance_id())?;
        let mut instance = locked(&slot);
        instance.expect_stage(LifecycleStage::Running)?;
        let outcome = instance.run_action(request).map_err(|error| {
            instance.stop();
            error.into_running()
        });
        if let Ok(report) = &outcome {
            instance
                .action_outputs
                .extend(report.outputs.iter().cloned());
        }
        drop(instance);
        outcome
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        let slot = self.slot_of(target.instance_id())?;
        let mut instance = locked(&slot);
        instance.expect_stage(LifecycleStage::Running)?;
        instance.end_session();
        instance.stage = LifecycleStage::Collected;
        let mut outputs = std::mem::take(&mut instance.action_outputs);
        outputs.extend(instance.machine.outputs());
        drop(instance);
        Ok(CollectedTarget {
            handle: target.into_collected(),
            outputs,
        })
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        let removed = locked(&self.instances).remove(instance_id);
        let Some(slot) = removed else {
            return Ok(DestroyOutcome::AlreadyGone);
        };
        let mut instance = locked(&slot);
        let result = instance.teardown();
        let handle =
            TargetHandle::new(*instance_id, instance.target_id.clone(), instance.os_family)
                .into_destroyed();
        drop(instance);
        result
            .map(|()| DestroyOutcome::Destroyed(handle))
            .map_err(StepError::into_destroyed)
    }
}

impl<B: GuestBackend> Drop for GuestTarget<B> {
    fn drop(&mut self) {
        let leftovers = std::mem::take(
            self.instances
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for slot in leftovers.into_values() {
            let _reaped = locked(&slot).teardown();
        }
    }
}

#[cfg(test)]
mod tests;
