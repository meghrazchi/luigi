//! The per-run model guest of a local-model run and the brokers that relay fixture guests'
//! model calls to it (ADR-0068 d, ADR-0069).
//!
//! [`ModelGuest::start`] boots one guest of the `model-server` target through any
//! [`GuestBackend`] and opens its N agent sessions. [`LocalModelBrokers`] gives every guest of
//! a `.local` fixture target a broker that passes each model call to the model guest as one
//! `serve_model_completion` action on a free session:
//!
//! - at most N calls run at once, one per session; a call waits for a free session until its
//!   action's deadline, then is refused;
//! - each call runs within the time left to the calling action and the model guest's own
//!   action budget, inside the session's watchdog;
//! - request and reply are capped at 64 KiB
//!   ([`MAX_MODEL_BODY_BYTES`](luigi_guest_agent::protocol::messages::MAX_MODEL_BODY_BYTES));
//! - a session that broke (time limit, connection) is dropped, and a new one is opened in its
//!   place by the next call that needs it.
//!
//! Bodies are untrusted (ADR-0029): they are passed on as opaque bytes, and every refusal the
//! fixture guest sees is fixed host text. Every other target gets a broker that refuses.

use std::{
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use luigi_core::{
    execution::guest_routing::LOCAL_MODEL_TARGET_SUFFIX,
    ports::{execution_target::TargetSpec, os_family::OsFamily},
    primitives::ids::{SandboxProfileName, TargetId, TargetInstanceId},
};
use luigi_guest_agent::{
    serving::model_completion::{completion_reply, model_completion_request},
    session::model_broker::{BrokerRefusal, ModelBroker, RefusingBroker, UpcallRequest},
};

use super::{
    brokered_session::BrokeredSession,
    guest_machine::{GuestBackend, GuestMachine},
    model_brokers::ModelBrokerSource,
    step_error::StepError,
};

/// The fixed refusal texts a fixture guest may see.
pub mod refusals {
    /// No session became free before the call's deadline.
    pub const BUSY: &str =
        "the local model is busy with other calls until the action's time ran out";
    /// No session could be opened to the model guest.
    pub const UNAVAILABLE: &str = "the local model guest cannot be reached; the run must stop";
    /// The model guest did not answer within the time left.
    pub const NO_ANSWER: &str = "the local model did not answer in time";
    /// The call body cannot be sent.
    pub const NOT_SENT: &str = "the model call is over the 64 KiB limit or malformed";
}

/// Why the model guest did not start. Each message ends with what to do next.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::model_guest::ModelGuestError;
///
/// assert!(ModelGuestError::NoSessions.to_string().contains("model-image.json"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ModelGuestError {
    /// The image asks for no agent sessions.
    #[error("the model image serves no agent sessions; rebuild it so model-image.json has N >= 1")]
    NoSessions,
    /// A step of booting the guest or opening a session failed.
    #[error(
        "the local model guest did not start ({0}); check the model image with `luigi doctor` \
         and the kept guest console"
    )]
    Start(StepError),
}

/// Locks a mutex; a poisoned lock is recovered, so no panic path exists.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The sessions of the model guest that are not in use.
struct Pool<T> {
    /// Open sessions waiting for a call.
    idle: Vec<BrokeredSession<T>>,
    /// Sessions that broke and have not been opened again.
    missing: usize,
}

/// What a call gets from the pool.
enum Lease<T> {
    /// An open session.
    Idle(BrokeredSession<T>),
    /// The right to open a new session in place of a broken one.
    Reopen,
}

/// One running model guest with its N agent sessions.
pub struct ModelGuest<M: GuestMachine> {
    machine: Mutex<M>,
    pool: Mutex<Pool<M::Transport>>,
    returned: Condvar,
    sessions: usize,
}

impl<M: GuestMachine> ModelGuest<M> {
    /// Boots the `model-server` target through `backend` as instance `instance_id` and opens
    /// `sessions` agent sessions to it. A guest that fails to start is torn down at once.
    ///
    /// # Errors
    ///
    /// Returns [`ModelGuestError::NoSessions`] for zero sessions and [`ModelGuestError::Start`]
    /// when preparing, booting or connecting fails.
    pub fn start<B: GuestBackend<Machine = M>>(
        backend: &B,
        instance_id: TargetInstanceId,
        sessions: u8,
    ) -> Result<Self, ModelGuestError> {
        if sessions == 0 {
            return Err(ModelGuestError::NoSessions);
        }
        let spec = model_server_spec();
        let mut machine = backend
            .prepare(instance_id, &spec)
            .map_err(ModelGuestError::Start)?;
        let opened = machine.boot().and_then(|()| {
            (0..sessions)
                .map(|_| open_session(&mut machine, None))
                .collect::<Result<Vec<_>, StepError>>()
        });
        match opened {
            Ok(idle) => Ok(Self {
                machine: Mutex::new(machine),
                pool: Mutex::new(Pool { idle, missing: 0 }),
                returned: Condvar::new(),
                sessions: usize::from(sessions),
            }),
            Err(error) => {
                machine.keep_failure_evidence();
                let _reaped = machine.teardown();
                Err(ModelGuestError::Start(error))
            }
        }
    }

    /// N: how many calls the guest answers at once.
    #[must_use]
    pub const fn sessions(&self) -> usize {
        self.sessions
    }

    /// Answers one call on a free session (see the module documentation).
    fn answer(&self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
        let request = model_completion_request(call.body)
            .map_err(|_| BrokerRefusal::new(refusals::NOT_SENT))?;
        let started = Instant::now();
        let own_budget = locked(&self.machine).action_budget();
        let deadline = call
            .deadline
            .unwrap_or_else(|| started.checked_add(own_budget).unwrap_or(started));
        let mut session = match self.lease(deadline) {
            None => return Err(BrokerRefusal::new(refusals::BUSY)),
            Some(Lease::Idle(session)) => session,
            Some(Lease::Reopen) => self.reopen(deadline)?,
        };
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .min(own_budget);
        if budget.is_zero() {
            self.give_back(session);
            return Err(BrokerRefusal::new(refusals::NO_ANSWER));
        }
        match session.run_action(&request, budget) {
            Ok(report) => {
                self.give_back(session);
                completion_reply(&report).map_err(|error| BrokerRefusal::new(&error.to_string()))
            }
            Err(_broken) => {
                drop(session);
                self.lose_one();
                Err(BrokerRefusal::new(refusals::NO_ANSWER))
            }
        }
    }

    /// Takes a free session, or the right to reopen a broken one, waiting until `deadline`.
    fn lease(&self, deadline: Instant) -> Option<Lease<M::Transport>> {
        let mut pool = locked(&self.pool);
        loop {
            if let Some(session) = pool.idle.pop() {
                return Some(Lease::Idle(session));
            }
            if let Some(left) = pool.missing.checked_sub(1) {
                pool.missing = left;
                return Some(Lease::Reopen);
            }
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return None;
            }
            pool = self
                .returned
                .wait_timeout(pool, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Opens a session in place of a broken one; on failure the place stays missing.
    fn reopen(&self, deadline: Instant) -> Result<BrokeredSession<M::Transport>, BrokerRefusal> {
        let mut machine = locked(&self.machine);
        let opened = open_session(&mut *machine, Some(deadline));
        drop(machine);
        opened.map_err(|_| {
            self.lose_one();
            BrokerRefusal::new(refusals::UNAVAILABLE)
        })
    }

    /// Returns a working session and wakes one waiting call.
    fn give_back(&self, session: BrokeredSession<M::Transport>) {
        locked(&self.pool).idle.push(session);
        self.returned.notify_one();
    }

    /// Records a broken session and wakes one waiting call, which may reopen it.
    fn lose_one(&self) {
        let mut pool = locked(&self.pool);
        pool.missing = pool.missing.saturating_add(1);
        drop(pool);
        self.returned.notify_one();
    }
}

impl<M: GuestMachine> Drop for ModelGuest<M> {
    fn drop(&mut self) {
        let pool = std::mem::take(
            &mut self
                .pool
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .idle,
        );
        for session in pool {
            session.end();
        }
        let machine = self
            .machine
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let _reaped = machine.teardown();
    }
}

/// The spec of the model guest: the `model-server` target, which routes to the model image and
/// the `model-server` limits profile.
fn model_server_spec() -> TargetSpec {
    TargetSpec {
        target_id: TargetId::model_server(),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::model_server(),
        snapshot: None,
    }
}

/// Opens one agent session to the model guest. Its own model calls are refused: the model
/// guest makes none.
fn open_session<M: GuestMachine>(
    machine: &mut M,
    deadline: Option<Instant>,
) -> Result<BrokeredSession<M::Transport>, StepError> {
    let now = Instant::now();
    let connect_by = now.checked_add(machine.connect_timeout()).unwrap_or(now);
    let transport =
        machine.open_transport(deadline.map_or(connect_by, |limit| limit.min(connect_by)))?;
    BrokeredSession::open(transport, OsFamily::Linux, Box::new(RefusingBroker))
}

/// A broker of one fixture guest: it relays the guest's model calls to the model guest.
struct LocalModelBroker<M: GuestMachine> {
    guest: Arc<ModelGuest<M>>,
}

impl<M: GuestMachine> ModelBroker for LocalModelBroker<M> {
    fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
        self.guest.answer(call)
    }
}

/// The brokers of a local-model run: `.local` fixture guests relay to the model guest; every
/// other guest refuses model calls.
///
/// # Examples
///
/// ```
/// fn sessions<M: luigi_sandbox::guest_session::guest_machine::GuestMachine + 'static>(
///     brokers: &luigi_sandbox::guest_session::model_guest::LocalModelBrokers<M>,
/// ) -> usize {
///     brokers.sessions()
/// }
/// # let _ = sessions::<luigi_sandbox::firecracker::machine::FirecrackerMachine>;
/// ```
pub struct LocalModelBrokers<M: GuestMachine> {
    guest: Arc<ModelGuest<M>>,
}

impl<M: GuestMachine> LocalModelBrokers<M> {
    /// The brokers over a started model guest.
    #[must_use]
    pub fn new(guest: ModelGuest<M>) -> Self {
        Self {
            guest: Arc::new(guest),
        }
    }

    /// N: how many model calls run at once, which is also the per-target concurrency of a
    /// local-model run (ADR-0069).
    #[must_use]
    pub fn sessions(&self) -> usize {
        self.guest.sessions()
    }
}

impl<M: GuestMachine + 'static> ModelBrokerSource for LocalModelBrokers<M>
where
    M::Transport: 'static,
{
    fn broker_for(&self, target_id: &TargetId) -> Box<dyn ModelBroker + Send> {
        if target_id.as_str().ends_with(LOCAL_MODEL_TARGET_SUFFIX) {
            Box::new(LocalModelBroker {
                guest: Arc::clone(&self.guest),
            })
        } else {
            Box::new(RefusingBroker)
        }
    }
}

#[cfg(test)]
mod tests;
