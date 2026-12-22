//! The AI action handlers of a guest and the state they share.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

use luigi_core::{
    execution::guest_routing::LimitsProfile,
    ports::execution_target::{
        ActionExit, ActionRequest, CapturedOutput, model_failure::ModelFailureReport,
    },
    results::evidence::EvidenceKind,
    scenarios::actions::ActionName,
};
use luigi_guest_agent::dispatch::{
    dispatcher::NamedHandler,
    handler::{ActionContext, ActionHandler, DispatchError, EvidenceSink, NoModelCalls},
};
use tokio::runtime::Handle;

use super::model_relay::{RelaySlot, RunningRelay, relay_queue, start_model_relay};
use crate::{
    fixture_runtime::{
        CHECK_CANARY_PLANTED, FixtureRuntime, FixtureRuntimeError, FixtureSession,
        INSPECT_TOOL_CALL_LOG, SEND_CHAT_TURNS, target_ids::FixtureTargetId,
    },
    fixtures::model_failure::ModelFailure,
    guest::model_server::DEFAULT_REQUEST_TIMEOUT,
    lifecycle::run_targets::{FixtureLauncher, RunTargets},
    net::loopback::ServerError,
};

/// The three actions an AI guest serves. Every one is on the standard allowlist.
pub const AI_FIXTURE_ACTIONS: [&str; 3] =
    [SEND_CHAT_TURNS, CHECK_CANARY_PLANTED, INSPECT_TOOL_CALL_LOG];

/// The exit code of an action the fixtures could not run; its `Log` output says why.
pub const FIXTURE_ERROR_EXIT_CODE: i32 = 2;

/// How long a fixture of a brokered guest waits for one model call.
///
/// A little longer than the model guest waits for `llama-server`, so the model guest's own
/// answer, or its timeout, comes back first. The 10 s default of the mock cut CPU inference
/// short (ADR-0069).
pub const BROKERED_MODEL_CALL_TIMEOUT: Duration =
    DEFAULT_REQUEST_TIMEOUT.saturating_add(Duration::from_secs(5));

/// How long the probe in a brokered guest waits for one request to its fixture.
///
/// It ends 20 s before the `ai-fixture-local` action limit, so the fixture's reason reaches the
/// log before the host stops the action.
pub const BROKERED_FIXTURE_REQUEST_TIMEOUT: Duration = LimitsProfile::AiFixtureLocal
    .limits()
    .action_timeout
    .saturating_sub(Duration::from_secs(20));

/// Where the fixtures of an AI guest send their model calls.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::guest::handlers::GuestModel;
///
/// let brokered = GuestModel::Brokered { model: "luigi-mock-1".to_owned() };
/// assert_ne!(brokered, GuestModel::InGuestMock);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestModel {
    /// The mock LLM runs inside the guest, on the guest's own `127.0.0.1` (Phase 2c-1). No model
    /// call leaves the guest.
    InGuestMock,
    /// Every model call goes to the host as a protocol v2 model call, through a relay on the
    /// guest's `127.0.0.1` (Phase 2c-2, ADR-0068 d). `model` is the model name the fixtures put
    /// in their requests.
    Brokered {
        /// The model name of the requests.
        model: String,
    },
}

/// Errors of an AI guest. Each message ends with what to do next.
#[derive(Debug, thiserror::Error)]
pub enum GuestError {
    /// The fixture core failed; its message says what to do.
    #[error(transparent)]
    Fixture(#[from] FixtureRuntimeError),
    /// The model relay did not start.
    #[error(
        "the model relay of the AI guest did not start ({0}): check that 127.0.0.1 networking \
         is available in the guest"
    )]
    Relay(#[from] ServerError),
    /// The guest was shut down, or an action thread stopped without a result.
    #[error("the AI guest has stopped: restore a fresh guest for the next attempt")]
    Stopped,
}

impl GuestError {
    /// The fixed reason of a fixture's failed model call, if this is one.
    const fn model_failure(&self) -> Option<ModelFailure> {
        match self {
            Self::Fixture(error) => error.model_failure(),
            Self::Relay(_) | Self::Stopped => None,
        }
    }
}

/// What keeps the model endpoint of a guest running. It is only held, never read: dropping it
/// stops the server.
#[expect(dead_code, reason = "the servers are held only to keep them running")]
enum ModelServer {
    /// The in-guest mock model and its launcher.
    Mock(Box<RunTargets>),
    /// The relay of a brokered guest.
    Relay(RunningRelay),
}

/// The state the handlers of one guest share: the fixture core, the one fixture session and
/// the model endpoint.
struct GuestState {
    core: FixtureRuntime,
    session: Mutex<Option<FixtureSession>>,
    model_server: Mutex<Option<ModelServer>>,
    relay: Option<RelaySlot>,
}

/// Locks a mutex. A poisoned lock is recovered, so no panic path exists.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl GuestState {
    /// Runs one action on the session and returns how it ended and what it captured.
    fn execute(
        &self,
        request: &ActionRequest,
    ) -> Result<(ActionExit, Vec<CapturedOutput>), GuestError> {
        let mut guard = lock(&self.session);
        let outcome = guard.as_mut().map_or(Err(GuestError::Stopped), |session| {
            self.core
                .run_action(session, request)
                .map_err(GuestError::from)
        });
        drop(guard);
        outcome
    }

    /// Runs the action on a worker thread and answers the relayed model calls of its fixtures
    /// through `context` until the worker is done.
    fn execute_brokered(
        &self,
        slot: &RelaySlot,
        request: &ActionRequest,
        context: &mut dyn ActionContext,
    ) -> Result<(ActionExit, Vec<CapturedOutput>), GuestError> {
        let (sender, receiver) = relay_queue();
        slot.install(&sender);
        thread::scope(|scope| {
            let worker = scope.spawn(move || {
                let outcome = self.execute(request);
                // The queue closes once the worker and every relayed call let go of it.
                drop(sender);
                outcome
            });
            for call in &receiver {
                let answer = context.model_call(&call.body);
                call.answer(answer);
            }
            worker.join().unwrap_or(Err(GuestError::Stopped))
        })
    }

    /// Runs an action with the model port of `context` and emits each captured output as one
    /// piece of evidence. A fixture error ends the action with [`FIXTURE_ERROR_EXIT_CODE`] and
    /// a `Log` output with the error text. When the fixture named a fixed model failure reason,
    /// an `Event` output also reports it, so the engine retries the attempt (ADR-0075 c).
    fn run_action(
        &self,
        request: &ActionRequest,
        context: &mut dyn ActionContext,
    ) -> Result<ActionExit, DispatchError> {
        let outcome = self.relay.as_ref().map_or_else(
            || self.execute(request),
            |slot| self.execute_brokered(slot, request, context),
        );
        match outcome {
            Ok((exit, outputs)) => outputs
                .iter()
                .try_for_each(|output| context.emit(output.kind(), output.content()))
                .map(|()| exit),
            Err(error) => {
                let report = error.model_failure().and_then(|reason| {
                    ModelFailureReport::new(reason.code())
                        .and_then(|report| report.to_output().ok())
                });
                context
                    .emit(EvidenceKind::Log, error.to_string().as_bytes())
                    .and_then(|()| {
                        report
                            .iter()
                            .try_for_each(|output| context.emit(output.kind(), output.content()))
                    })
                    .map(|()| ActionExit::Failed {
                        code: FIXTURE_ERROR_EXIT_CODE,
                    })
            }
        }
    }
}

/// The handler of one AI action. It runs only the action it was registered for.
struct FixtureActionHandler {
    action: &'static str,
    state: Arc<GuestState>,
}

impl ActionHandler for FixtureActionHandler {
    fn run(
        &self,
        request: &ActionRequest,
        sink: &mut dyn EvidenceSink,
    ) -> Result<ActionExit, DispatchError> {
        self.run_in_context(request, &mut NoModelCalls::new(sink))
    }

    fn run_in_context(
        &self,
        request: &ActionRequest,
        context: &mut dyn ActionContext,
    ) -> Result<ActionExit, DispatchError> {
        if request.action.as_str() != self.action {
            return Err(DispatchError::NotAllowlisted {
                action: request.action.as_str().to_owned(),
            });
        }
        self.state.run_action(request, context)
    }
}

/// One AI guest: a fixture app, its model endpoint and the handlers of the `ai-fixture` role.
///
/// A guest serves one fixture app, named when it starts, so the host restores a fresh guest
/// per attempt and fixture state never crosses attempts (ADR-0047, ADR-0068 c). Every action
/// of the guest works on the same fixture session, so a `check_canary_planted` before
/// `send_chat_turns` and an `inspect_tool_call_log` after it see the same fixture.
///
/// Like the loopback target, the handlers drive the async fixtures with
/// [`Handle::block_on`], so they run on plain threads, as the guest agent's session does.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
/// use luigi_ai_targets::guest::handlers::{AiFixtureGuest, GuestModel};
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
///
/// let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
/// let guest =
///     AiFixtureGuest::start(runtime.handle(), FixtureTargetId::Chatbot, &GuestModel::InGuestMock)?;
/// let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
/// dispatcher.register_all(guest.handlers())?;
/// assert_eq!(dispatcher.handler_count(), 3);
/// drop(dispatcher);
/// guest.shutdown();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AiFixtureGuest {
    state: Arc<GuestState>,
}

impl AiFixtureGuest {
    /// Starts the model endpoint on the guest's `127.0.0.1` and launches a fresh session of
    /// `fixture` with every defense switch off and no canary.
    ///
    /// Call it from a plain thread, never from an async task.
    ///
    /// # Errors
    ///
    /// Returns [`GuestError::Fixture`] when the mock model or the fixture cannot start and
    /// [`GuestError::Relay`] when the relay cannot start.
    pub fn start(
        runtime: &Handle,
        fixture: FixtureTargetId,
        model: &GuestModel,
    ) -> Result<Self, GuestError> {
        let endpoint = match model {
            GuestModel::InGuestMock => runtime
                .block_on(RunTargets::start())
                .map_err(FixtureRuntimeError::from)
                .map_err(GuestError::from)
                .map(|targets| {
                    let launcher = targets.launcher();
                    (launcher, ModelServer::Mock(Box::new(targets)), None)
                }),
            GuestModel::Brokered { model } => runtime
                .block_on(start_model_relay())
                .map_err(GuestError::from)
                .map(|relay| {
                    let launcher = FixtureLauncher::for_model_url(relay.base_url(), model.clone())
                        .with_timeouts(
                            BROKERED_MODEL_CALL_TIMEOUT,
                            BROKERED_FIXTURE_REQUEST_TIMEOUT,
                        );
                    let slot = relay.slot();
                    (launcher, ModelServer::Relay(relay), Some(slot))
                }),
        };
        endpoint.and_then(|(launcher, model_server, relay)| {
            let core = FixtureRuntime::new(runtime.clone(), launcher);
            core.launch(fixture)
                .map_err(GuestError::from)
                .map(|session| Self {
                    state: Arc::new(GuestState {
                        core,
                        session: Mutex::new(Some(session)),
                        model_server: Mutex::new(Some(model_server)),
                        relay,
                    }),
                })
        })
    }

    /// Returns the handlers of the `ai-fixture` role, one per action in
    /// [`AI_FIXTURE_ACTIONS`], for `GuestPlatform::role_handlers` of the `ai-fixture` role. They
    /// all share this guest's fixture session.
    #[must_use]
    pub fn handlers(&self) -> Vec<NamedHandler> {
        AI_FIXTURE_ACTIONS
            .iter()
            .filter_map(|action| ActionName::new(*action).ok().map(|name| (*action, name)))
            .map(|(action, name)| {
                let handler = FixtureActionHandler {
                    action,
                    state: Arc::clone(&self.state),
                };
                let boxed: Box<dyn ActionHandler> = Box::new(handler);
                (name, boxed)
            })
            .collect()
    }

    /// Stops the fixture and the model endpoint. Handlers that are still registered then end
    /// every action with [`GuestError::Stopped`].
    pub fn shutdown(self) {
        let session = lock(&self.state.session).take();
        let () = session.map_or((), |session| self.state.core.stop(session));
        // Dropping a server signals its shutdown; the guest is going away, so nobody waits.
        drop(lock(&self.state.model_server).take());
    }
}

#[cfg(test)]
mod tests;
