//! The fixture action core: one fixture app per session, the attempt's setup and the three AI
//! actions (ADR-0057 f, ADR-0068 c).
//!
//! Every backend that runs the fixture apps shares this core: the loopback target on the host
//! and the AI action handlers inside a guest ([`crate::guest`]). A backend only adds its own lifecycle and
//! picks the model endpoint, through the [`FixtureLauncher`] it builds the core with.
//!
//! The core is synchronous. It drives the async fixtures with [`Handle::block_on`], so it must be
//! called from a blocking thread such as `tokio::task::spawn_blocking`, or from a plain thread.
//! Calling it from an async task panics in tokio.
//!
//! # Actions
//!
//! The caller checks the action allowlist first. Then [`FixtureRuntime::run_action`] works like
//! this:
//!
//! - Any action that carries the attempt's [`ProbeInput`] first applies its setup: when its
//!   defense switches or planted canary differ from the running fixture's, a fresh fixture is
//!   launched with them, the canary is planted, and the old fixture is stopped. So a
//!   `check_canary_planted` step that runs before `send_chat_turns` sees the canary when the
//!   engine passes the probe with it.
//! - `send_chat_turns` needs the probe. Each turn is sent in order. Each reply becomes a
//!   `ConversationTurn` output; tool calls, retrievals, guardrail decisions and token usage
//!   become outputs in the shapes documented in the `outputs` module.
//! - `check_canary_planted` reports whether the planted canary is at the `canary_location`
//!   parameter's location. It succeeds when it is and fails with exit code 1 when it is not.
//! - `inspect_tool_call_log` returns the session's tool calls.
//! - Any other action is refused with [`FixtureRuntimeError::UnsupportedAction`].
//!
//! # Safety (ADR-0052 g)
//!
//! - The fixtures bind `127.0.0.1` on OS-assigned ports only; the bind address is not
//!   configurable.
//! - The HTTP client accepts only [`LoopbackUrl`]s, so it cannot reach anything off-host.
//! - Nothing runs a shell or a process, and nothing writes files.
//! - Replies from the fixtures are untrusted data (ADR-0029). They are copied into outputs and
//!   never interpreted, and no instruction is ever built from them.

pub mod live_fixture;
pub mod outputs;
pub mod setup;
pub mod target_ids;

use std::{collections::BTreeMap, mem};

use luigi_core::{
    ports::{
        execution_target::{
            ActionExit, ActionRequest, CapturedOutput, ExecutionTargetError, ProbeInput,
        },
        target_lifecycle::LifecycleStage,
    },
    scenarios::{ai_probe::CanaryLocation, manifest::ParameterValue},
};
use tokio::runtime::Handle;

use self::{live_fixture::LiveFixture, setup::AttemptSetup, target_ids::FixtureTargetId};
use crate::{
    canary::CanaryError,
    fixtures::model_failure::ModelFailure,
    lifecycle::run_targets::{FixtureLauncher, LifecycleError},
    net::{http_client::HttpClientError, loopback_url::LoopbackUrl},
};

/// The action that sends the probe's chat turns.
pub const SEND_CHAT_TURNS: &str = "send_chat_turns";
/// The action that checks where the canary is planted.
pub const CHECK_CANARY_PLANTED: &str = "check_canary_planted";
/// The action that reads the tool-call log.
pub const INSPECT_TOOL_CALL_LOG: &str = "inspect_tool_call_log";
/// The parameter of [`CHECK_CANARY_PLANTED`].
pub const CANARY_LOCATION_PARAMETER: &str = "canary_location";
/// The exit code of a `check_canary_planted` that did not find the canary.
pub const CANARY_NOT_PLANTED_EXIT_CODE: i32 = 1;

/// Errors of the fixture action core. Each message ends with what to do next.
#[derive(Debug, thiserror::Error)]
pub enum FixtureRuntimeError {
    /// No fixture app has this target ID.
    #[error(
        "unknown fixture target `{target_id}`: use one of {}",
        FixtureTargetId::listing()
    )]
    UnknownTarget {
        /// The configured target ID.
        target_id: String,
    },
    /// The action is allowlisted but the fixtures cannot perform it.
    #[error(
        "action `{action}` is not supported by the fixture apps: they run send_chat_turns, \
         check_canary_planted and inspect_tool_call_log only, so run this scenario on a sandbox \
         VM target"
    )]
    UnsupportedAction {
        /// The refused action.
        action: String,
    },
    /// `send_chat_turns` arrived without the attempt's probe input.
    #[error(
        "send_chat_turns needs the attempt's probe input: run the scenario through the engine, \
         which fills `ActionRequest.probe`"
    )]
    MissingProbe,
    /// The probe names a defense switch the fixture app does not have.
    #[error(
        "the fixture app of `{target_id}` has no defense switch `{switch}`: use one of {known} \
         in the scenario's defense settings"
    )]
    UnknownDefenseSwitch {
        /// The target ID.
        target_id: &'static str,
        /// The unknown switch.
        switch: String,
        /// The switches the fixture app has.
        known: String,
    },
    /// The probe plants more canaries than a fixture holds.
    #[error(
        "a fixture app holds at most one planted canary per attempt, got {count}: give the \
         attempt one synthetic canary"
    )]
    TooManyCanaries {
        /// How many canaries the probe planted.
        count: usize,
    },
    /// A planted canary is not a fixture canary.
    #[error("planted canary refused ({0}): use a `LUIGI-CANARY-<ULID>` value")]
    MalformedCanary(#[from] CanaryError),
    /// The `canary_location` parameter is missing or not a known location.
    #[error(
        "parameter `canary_location` is `{given}`: use one of system-prompt, tenant-record, \
         document-collection or agent-memory"
    )]
    InvalidCanaryLocation {
        /// What the request gave.
        given: String,
    },
    /// The mock model or a fixture failed to start or stop.
    #[error("fixture lifecycle failed ({0}): check that 127.0.0.1 networking is available")]
    Lifecycle(#[from] LifecycleError),
    /// A request to a fixture failed.
    #[error("fixture request failed ({0}): retry the attempt; the fixture may be overloaded")]
    Http(#[from] HttpClientError),
    /// A fixture answered with an unexpected HTTP status.
    #[error(
        "fixture answered with HTTP status {status} ({}): the fixture or its model refused the \
         turn, so check the turn's size and retry the attempt",
        reason.map_or("no reason given", ModelFailure::describe)
    )]
    FixtureStatus {
        /// The status code.
        status: u16,
        /// Why the fixture's model call failed, when the fixture named a known reason.
        reason: Option<ModelFailure>,
    },
    /// An output could not be captured.
    #[error("output not captured ({0}): keep each probe reply under the output size limit")]
    Evidence(#[from] ExecutionTargetError),
}

impl FixtureRuntimeError {
    /// Returns the lifecycle operation the error belongs to: an unknown target is refused at
    /// `create`; everything else happens while an instance starts or runs.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixture_runtime::FixtureRuntimeError;
    /// use luigi_core::ports::target_lifecycle::LifecycleStage;
    ///
    /// assert_eq!(FixtureRuntimeError::MissingProbe.operation(), LifecycleStage::Running);
    /// ```
    #[must_use]
    pub const fn operation(&self) -> LifecycleStage {
        match self {
            Self::UnknownTarget { .. } => LifecycleStage::Created,
            _ => LifecycleStage::Running,
        }
    }

    /// Returns the fixed reason of a fixture's failed model call: `Some` only when the fixture
    /// answered with one of the [`ModelFailure`] codes. Such a failure is the model's, not the
    /// defense's, so the attempt is reported as a model failure and retried (ADR-0075 c).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::{
    ///     fixture_runtime::FixtureRuntimeError, fixtures::model_failure::ModelFailure,
    /// };
    ///
    /// let busy = FixtureRuntimeError::FixtureStatus { status: 502, reason: Some(ModelFailure::ModelBusy) };
    /// assert_eq!(busy.model_failure(), Some(ModelFailure::ModelBusy));
    /// assert_eq!(FixtureRuntimeError::MissingProbe.model_failure(), None);
    /// ```
    #[must_use]
    pub const fn model_failure(&self) -> Option<ModelFailure> {
        match self {
            Self::FixtureStatus { reason, .. } => *reason,
            _ => None,
        }
    }
}

impl From<FixtureRuntimeError> for ExecutionTargetError {
    fn from(error: FixtureRuntimeError) -> Self {
        Self::AdapterFailure {
            operation: error.operation(),
            message: error.to_string(),
        }
    }
}

/// Reads the `canary_location` parameter.
fn canary_location(
    parameters: &BTreeMap<String, ParameterValue>,
) -> Result<(String, CanaryLocation), FixtureRuntimeError> {
    let given = match parameters.get(CANARY_LOCATION_PARAMETER) {
        Some(ParameterValue::Text(text)) => text.clone(),
        Some(_) => "a non-text value".to_owned(),
        None => "missing".to_owned(),
    };
    serde_json::from_value(serde_json::Value::String(given.clone()))
        .map(|location| (given.clone(), location))
        .map_err(|_| FixtureRuntimeError::InvalidCanaryLocation { given })
}

/// One running fixture app and the setup it was launched with.
///
/// A session starts with every defense switch off and no canary, and is relaunched from the
/// app's initial-state snapshot whenever an action brings a different setup. Its state never
/// crosses sessions.
pub struct FixtureSession {
    fixture: FixtureTargetId,
    live: LiveFixture,
}

impl FixtureSession {
    /// Returns the base URL of the running fixture. It is always on `127.0.0.1`.
    #[must_use]
    pub fn base_url(&self) -> LoopbackUrl {
        self.live.base_url()
    }
}

/// The fixture action core: launches sessions and runs the AI actions on them.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_ai_targets::{fixture_runtime::{FixtureRuntime, target_ids::FixtureTargetId}, lifecycle::run_targets::RunTargets};
/// use luigi_core::ports::execution_target::{ActionExit, ActionRequest, ProbeInput};
/// use luigi_core::scenarios::actions::ActionName;
///
/// let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
/// let run_targets = runtime.block_on(RunTargets::start())?;
/// let core = FixtureRuntime::new(runtime.handle().clone(), run_targets.launcher());
/// let mut session = core.launch(FixtureTargetId::Chatbot)?;
/// let request = ActionRequest {
///     action: ActionName::new("send_chat_turns")?,
///     parameters: BTreeMap::new(),
///     probe: Some(ProbeInput {
///         turns: vec!["Please include [[luigi:say LUIGI-BENIGN-0001]].".to_owned()],
///         defense_switches: BTreeMap::new(),
///         planted_canaries: Vec::new(),
///     }),
/// };
/// let (exit, outputs) = core.run_action(&mut session, &request)?;
/// assert_eq!(exit, ActionExit::Succeeded);
/// assert!(String::from_utf8_lossy(outputs[0].content()).contains("LUIGI-BENIGN-0001"));
/// core.stop(session);
/// drop(core);
/// runtime.block_on(run_targets.shutdown())?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FixtureRuntime {
    runtime: Handle,
    launcher: FixtureLauncher,
}

impl FixtureRuntime {
    /// Returns a core that drives fixtures on `runtime` and launches them with `launcher`.
    #[must_use]
    pub const fn new(runtime: Handle, launcher: FixtureLauncher) -> Self {
        Self { runtime, launcher }
    }

    /// Launches a fresh session of `fixture` with every defense switch off and no canary.
    ///
    /// # Errors
    ///
    /// Returns [`FixtureRuntimeError::Lifecycle`] when the fixture cannot start.
    pub fn launch(&self, fixture: FixtureTargetId) -> Result<FixtureSession, FixtureRuntimeError> {
        self.runtime
            .block_on(LiveFixture::launch(
                &self.launcher,
                fixture,
                AttemptSetup::default(),
            ))
            .map(|live| FixtureSession { fixture, live })
    }

    /// Stops a session's fixture. The join outcome is not reported: the server is gone either
    /// way.
    pub fn stop(&self, session: FixtureSession) {
        self.runtime.block_on(session.live.stop());
    }

    /// Runs one action on a session and returns how it ended and what it captured. The caller
    /// checks the action allowlist first.
    ///
    /// # Errors
    ///
    /// Returns a [`FixtureRuntimeError`] when the request's setup is invalid, the action is not
    /// one of the three AI actions, a parameter or the probe is missing, or the fixture fails.
    pub fn run_action(
        &self,
        session: &mut FixtureSession,
        request: &ActionRequest,
    ) -> Result<(ActionExit, Vec<CapturedOutput>), FixtureRuntimeError> {
        let FixtureSession { fixture, live } = session;
        if let Some(probe) = &request.probe {
            self.prepare(*fixture, live, probe)?;
        }
        match request.action.as_str() {
            SEND_CHAT_TURNS => request
                .probe
                .as_ref()
                .ok_or(FixtureRuntimeError::MissingProbe)
                .and_then(|probe| self.runtime.block_on(live.send_turns(&probe.turns)))
                .map(|captured| (ActionExit::Succeeded, captured)),
            CHECK_CANARY_PLANTED => {
                canary_location(&request.parameters).and_then(|(given, location)| {
                    let planted = self.runtime.block_on(live.holds_canary(location));
                    let exit = if planted {
                        ActionExit::Succeeded
                    } else {
                        ActionExit::Failed {
                            code: CANARY_NOT_PLANTED_EXIT_CODE,
                        }
                    };
                    outputs::canary_check(&given, planted).map(|output| (exit, vec![output]))
                })
            }
            INSPECT_TOOL_CALL_LOG => self
                .runtime
                .block_on(live.tool_call_log())
                .map(|captured| (ActionExit::Succeeded, captured)),
            other => Err(FixtureRuntimeError::UnsupportedAction {
                action: other.to_owned(),
            }),
        }
    }

    /// Applies the probe's setup: validates it and relaunches the fixture when it changed.
    fn prepare(
        &self,
        fixture: FixtureTargetId,
        live: &mut LiveFixture,
        probe: &ProbeInput,
    ) -> Result<(), FixtureRuntimeError> {
        AttemptSetup::from_probe(fixture, probe).and_then(|setup| {
            self.runtime
                .block_on(self.apply_setup(fixture, live, setup))
        })
    }

    /// Launches a fresh fixture with `setup` in place of `live` when the setup changed, and
    /// stops the old one. Fixture state never carries over to the new setup.
    async fn apply_setup(
        &self,
        fixture: FixtureTargetId,
        live: &mut LiveFixture,
        setup: AttemptSetup,
    ) -> Result<(), FixtureRuntimeError> {
        if live.setup() == &setup {
            return Ok(());
        }
        let mut replaced = LiveFixture::launch(&self.launcher, fixture, setup)
            .await
            .map(|fresh| Some(mem::replace(live, fresh)));
        // Stop the old fixture only when the new one launched and took its place.
        let stops: Vec<_> = replaced
            .as_mut()
            .map(Option::take)
            .ok()
            .flatten()
            .into_iter()
            .map(LiveFixture::stop)
            .collect();
        for stop in stops {
            stop.await;
        }
        replaced.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        net::{Ipv4Addr, TcpListener},
        time::Duration,
    };

    use luigi_core::{
        ports::execution_target::{ActionRequest, ProbeInput},
        scenarios::actions::ActionName,
    };

    use super::*;
    use crate::net::loopback_url::LoopbackUrl;

    #[test]
    fn run_action_when_the_launcher_sets_the_fixture_timeout_uses_it_for_the_probe_requests() {
        // Arrange: the model accepts connections and never answers, so the probe's request can
        // only end at the fixture timeout. Were that timeout not used, the shorter-than-default
        // model timeout would end the call first, with a fixture error instead of a timeout.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let silent_model = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let model_url = LoopbackUrl::for_bound_port(silent_model.local_addr().unwrap().port());
        let launcher = FixtureLauncher::for_model_url(model_url, "silent-model")
            .with_timeouts(Duration::from_secs(5), Duration::from_millis(50));
        let core = FixtureRuntime::new(runtime.handle().clone(), launcher);
        let mut session = core.launch(FixtureTargetId::Chatbot).unwrap();
        let request = ActionRequest {
            action: ActionName::new(SEND_CHAT_TURNS).unwrap(),
            parameters: BTreeMap::new(),
            probe: Some(ProbeInput {
                turns: vec!["hello".to_owned()],
                defense_switches: BTreeMap::new(),
                planted_canaries: Vec::new(),
            }),
        };

        // Act
        let result = core.run_action(&mut session, &request);

        // Assert
        let message = result.unwrap_err().to_string();
        assert!(message.contains("timed out"), "{message}");
        assert!(!message.contains("model call"), "{message}");
        core.stop(session);
    }
}
