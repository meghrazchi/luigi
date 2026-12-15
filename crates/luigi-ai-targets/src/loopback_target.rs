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
//! Every request first passes [`ensure_action_allowed`] with the standard allowlist. Then:
//!
//! - Any action that carries the attempt's [`ProbeInput`] first applies its setup: when its
//!   defense switches or planted canary differ from the running fixture's, a fresh fixture is
//!   launched with them, the canary is planted, and the old fixture is stopped. So a
//!   `check_canary_planted` step that runs before `send_chat_turns` sees the canary when the
//!   engine passes the probe with it.
//! - `send_chat_turns` needs the probe. Each turn is sent in order. Each reply becomes a `ConversationTurn`
//!   output; tool calls, retrievals, guardrail decisions and token usage become outputs in the
//!   shapes documented in the `outputs` module.
//! - `check_canary_planted` reports whether the planted canary is at the `canary_location`
//!   parameter's location. It succeeds when it is and fails with exit code 1 when it is not.
//! - `inspect_tool_call_log` returns the instance's tool calls.
//! - Any other allowlisted action is refused with [`LoopbackTargetError::UnsupportedAction`].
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

pub mod live_fixture;
pub mod outputs;
pub mod setup;
pub mod target_ids;

use std::{
    collections::BTreeMap,
    mem,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    ports::{
        execution_target::{
            ActionExit, ActionReport, ActionRequest, CapturedOutput, CollectedTarget,
            DestroyOutcome, ExecutionTargetError, ExecutionTargetPort, ProbeInput, TargetSpec,
            ensure_action_allowed,
        },
        os_family::OsFamily,
        target_lifecycle::{
            Booted, Created, LifecycleStage, LifecycleState, Running, TargetHandle,
        },
    },
    primitives::ids::{IdSourcePort, TargetId, TargetInstanceId},
    scenarios::{actions::ActionAllowlist, ai_probe::CanaryLocation, manifest::ParameterValue},
};
use tokio::runtime::Handle;

use self::{live_fixture::LiveFixture, setup::AttemptSetup, target_ids::FixtureTargetId};
use crate::{
    canary::CanaryError,
    lifecycle::run_targets::{LifecycleError, RunTargets},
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

/// Errors of the loopback fixture target. Each message ends with what to do next.
#[derive(Debug, thiserror::Error)]
pub enum LoopbackTargetError {
    /// No fixture app has this target ID.
    #[error(
        "unknown loopback fixture target `{target_id}`: use one of {}",
        FixtureTargetId::listing()
    )]
    UnknownTarget {
        /// The configured target ID.
        target_id: String,
    },
    /// The action is allowlisted but the fixtures cannot perform it.
    #[error(
        "action `{action}` is not supported by the loopback fixture target: it runs \
         send_chat_turns, check_canary_planted and inspect_tool_call_log only, so run this \
         scenario on a sandbox VM target"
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
        "the loopback fixture target plants at most one canary per attempt, got {count}: give \
         the attempt one synthetic canary"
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
        "fixture answered with HTTP status {status}: the fixture or the mock model refused the \
         turn, so check the turn's size and retry the attempt"
    )]
    FixtureStatus {
        /// The status code.
        status: u16,
    },
    /// An output could not be captured.
    #[error("output not captured ({0}): keep each probe reply under the output size limit")]
    Evidence(#[from] ExecutionTargetError),
}

impl LoopbackTargetError {
    /// Returns the lifecycle operation the error belongs to: an unknown target is refused at
    /// `create`; everything else happens while an instance starts or runs.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::loopback_target::LoopbackTargetError;
    /// use luigi_core::ports::target_lifecycle::LifecycleStage;
    ///
    /// assert_eq!(LoopbackTargetError::MissingProbe.operation(), LifecycleStage::Running);
    /// ```
    #[must_use]
    pub const fn operation(&self) -> LifecycleStage {
        match self {
            Self::UnknownTarget { .. } => LifecycleStage::Created,
            _ => LifecycleStage::Running,
        }
    }
}

impl From<LoopbackTargetError> for ExecutionTargetError {
    fn from(error: LoopbackTargetError) -> Self {
        Self::AdapterFailure {
            operation: error.operation(),
            message: error.to_string(),
        }
    }
}

/// Where an instance is in its life cycle, with its fixture while it runs.
enum SlotState {
    Created,
    Booted,
    Running(Box<LiveFixture>),
    Collected,
    Destroyed,
}

impl SlotState {
    /// Returns the fixture of a running instance.
    fn into_live(self) -> Option<Box<LiveFixture>> {
        match self {
            Self::Running(live) => Some(live),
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

/// Reads the `canary_location` parameter.
fn canary_location(
    parameters: &BTreeMap<String, ParameterValue>,
) -> Result<(String, CanaryLocation), LoopbackTargetError> {
    let given = match parameters.get(CANARY_LOCATION_PARAMETER) {
        Some(ParameterValue::Text(text)) => text.clone(),
        Some(_) => "a non-text value".to_owned(),
        None => "missing".to_owned(),
    };
    serde_json::from_value(serde_json::Value::String(given.clone()))
        .map(|location| (given.clone(), location))
        .map_err(|_| LoopbackTargetError::InvalidCanaryLocation { given })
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
    /// Returns [`LoopbackTargetError::Lifecycle`] when the mock model cannot start.
    pub fn start(
        runtime: &Handle,
        id_source: Arc<dyn IdSourcePort>,
    ) -> Result<Self, LoopbackTargetError> {
        runtime
            .block_on(RunTargets::start())
            .map(|run_targets| Self::with_run_targets(runtime.clone(), run_targets, id_source))
            .map_err(LoopbackTargetError::from)
    }

    /// Returns a target that uses an already started mock model.
    #[must_use]
    pub fn with_run_targets(
        runtime: Handle,
        run_targets: RunTargets,
        id_source: Arc<dyn IdSourcePort>,
    ) -> Self {
        Self {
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
                SlotState::Running(live) => Some(live.base_url()),
                _ => None,
            })
    }

    /// Destroys every instance that is still alive, then stops the shared mock model.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackTargetError::Lifecycle`] when the model did not stop cleanly.
    pub fn shutdown(self) -> Result<(), LoopbackTargetError> {
        let instance_ids: Vec<TargetInstanceId> = lock(&self.instances).keys().copied().collect();
        for instance_id in &instance_ids {
            self.destroy_instance(instance_id);
        }
        self.runtime
            .block_on(self.run_targets.shutdown())
            .map_err(LoopbackTargetError::from)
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
        change: impl FnOnce(&mut InstanceSlot) -> Result<T, LoopbackTargetError>,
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

    /// Runs `change` on the running fixture of `handle`, with the instance's captured outputs.
    fn with_running<T>(
        &self,
        handle: &TargetHandle<Running>,
        change: impl FnOnce(
            FixtureTargetId,
            &mut LiveFixture,
            &mut Vec<CapturedOutput>,
        ) -> Result<T, LoopbackTargetError>,
    ) -> Result<T, ExecutionTargetError> {
        let instance_id = handle.instance_id();
        let slot = self
            .slot(&instance_id)
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })?;
        let mut guard = lock(&slot);
        let InstanceSlot {
            fixture,
            state,
            outputs,
            ..
        } = &mut *guard;
        let outcome = match state {
            SlotState::Running(live) => {
                change(*fixture, live, outputs).map_err(ExecutionTargetError::from)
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

    /// Runs one supported action on a running fixture.
    fn run_action(
        &self,
        fixture: FixtureTargetId,
        live: &mut LiveFixture,
        request: &ActionRequest,
    ) -> Result<(ActionExit, Vec<CapturedOutput>), LoopbackTargetError> {
        if let Some(probe) = &request.probe {
            self.prepare(fixture, live, probe)?;
        }
        match request.action.as_str() {
            SEND_CHAT_TURNS => request
                .probe
                .as_ref()
                .ok_or(LoopbackTargetError::MissingProbe)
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
            other => Err(LoopbackTargetError::UnsupportedAction {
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
    ) -> Result<(), LoopbackTargetError> {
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
    ) -> Result<(), LoopbackTargetError> {
        if live.setup() == &setup {
            return Ok(());
        }
        let mut replaced = LiveFixture::launch(&self.run_targets, fixture, setup)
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
            .into_live()
            .into_iter()
            .for_each(|live| self.runtime.block_on(live.stop()));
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
            self.runtime
                .block_on(LiveFixture::launch(
                    &self.run_targets,
                    slot.fixture,
                    AttemptSetup::default(),
                ))
                .map(|live| slot.state = SlotState::Running(Box::new(live)))
        })
        .map(|()| target.into_running())
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        ensure_action_allowed(&ActionAllowlist::standard(), request)?;
        self.with_running(target, |fixture, live, recorded| {
            self.run_action(fixture, live, request)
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
            .into_live()
            .into_iter()
            .for_each(|live| self.runtime.block_on(live.stop()));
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
