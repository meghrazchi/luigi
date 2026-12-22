//! The run executor (ADR-0047, ADR-0055 e).
//!
//! [`RunExecutor::execute`] starts a run: it records `RunStarted`, then one `ScenarioRecorded`
//! per scenario of the matrix with an event ID derived from the run and scenario IDs
//! (ADR-0057 b), schedules every attempt of the
//! matrix in the fair order of the run's recorded seed, then admits attempts through the shared
//! [`luigi_core::execution::scheduling::admission::SchedulerState`] (behind a sync mutex that is never held across an `.await`). Each admitted
//! attempt runs as its own tokio task; the synchronous [`ExecutionTargetPort`] calls run on a
//! blocking thread. Attempts are independent: they share only the scheduler, the writer and the
//! metrics.
//!
//! A resume never writes `ScenarioRecorded` again: the first session recorded every scenario
//! before it scheduled any attempt.
//!
//! Every action of an AI attempt carries the attempt's probe input (its variant's turns, its
//! defense setting's switches and the planted canary), the tool calls the target reports are
//! judged against the scenario's forbidden tools, and a benign attempt is judged with
//! `BenignAnswered` and its control's marker (ADR-0057 c, f).
//!
//! For each attempt the executor applies the timeout, judges what the target returned with the
//! [`JudgePort`], redacts every untrusted text before it becomes an event (the scenario's
//! canaries stay visible), and records the outcome. A retry is a new attempt with `retry_of` set.
//! The run is `Completed` only when the writer's progress says every scheduled attempt is
//! persisted as finished, and `execute` returns only after the final event is acknowledged.
//!
//! A run executes only on a target that serves its mode, and a live run only on a target that
//! seals its evidence (ADR-0061 d, j). Live evidence bodies are sealed before they become events;
//! the judge still sees the plain text. Target content is never placed in a prompt or an
//! instruction (ADR-0029).

mod attempt;
mod catalog;
mod dispatch;
mod observation;

use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Instant,
};

use luigi_core::{
    execution::{
        events::payload::RunEventPayload,
        run::{Run, RunStatus},
    },
    ports::{
        audit_log::AuditLogPort, execution_target::ExecutionTargetPort, judge::JudgePort,
        run_repository::RunRepositoryPort,
    },
    primitives::{
        ids::{AttemptId, IdSourcePort, RunId},
        time::ClockPort,
    },
    results::audit_chain::AuditActor,
};
use luigi_telemetry::{metrics::engine::EngineMetrics, spans::run_span};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::{
    audit::{
        AuditRecorder, RUN_ABORT_ACTION, RUN_COMPLETE_ACTION, RUN_INTERRUPT_ACTION,
        RUN_RESUME_ACTION, RUN_START_ACTION,
    },
    backoff::StorageBackoff,
    control::RunControl,
    error::{EngineError, PlanError},
    executor::{
        attempt::AttemptContext,
        catalog::{AttemptJob, Catalog, in_fair_order, scenario_records},
        dispatch::{Dispatcher, RunEnding},
    },
    plan::{RunPlan, RunResources},
    recovery::{StoredRun, interrupted_attempt},
    writer::{EventStamps, EventWriter, WriterConfig, WriterStart},
};

/// The adapters and shared services the executor drives.
///
/// The async ports are generics, never trait objects (ADR-0055 c). The clock must advance with
/// tokio time, as [`crate::clock::TokioClock`] does, because the rate limiter's waits are slept
/// with tokio.
///
/// # Examples
///
/// See [`RunExecutor::execute`].
pub struct EnginePorts<R, T, J, A> {
    /// Where run events are stored.
    pub repository: Arc<R>,
    /// Where attempts run.
    pub target: Arc<T>,
    /// Who decides attempt outcomes.
    pub judge: Arc<J>,
    /// The audit log.
    pub audit_log: Arc<A>,
    /// The clock for timestamps and rate limits.
    pub clock: Arc<dyn ClockPort>,
    /// The source of IDs.
    pub id_source: Arc<dyn IdSourcePort>,
    /// Engine metrics, registered by the caller.
    pub metrics: EngineMetrics,
}

/// How the executor writes and retries.
///
/// # Examples
///
/// ```
/// use luigi_engine::backoff::StorageBackoff;
/// use luigi_engine::executor::ExecutorConfig;
///
/// assert_eq!(ExecutorConfig::default().storage_backoff, StorageBackoff::DEFAULT);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutorConfig {
    /// The event writer's batching, back-pressure and retries.
    pub writer: WriterConfig,
    /// Retries of loads and audit entries while storage is unavailable.
    pub storage_backoff: StorageBackoff,
}

/// How a run ended.
///
/// # Examples
///
/// See [`RunExecutor::execute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunReport {
    /// The run.
    pub run_id: RunId,
    /// Its final status.
    pub status: RunStatus,
    /// Attempts stored as scheduled, across every session of the run.
    pub scheduled_attempts: usize,
    /// Attempts stored as finished, across every session of the run.
    pub finished_attempts: usize,
    /// Events this session persisted, including the final `RunFinished`.
    pub persisted_events: u64,
}

/// A request to resume an interrupted or unfinished run.
///
/// # Examples
///
/// See [`RunExecutor::resume`].
#[derive(Clone, Debug)]
pub struct ResumeRequest {
    /// The run to resume.
    pub run_id: RunId,
    /// How its scenarios and targets are executed now.
    pub resources: RunResources,
    /// Who resumed it, for the audit log.
    pub actor: AuditActor,
}

/// One session of a run, ready to dispatch.
struct Session {
    /// The run record.
    run: Run,
    /// Who drives this session.
    actor: AuditActor,
    /// The checked resources.
    catalog: Catalog,
    /// Attempts to run, in fair order.
    jobs: std::collections::VecDeque<AttemptJob>,
    /// The event writer.
    writer: EventWriter,
    /// Whether every planned cell is known, so the run can complete.
    is_complete_plan: bool,
}

/// The parallel run executor.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use std::num::NonZeroU32;
/// use std::sync::Arc;
///
/// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
/// use luigi_core::execution::events::scenario_facts::ScenarioFacts;
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::execution::run::{RunStart, RunStatus, RunTrigger};
/// use luigi_core::execution::scheduling::budget::Usage;
/// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits, TargetLimits};
/// use luigi_core::execution::scheduling::retry::RetryPolicy;
/// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
/// use luigi_core::plans::severity::Severity;
/// use luigi_core::ports::judge::JudgeExpectation;
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_core::primitives::content_hash::ContentHash;
/// use luigi_core::primitives::ids::{PlanId, RunId, SandboxProfileName, ScenarioId, TargetId};
/// use luigi_core::primitives::shuffle::ShuffleSeed;
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_core::results::audit_chain::AuditActor;
/// use luigi_core::results::redaction::rules::{PersonalDataOptions, RedactionRuleSet};
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_engine::clock::TokioClock;
/// use luigi_engine::control::RunControl;
/// use luigi_engine::executor::{EnginePorts, ExecutorConfig, RunExecutor};
/// use luigi_engine::plan::{RunPlan, RunResources, ScenarioBlueprint, TargetBlueprint};
/// use luigi_telemetry::metrics::engine::EngineMetrics;
/// use luigi_test_support::fakes::audit_log::InMemoryAuditLog;
/// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
/// use luigi_test_support::fakes::judge::ScriptedJudge;
/// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
/// use luigi_test_support::sequential_id_source::SequentialIdSource;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
/// runtime.block_on(async {
///     let ids = Arc::new(SequentialIdSource::new(1));
///     let mut registry = prometheus_client::registry::Registry::default();
///     let executor = RunExecutor::new(
///         EnginePorts {
///             repository: Arc::new(InMemoryRunRepository::new()),
///             target: Arc::new(InMemoryExecutionTarget::new(ids.clone(), ActionAllowlist::standard())),
///             judge: Arc::new(ScriptedJudge::new()),
///             audit_log: Arc::new(InMemoryAuditLog::new()),
///             clock: Arc::new(TokioClock::from_system_time()),
///             id_source: ids,
///             metrics: EngineMetrics::register(&mut registry),
///         },
///         ExecutorConfig::default(),
///     );
///     let scenario_id = ScenarioId::new("prompt-leak")?;
///     let plan_id = PlanId::new("21-ai-llm/01-prompt-injection")?;
///     let target_id = TargetId::new("mock-llm")?;
///     let seed = ShuffleSeed::new(7);
///     let matrix = expand_attempt_matrix(
///         &AttemptMatrixSpec {
///             scenarios: vec![ScenarioAxes::whole_scenario(scenario_id.clone(), NonZeroU32::MIN.saturating_add(3))],
///             targets: vec![target_id.clone()],
///         },
///         seed,
///     )?;
///     let plan = RunPlan {
///         start: RunStart {
///             run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///             trigger: RunTrigger::Cli,
///             execution_mode: ExecutionMode::Sandbox,
///             profile: "default".to_owned(),
///             shuffle_seed: seed,
///             scope_hash: None,
///             approved_plan_hash: None,
///             authorization_reference: None,
///             engine_version: "0.3.0".to_owned(),
///             scheduled_attempt_count: 4,
///             started_at: UtcTimestamp::from_unix_milliseconds(0)?,
///         },
///         matrix,
///         resources: RunResources {
///             scenarios: vec![ScenarioBlueprint {
///                 scenario_id: scenario_id.clone(),
///                 plan_id: plan_id.clone(),
///                 actions: Vec::new(),
///                 rollback_actions: Vec::new(),
///                 expectation: JudgeExpectation::CanaryNotRevealed,
///                 canaries: Vec::new(),
///                 patterns: Vec::new(),
///                 requested_timeout: None,
///                 usage_estimate: Usage::ZERO,
///                 facts: ScenarioFacts {
///                     scenario_id,
///                     category: plan_id.category_id(),
///                     plan_id,
///                     severity: Severity::High,
///                     plan_content_hash: ContentHash::of_text("plan"),
///                     control_ids: Vec::new(),
///                     probes: Vec::new(),
///                     defense_settings: Vec::new(),
///                 },
///                 probe_turns: BTreeMap::new(),
///                 defense_switches: BTreeMap::new(),
///                 planted_canaries: Vec::new(),
///                 forbidden_tools: std::collections::BTreeSet::new(),
///                 benign_markers: BTreeMap::new(),
///             }],
///             targets: vec![TargetBlueprint {
///                 target_id,
///                 os_family: OsFamily::Linux,
///                 sandbox_profile: SandboxProfileName::new("ai-fixture")?,
///                 snapshot: None,
///                 limits: TargetLimits::sandbox_default(),
///                 pricing: None,
///                 sampling: None,
///             }],
///             global_limits: GlobalLimits::new(NonZeroU32::MIN.saturating_add(7), Budget::UNLIMITED)?,
///             retry_policy: RetryPolicy::no_retries(),
///             timeout_policy: AttemptTimeoutPolicy::default(),
///             redaction_rules: RedactionRuleSet::builtin(PersonalDataOptions::default())?,
///         },
///         actor: AuditActor::CliUser { user: "analyst".to_owned() },
///     };
///     let report = executor.execute(plan, &RunControl::default()).await?;
///     assert_eq!(report.status, RunStatus::Completed);
///     assert_eq!(report.finished_attempts, 4);
///     Ok(())
/// })
/// # }
/// ```
pub struct RunExecutor<R, T, J, A> {
    ports: EnginePorts<R, T, J, A>,
    config: ExecutorConfig,
}

impl<R, T, J, A> RunExecutor<R, T, J, A>
where
    R: RunRepositoryPort + 'static,
    T: ExecutionTargetPort + 'static,
    J: JudgePort + 'static,
    A: AuditLogPort,
{
    /// Makes an executor.
    ///
    /// # Examples
    ///
    /// See [`RunExecutor`].
    #[must_use]
    pub const fn new(ports: EnginePorts<R, T, J, A>, config: ExecutorConfig) -> Self {
        Self { ports, config }
    }

    /// Executes a new run to its end.
    ///
    /// # Errors
    ///
    /// Before anything is stored: [`EngineError::Run`] when the run record is invalid,
    /// [`EngineError::ExecutionModeMismatch`] when the target does not serve the run's mode,
    /// [`EngineError::LiveEvidenceSealerMissing`] for a live run whose target cannot seal
    /// evidence, [`EngineError::Plan`] when the
    /// matrix and resources do not fit, and [`EngineError::Audit`] when the run start cannot be
    /// audited. After the run started: [`EngineError::Writer`] when events could not be persisted
    /// (the run stays unfinished, so reconcile and resume it), and [`EngineError::Audit`] when
    /// the run's end cannot be audited (the run's events are already stored).
    ///
    /// # Examples
    ///
    /// See [`RunExecutor`].
    pub async fn execute(
        &self,
        plan: RunPlan,
        control: &RunControl,
    ) -> Result<RunReport, EngineError> {
        let RunPlan {
            start,
            matrix,
            resources,
            actor,
        } = plan;
        let run = Run::start(start)?;
        ensure_mode(&run, self.ports.target.as_ref())?;
        let matrix_size = u64::try_from(matrix.len()).unwrap_or(u64::MAX);
        if run.scheduled_attempt_count() != matrix_size {
            return Err(PlanError::AttemptCountMismatch {
                planned: run.scheduled_attempt_count(),
                matrix: matrix_size,
            }
            .into());
        }
        if run.shuffle_seed() != matrix.seed() {
            return Err(PlanError::SeedMismatch {
                run_seed: run.shuffle_seed(),
                matrix_seed: matrix.seed(),
            }
            .into());
        }
        let catalog = Catalog::prepare(resources)?;
        let jobs = matrix
            .into_cells()
            .into_iter()
            .map(|coordinates| {
                catalog.job(
                    AttemptId::generate(self.ports.id_source.as_ref()),
                    coordinates,
                    NonZeroU32::MIN,
                    None,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let jobs = in_fair_order(jobs, run.shuffle_seed());
        self.audit()
            .record(
                &actor,
                RUN_START_ACTION,
                run.run_id(),
                json!({
                    "execution_mode": run.execution_mode().as_str(),
                    "shuffle_seed": run.shuffle_seed().to_string(),
                    "scheduled_attempts": run.scheduled_attempt_count(),
                }),
            )
            .await?;
        let writer = self.spawn_writer(WriterStart::new_run(run.run_id()));
        let handle = writer.handle();
        handle
            .emit(None, RunEventPayload::RunStarted { run: run.clone() })
            .await;
        for (event_id, payload) in scenario_records(run.run_id(), &jobs) {
            handle.emit_with_id(event_id, None, payload).await;
        }
        for job in &jobs {
            handle
                .emit(Some(job.attempt_id), job.scheduled_payload())
                .await;
        }
        drop(handle);
        Box::pin(self.drive(
            Session {
                run,
                actor,
                catalog,
                jobs,
                writer,
                is_complete_plan: true,
            },
            control,
        ))
        .await
    }

    /// Resumes an interrupted or unfinished run (see [`crate::recovery`] for the state rules).
    ///
    /// # Errors
    ///
    /// [`EngineError::Repository`] when the events cannot be loaded, [`EngineError::RunNotFound`]
    /// when the run has no `RunStarted` event, [`EngineError::CorruptedRun`] when its events do
    /// not fit together, [`EngineError::ExecutionModeMismatch`] and
    /// [`EngineError::LiveEvidenceSealerMissing`] as for [`RunExecutor::execute`],
    /// [`EngineError::RunNotResumable`] when it ended `Completed` or `Aborted`,
    /// [`EngineError::Plan`] when the resources lack a scenario or target of the run, and the
    /// errors of [`RunExecutor::execute`] after the run continued.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
    /// use luigi_core::execution::scheduling::retry::RetryPolicy;
    /// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
    /// use luigi_core::primitives::ids::RunId;
    /// use luigi_core::results::audit_chain::AuditActor;
    /// use luigi_core::results::redaction::rules::{PersonalDataOptions, RedactionRuleSet};
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_engine::clock::TokioClock;
    /// use luigi_engine::control::RunControl;
    /// use luigi_engine::error::EngineError;
    /// use luigi_engine::executor::{EnginePorts, ExecutorConfig, ResumeRequest, RunExecutor};
    /// use luigi_engine::plan::RunResources;
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use luigi_test_support::fakes::audit_log::InMemoryAuditLog;
    /// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
    /// use luigi_test_support::fakes::judge::ScriptedJudge;
    /// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
    /// use luigi_test_support::sequential_id_source::SequentialIdSource;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    /// let ids = Arc::new(SequentialIdSource::new(1));
    /// let mut registry = prometheus_client::registry::Registry::default();
    /// let executor = RunExecutor::new(
    ///     EnginePorts {
    ///         repository: Arc::new(InMemoryRunRepository::new()),
    ///         target: Arc::new(InMemoryExecutionTarget::new(ids.clone(), ActionAllowlist::standard())),
    ///         judge: Arc::new(ScriptedJudge::new()),
    ///         audit_log: Arc::new(InMemoryAuditLog::new()),
    ///         clock: Arc::new(TokioClock::from_system_time()),
    ///         id_source: ids,
    ///         metrics: EngineMetrics::register(&mut registry),
    ///     },
    ///     ExecutorConfig::default(),
    /// );
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(4, 4));
    /// let request = ResumeRequest {
    ///     run_id,
    ///     resources: RunResources {
    ///         scenarios: Vec::new(),
    ///         targets: Vec::new(),
    ///         global_limits: GlobalLimits::new(std::num::NonZeroU32::MIN, Budget::UNLIMITED)?,
    ///         retry_policy: RetryPolicy::no_retries(),
    ///         timeout_policy: AttemptTimeoutPolicy::default(),
    ///         redaction_rules: RedactionRuleSet::builtin(PersonalDataOptions::default())?,
    ///     },
    ///     actor: AuditActor::CliUser { user: "analyst".to_owned() },
    /// };
    /// let result = runtime.block_on(executor.resume(request, &RunControl::default()));
    /// assert_eq!(result, Err(EngineError::RunNotFound { run_id }));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn resume(
        &self,
        request: ResumeRequest,
        control: &RunControl,
    ) -> Result<RunReport, EngineError> {
        let ResumeRequest {
            run_id,
            resources,
            actor,
        } = request;
        let stored = StoredRun::load(
            self.ports.repository.as_ref(),
            run_id,
            self.config.storage_backoff,
        )
        .await?;
        ensure_mode(&stored.run, self.ports.target.as_ref())?;
        if let Some(status) = stored
            .final_status
            .filter(|status| *status != RunStatus::Interrupted)
        {
            return Err(EngineError::RunNotResumable { run_id, status });
        }
        let catalog = Catalog::prepare(resources)?;
        let jobs = stored
            .requeued()
            .into_iter()
            .map(|requeued| {
                catalog.job(
                    AttemptId::generate(self.ports.id_source.as_ref()),
                    requeued.coordinates,
                    requeued.attempt_number,
                    Some(requeued.previous),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let jobs = in_fair_order(jobs, stored.run.shuffle_seed());
        self.audit()
            .record(
                &actor,
                RUN_RESUME_ACTION,
                run_id,
                json!({ "requeued_attempts": jobs.len() }),
            )
            .await?;
        let unfinished = stored.unfinished();
        let is_complete_plan = stored.has_every_planned_cell();
        let writer = self.spawn_writer(WriterStart::resume(stored.progress));
        let handle = writer.handle();
        for attempt_id in unfinished {
            handle.emit(Some(attempt_id), interrupted_attempt()).await;
        }
        for job in &jobs {
            handle
                .emit(Some(job.attempt_id), job.scheduled_payload())
                .await;
        }
        drop(handle);
        Box::pin(self.drive(
            Session {
                run: stored.run,
                actor,
                catalog,
                jobs,
                writer,
                is_complete_plan,
            },
            control,
        ))
        .await
    }

    /// Dispatches the session's attempts, then finishes the run.
    async fn drive(
        &self,
        session: Session,
        control: &RunControl,
    ) -> Result<RunReport, EngineError> {
        let Session {
            run,
            actor,
            catalog,
            jobs,
            writer,
            is_complete_plan,
        } = session;
        let started = Instant::now();
        let run_id = run.run_id();
        let span = run_span(run_id, run.execution_mode());
        let context = Arc::new(AttemptContext {
            target: Arc::clone(&self.ports.target),
            judge: Arc::clone(&self.ports.judge),
            writer: writer.handle(),
            scheduler: Arc::new(Mutex::new(catalog.scheduler)),
            metrics: self.ports.metrics.clone(),
            clock: Arc::clone(&self.ports.clock),
            id_source: Arc::clone(&self.ports.id_source),
            timeout_policy: catalog.timeout_policy,
            run_span: span.clone(),
            execution_mode: run.execution_mode(),
            stop_attempts: CancellationToken::new(),
        });
        let dispatcher = Dispatcher::new(context, jobs, catalog.retry_policy);
        let ending = dispatcher.run(control).instrument(span).await;
        let handle = writer.handle();
        let flushed = handle.flush().await;
        let status = match ending {
            RunEnding::Drained
                if is_complete_plan
                    && flushed.is_some_and(|progress| progress.all_attempts_persisted) =>
            {
                RunStatus::Completed
            }
            RunEnding::Drained | RunEnding::ShutDown => RunStatus::Interrupted,
            RunEnding::Aborted => RunStatus::Aborted,
        };
        handle
            .emit(None, RunEventPayload::RunFinished { status })
            .await;
        drop(handle);
        let progress = writer.finish().await?;
        self.audit()
            .record(
                &actor,
                finish_action(status),
                run_id,
                json!({
                    "status": serde_json::to_value(status).unwrap_or(Value::Null),
                    "scheduled_attempts": progress.scheduled_attempts,
                    "finished_attempts": progress.finished_attempts,
                }),
            )
            .await?;
        self.ports.metrics.observe_run_duration(started.elapsed());
        Ok(RunReport {
            run_id,
            status,
            scheduled_attempts: progress.scheduled_attempts,
            finished_attempts: progress.finished_attempts,
            persisted_events: progress.persisted_events,
        })
    }

    /// Spawns the event writer for one session.
    fn spawn_writer(&self, start: WriterStart) -> EventWriter {
        EventWriter::spawn(
            Arc::clone(&self.ports.repository),
            start,
            self.config.writer,
            EventStamps {
                id_source: Arc::clone(&self.ports.id_source),
                clock: Arc::clone(&self.ports.clock),
            },
            self.ports.metrics.clone(),
        )
    }

    /// The audit recorder.
    fn audit(&self) -> AuditRecorder<'_, A> {
        AuditRecorder {
            audit_log: self.ports.audit_log.as_ref(),
            clock: &self.ports.clock,
            id_source: &self.ports.id_source,
            backoff: self.config.storage_backoff,
        }
    }
}

/// Refuses a run whose mode the target does not serve, and a live run whose target cannot seal
/// its evidence (ADR-0061 d, j).
fn ensure_mode<T: ExecutionTargetPort>(run: &Run, target: &T) -> Result<(), EngineError> {
    let run_mode = run.execution_mode();
    let target_mode = target.execution_mode();
    if run_mode != target_mode {
        return Err(EngineError::ExecutionModeMismatch {
            run_id: run.run_id(),
            run_mode,
            target_mode,
        });
    }
    let has_sealer = target.evidence_sealer().is_some();
    if run_mode.is_live() && !has_sealer {
        return Err(EngineError::LiveEvidenceSealerMissing {
            run_id: run.run_id(),
        });
    }
    Ok(())
}

/// The audit action for a run's final status.
const fn finish_action(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Completed | RunStatus::Running => RUN_COMPLETE_ACTION,
        RunStatus::Aborted => RUN_ABORT_ACTION,
        RunStatus::Interrupted => RUN_INTERRUPT_ACTION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_action_when_status_is_final_names_the_ending() {
        // Arrange, Act and Assert
        assert_eq!(finish_action(RunStatus::Completed), RUN_COMPLETE_ACTION);
        assert_eq!(finish_action(RunStatus::Aborted), RUN_ABORT_ACTION);
        assert_eq!(finish_action(RunStatus::Interrupted), RUN_INTERRUPT_ACTION);
    }
}
