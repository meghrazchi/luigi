//! The progress and the outcome tally of a run, taken from the events the run stores.
//!
//! [`ObservedRepository`] wraps the run repository the engine writes to. Every batch the store
//! acknowledged is folded into a [`RunTally`], so progress and outcome counts are exactly what is
//! persisted. A batch that is written again after a retry is folded again without effect: the
//! tally keys everything by attempt ID.
//!
//! How progress is shown is the adapter's business: the CLI draws a line on standard error, the
//! MCP server sends progress notifications ([`crate::running::session::RunObserver`]).

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        events::{
            envelope::RunEventEnvelope,
            payload::{AttemptUsage, RunEventPayload},
            progress::RunProgress,
            scenario_facts::DefensePosture,
        },
        outcome::Outcome,
        scheduling::limits::CostMicros,
    },
    ports::run_repository::{AppendReceipt, RunRepositoryError, RunRepositoryPort},
    primitives::ids::{AttemptId, DefenseSettingId, RunId, ScenarioId},
    stats::aggregate::DefenseCounts,
};
use schemars::JsonSchema;
use serde::Serialize;

/// What one stored event changes in the tally.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TallyChange {
    /// The run's start is stored.
    RunStarted,
    /// A scenario's defense postures.
    Postures(ScenarioId, Vec<(DefenseSettingId, DefensePosture)>),
    /// An attempt was scheduled.
    Scheduled {
        attempt_id: AttemptId,
        tally: AttemptTally,
        retry_of: Option<AttemptId>,
    },
    /// An attempt started.
    Started(AttemptId),
    /// An attempt finished, with the usage the budget committed.
    Finished(AttemptId, Outcome, Option<AttemptUsage>),
    /// An attempt was halted by the budget or a safety stop (ADR-0062 5).
    Halted(AttemptId, HaltKind),
}

/// Why the engine halted an attempt before it ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HaltKind {
    /// The budget was reached (`budget_reached:` log line).
    BudgetReached,
    /// A target refused with a safety stop (`safety_stop:` log line).
    SafetyStop,
}

/// The start of the log line of an attempt the budget halted (ADR-0062 5).
pub const BUDGET_REACHED_PREFIX: &str = "budget_reached:";
/// The start of the log line of an attempt a safety stop halted (ADR-0062 5).
pub const SAFETY_STOP_PREFIX: &str = "safety_stop:";

/// What a run used and why attempts were halted, from the stored events.
///
/// # Examples
///
/// ```
/// use luigi_app::progress::RunTally;
///
/// let usage = RunTally::default().usage();
/// assert_eq!((usage.total_tokens, usage.budget_reached, usage.is_estimated), (0, 0, false));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UsageTotals {
    /// Input tokens the targets reported.
    pub input_tokens: u64,
    /// Output tokens the targets reported.
    pub output_tokens: u64,
    /// Tokens committed to the budget.
    pub total_tokens: u64,
    /// Cost committed to the budget, in micro-USD.
    #[schemars(with = "u64")]
    pub cost: CostMicros,
    /// Whether any attempt's usage is its estimate, because the target reported none.
    pub is_estimated: bool,
    /// Attempts halted because the budget was reached.
    pub budget_reached: u64,
    /// Attempts halted by a safety stop.
    pub safety_stops: u64,
}

/// What the tally keeps about one attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AttemptTally {
    probe_kind: ProbeKind,
    scenario_id: ScenarioId,
    defense_setting_id: DefenseSettingId,
    is_started: bool,
    outcome: Option<Outcome>,
}

/// The tally's state behind the lock.
#[derive(Debug, Default)]
struct TallyState {
    has_run_started: bool,
    postures: BTreeMap<(ScenarioId, DefenseSettingId), DefensePosture>,
    attempts: BTreeMap<AttemptId, AttemptTally>,
    retried: BTreeSet<AttemptId>,
    usage: BTreeMap<AttemptId, AttemptUsage>,
    halts: BTreeMap<AttemptId, HaltKind>,
}

/// How far a run got, for the progress line.
///
/// # Examples
///
/// ```
/// use luigi_app::progress::ProgressCounts;
///
/// let counts = ProgressCounts { scheduled: 10, in_flight: 3, finished: 5 };
/// assert_eq!(counts.waiting(), 2);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ProgressCounts {
    /// Attempts stored as scheduled, retries included.
    pub scheduled: u64,
    /// Attempts stored as started and not yet finished.
    pub in_flight: u64,
    /// Attempts stored as finished.
    pub finished: u64,
}

impl ProgressCounts {
    /// Attempts scheduled but not started.
    ///
    /// # Examples
    ///
    /// See [`ProgressCounts`].
    #[must_use]
    pub const fn waiting(&self) -> u64 {
        self.scheduled
            .saturating_sub(self.finished)
            .saturating_sub(self.in_flight)
    }
}

/// What a resume does with the stored attempts of a run (ADR-0034).
///
/// # Examples
///
/// See [`RunTally::resume_counts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumeCounts {
    /// Finished attempts that are kept and never run again.
    pub kept: u64,
    /// Unfinished or interrupted attempts that run again as new attempts.
    pub requeued: u64,
}

/// The final outcomes of a run. Only the last attempt of a retry chain counts (ADR-0057 d).
///
/// # Examples
///
/// ```
/// use luigi_app::progress::OutcomeTally;
/// use luigi_core::execution::outcome::Outcome;
///
/// let tally = OutcomeTally::default();
/// assert_eq!(tally.count(Outcome::ControlHeld), 0);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct OutcomeTally {
    /// Final attempts by outcome.
    pub by_outcome: BTreeMap<&'static str, u64>,
    /// Attempts that were retried, so their own outcome does not count.
    pub retried: u64,
    /// Adversarial attempts.
    pub adversarial: DefenseCounts,
    /// Adversarial attempts under settings with every defense switch on.
    pub defenses_on: DefenseCounts,
    /// Adversarial attempts under settings with every defense switch off.
    pub defenses_off: DefenseCounts,
    /// Benign controls: `failed` counts false refusals.
    pub benign: DefenseCounts,
}

impl OutcomeTally {
    /// Final attempts with `outcome`.
    ///
    /// # Examples
    ///
    /// See [`OutcomeTally`].
    #[must_use]
    pub fn count(&self, outcome: Outcome) -> u64 {
        self.by_outcome
            .get(outcome.as_str())
            .copied()
            .unwrap_or_default()
    }
}

/// The tally of one run, shared by the observed repository and the progress display.
///
/// # Examples
///
/// ```
/// use luigi_app::progress::RunTally;
///
/// let tally = RunTally::default();
/// assert_eq!(tally.progress().scheduled, 0);
/// assert!(!tally.has_run_started());
/// ```
#[derive(Debug, Default)]
pub struct RunTally {
    state: Mutex<TallyState>,
}

impl RunTally {
    /// The state; a panic elsewhere never makes the tally unreadable.
    fn state(&self) -> MutexGuard<'_, TallyState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Folds acknowledged events. Folding the same events again changes nothing.
    ///
    /// # Examples
    ///
    /// See [`ObservedRepository`].
    pub fn record(&self, events: &[RunEventEnvelope]) {
        let changes: Vec<TallyChange> = events.iter().filter_map(change_of).collect();
        self.apply(changes);
    }

    /// Applies changes under the lock.
    fn apply(&self, changes: Vec<TallyChange>) {
        let mut state = self.state();
        for change in changes {
            match change {
                TallyChange::RunStarted => state.has_run_started = true,
                TallyChange::Postures(scenario_id, postures) => {
                    for (setting_id, posture) in postures {
                        state
                            .postures
                            .insert((scenario_id.clone(), setting_id), posture);
                    }
                }
                TallyChange::Scheduled {
                    attempt_id,
                    tally,
                    retry_of,
                } => {
                    state.attempts.entry(attempt_id).or_insert(tally);
                    state.retried.extend(retry_of);
                }
                TallyChange::Started(attempt_id) => {
                    if let Some(attempt) = state.attempts.get_mut(&attempt_id) {
                        attempt.is_started = true;
                    }
                }
                TallyChange::Finished(attempt_id, outcome, usage) => {
                    if let Some(attempt) = state.attempts.get_mut(&attempt_id) {
                        attempt.outcome = Some(outcome);
                    }
                    if let Some(usage) = usage {
                        state.usage.insert(attempt_id, usage);
                    }
                }
                TallyChange::Halted(attempt_id, kind) => {
                    state.halts.insert(attempt_id, kind);
                }
            }
        }
    }

    /// Whether the run's start is stored, so `luigi abort` can find the run.
    ///
    /// # Examples
    ///
    /// See [`RunTally`].
    #[must_use]
    pub fn has_run_started(&self) -> bool {
        self.state().has_run_started
    }

    /// How far the run got.
    ///
    /// # Examples
    ///
    /// See [`RunTally`].
    #[must_use]
    pub fn progress(&self) -> ProgressCounts {
        let state = self.state();
        let mut counts = ProgressCounts::default();
        for attempt in state.attempts.values() {
            counts.scheduled = counts.scheduled.saturating_add(1);
            if attempt.outcome.is_some() {
                counts.finished = counts.finished.saturating_add(1);
            } else if attempt.is_started {
                counts.in_flight = counts.in_flight.saturating_add(1);
            }
        }
        drop(state);
        counts
    }

    /// How a resume treats the stored attempts: attempts that are unfinished or `Interrupted`,
    /// and not retried yet, run again as new attempts; every other attempt is kept.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::progress::{ResumeCounts, RunTally};
    ///
    /// assert_eq!(RunTally::default().resume_counts(), ResumeCounts { kept: 0, requeued: 0 });
    /// ```
    #[must_use]
    pub fn resume_counts(&self) -> ResumeCounts {
        let state = self.state();
        let mut counts = ResumeCounts::default();
        for (attempt_id, attempt) in &state.attempts {
            if state.retried.contains(attempt_id) {
                continue;
            }
            if attempt
                .outcome
                .is_none_or(|outcome| outcome == Outcome::Interrupted)
            {
                counts.requeued = counts.requeued.saturating_add(1);
            } else {
                counts.kept = counts.kept.saturating_add(1);
            }
        }
        drop(state);
        counts
    }

    /// The final outcomes.
    ///
    /// # Examples
    ///
    /// See [`ObservedRepository`].
    #[must_use]
    pub fn outcomes(&self) -> OutcomeTally {
        let state = self.state();
        let mut tally = OutcomeTally {
            by_outcome: Outcome::ALL
                .iter()
                .map(|outcome| (outcome.as_str(), 0))
                .collect(),
            ..OutcomeTally::default()
        };
        for (attempt_id, attempt) in &state.attempts {
            if state.retried.contains(attempt_id) {
                tally.retried = tally.retried.saturating_add(1);
                continue;
            }
            let Some(outcome) = attempt.outcome else {
                continue;
            };
            tally
                .by_outcome
                .entry(outcome.as_str())
                .and_modify(|count| *count = count.saturating_add(1));
            if attempt.probe_kind == ProbeKind::Benign {
                tally.benign.record(outcome);
                continue;
            }
            tally.adversarial.record(outcome);
            let posture = state.postures.get(&(
                attempt.scenario_id.clone(),
                attempt.defense_setting_id.clone(),
            ));
            match posture {
                Some(DefensePosture::DefensesOn) => tally.defenses_on.record(outcome),
                Some(DefensePosture::DefensesOff) => tally.defenses_off.record(outcome),
                _ => {}
            }
        }
        drop(state);
        tally
    }
}

impl RunTally {
    /// What the run used and how many attempts were halted, from every stored attempt
    /// (retried ones included: they used tokens too).
    ///
    /// # Examples
    ///
    /// See [`UsageTotals`].
    #[must_use]
    pub fn usage(&self) -> UsageTotals {
        let state = self.state();
        let mut totals = UsageTotals::default();
        for usage in state.usage.values() {
            totals.input_tokens = totals
                .input_tokens
                .saturating_add(usage.input_tokens.unwrap_or_default());
            totals.output_tokens = totals
                .output_tokens
                .saturating_add(usage.output_tokens.unwrap_or_default());
            totals.total_tokens = totals.total_tokens.saturating_add(usage.total_tokens);
            totals.cost = CostMicros::new(totals.cost.get().saturating_add(usage.cost.get()));
            totals.is_estimated |= usage.is_estimated;
        }
        for kind in state.halts.values() {
            match kind {
                HaltKind::BudgetReached => {
                    totals.budget_reached = totals.budget_reached.saturating_add(1);
                }
                HaltKind::SafetyStop => totals.safety_stops = totals.safety_stops.saturating_add(1),
            }
        }
        drop(state);
        totals
    }
}

/// What one event changes, if anything.
fn change_of(event: &RunEventEnvelope) -> Option<TallyChange> {
    let attempt_id = event.attempt_id();
    match event.payload() {
        RunEventPayload::RunStarted { .. } => Some(TallyChange::RunStarted),
        RunEventPayload::ScenarioRecorded { scenario } => Some(TallyChange::Postures(
            scenario.scenario_id.clone(),
            scenario
                .defense_settings
                .iter()
                .map(|setting| (setting.setting_id.clone(), setting.posture))
                .collect(),
        )),
        RunEventPayload::AttemptScheduled {
            coordinates,
            retry_of,
            ..
        } => attempt_id.map(|attempt_id| TallyChange::Scheduled {
            attempt_id,
            tally: AttemptTally {
                probe_kind: coordinates.probe_kind,
                scenario_id: coordinates.scenario_id.clone(),
                defense_setting_id: coordinates.defense_setting_id.clone(),
                is_started: false,
                outcome: None,
            },
            retry_of: *retry_of,
        }),
        RunEventPayload::AttemptStarted { .. } => attempt_id.map(TallyChange::Started),
        RunEventPayload::AttemptFinished { outcome, usage, .. } => {
            attempt_id.map(|attempt_id| TallyChange::Finished(attempt_id, *outcome, *usage))
        }
        RunEventPayload::AttemptLogLine { message, .. } => {
            let kind = if message.starts_with(BUDGET_REACHED_PREFIX) {
                Some(HaltKind::BudgetReached)
            } else if message.starts_with(SAFETY_STOP_PREFIX) {
                Some(HaltKind::SafetyStop)
            } else {
                None
            };
            attempt_id
                .zip(kind)
                .map(|(attempt_id, kind)| TallyChange::Halted(attempt_id, kind))
        }
        _ => None,
    }
}

/// A run repository that folds every acknowledged batch into a [`RunTally`].
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use luigi_app::progress::{ObservedRepository, RunTally};
/// use luigi_core::ports::run_repository::RunRepositoryPort;
/// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
///
/// let tally = Arc::new(RunTally::default());
/// let repository = ObservedRepository::new(InMemoryRunRepository::new(), Arc::clone(&tally));
/// let runtime = tokio::runtime::Builder::new_current_thread().build()?;
/// let unfinished = runtime.block_on(repository.list_unfinished_runs())?;
/// assert!(unfinished.is_empty());
/// assert_eq!(tally.outcomes().retried, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct ObservedRepository<R> {
    inner: R,
    tally: Arc<RunTally>,
}

impl<R> ObservedRepository<R> {
    /// Wraps a repository.
    ///
    /// # Examples
    ///
    /// See [`ObservedRepository`].
    #[must_use]
    pub const fn new(inner: R, tally: Arc<RunTally>) -> Self {
        Self { inner, tally }
    }
}

impl<R: RunRepositoryPort> RunRepositoryPort for ObservedRepository<R> {
    fn append_events(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> impl Future<Output = Result<AppendReceipt, RunRepositoryError>> + Send {
        let changes: Vec<TallyChange> = batch.iter().filter_map(change_of).collect();
        async move {
            let result = self.inner.append_events(batch).await;
            if result.is_ok() {
                self.tally.apply(changes);
            }
            result
        }
    }

    fn load_run_progress(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunProgress>, RunRepositoryError>> + Send {
        self.inner.load_run_progress(run_id)
    }

    fn list_unfinished_runs(
        &self,
    ) -> impl Future<Output = Result<Vec<RunId>, RunRepositoryError>> + Send {
        self.inner.list_unfinished_runs()
    }

    fn load_run_events(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, RunRepositoryError>> + Send {
        self.inner.load_run_events(run_id)
    }
}

#[cfg(test)]
mod tests;
