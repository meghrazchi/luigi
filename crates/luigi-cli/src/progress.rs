//! Live progress and the outcome tally of a run, taken from the events the run stores.
//!
//! [`ObservedRepository`] wraps the run repository the engine writes to. Every batch the store
//! acknowledged is folded into a [`RunTally`], so progress and outcome counts are exactly what is
//! persisted. A batch that is written again after a retry is folded again without effect: the
//! tally keys everything by attempt ID.
//!
//! The headline rates are computed with `luigi_core::stats` from these outcomes. The full run
//! summary from the stats repository (ADR-0057 e) replaces them in a later phase.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    io::{IsTerminal, Write},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        events::{
            envelope::RunEventEnvelope, payload::RunEventPayload, progress::RunProgress,
            scenario_facts::DefensePosture,
        },
        outcome::Outcome,
    },
    ports::run_repository::{AppendReceipt, RunRepositoryError, RunRepositoryPort},
    primitives::ids::{AttemptId, DefenseSettingId, RunId, ScenarioId},
    stats::aggregate::DefenseCounts,
};

/// How often the progress line may be redrawn on a terminal.
pub const TERMINAL_PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// How often a progress line is written when standard error is not a terminal.
pub const LOG_PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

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
    /// An attempt finished.
    Finished(AttemptId, Outcome),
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
}

/// How far a run got, for the progress line.
///
/// # Examples
///
/// ```
/// use luigi_cli::progress::ProgressCounts;
///
/// let counts = ProgressCounts { scheduled: 10, in_flight: 3, finished: 5 };
/// assert_eq!(counts.waiting(), 2);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
/// use luigi_cli::progress::OutcomeTally;
/// use luigi_core::execution::outcome::Outcome;
///
/// let tally = OutcomeTally::default();
/// assert_eq!(tally.count(Outcome::ControlHeld), 0);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
/// use luigi_cli::progress::RunTally;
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
                TallyChange::Finished(attempt_id, outcome) => {
                    if let Some(attempt) = state.attempts.get_mut(&attempt_id) {
                        attempt.outcome = Some(outcome);
                    }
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
    /// use luigi_cli::progress::{ResumeCounts, RunTally};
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
        RunEventPayload::AttemptFinished { outcome, .. } => {
            attempt_id.map(|attempt_id| TallyChange::Finished(attempt_id, *outcome))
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
/// use luigi_cli::progress::{ObservedRepository, RunTally};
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

/// Attempts per second in tenths, from integers only.
///
/// # Examples
///
/// ```
/// use luigi_cli::progress::attempts_per_second_tenths;
///
/// assert_eq!(attempts_per_second_tenths(25, 2_000), 125);
/// assert_eq!(attempts_per_second_tenths(25, 0), 0);
/// ```
#[must_use]
pub fn attempts_per_second_tenths(finished: u64, elapsed_milliseconds: u64) -> u64 {
    finished
        .saturating_mul(10_000)
        .checked_div(elapsed_milliseconds)
        .unwrap_or_default()
}

/// The progress line.
///
/// # Examples
///
/// ```
/// use luigi_cli::progress::{ProgressCounts, progress_line};
///
/// let counts = ProgressCounts { scheduled: 40, in_flight: 8, finished: 12 };
/// assert_eq!(
///     progress_line(counts, 4_000),
///     "Progress: 12/40 finished, 8 in flight, 20 waiting, 3.0 attempts/s"
/// );
/// ```
#[must_use]
pub fn progress_line(counts: ProgressCounts, elapsed_milliseconds: u64) -> String {
    let tenths = attempts_per_second_tenths(counts.finished, elapsed_milliseconds);
    format!(
        "Progress: {}/{} finished, {} in flight, {} waiting, {}.{} attempts/s",
        counts.finished,
        counts.scheduled,
        counts.in_flight,
        counts.waiting(),
        tenths.checked_div(10).unwrap_or_default(),
        tenths.checked_rem(10).unwrap_or_default()
    )
}

/// Where progress goes, and whether it is a terminal that can redraw one line.
pub struct ProgressSink {
    /// The stream, standard error in production.
    pub writer: Box<dyn Write + Send>,
    /// Whether the stream is a terminal.
    pub is_terminal: bool,
}

impl ProgressSink {
    /// Standard error, redrawn in place when it is a terminal.
    ///
    /// # Examples
    ///
    /// ```
    /// let sink = luigi_cli::progress::ProgressSink::stderr();
    /// assert_eq!(sink.is_terminal, std::io::IsTerminal::is_terminal(&std::io::stderr()));
    /// ```
    #[must_use]
    pub fn stderr() -> Self {
        let stream = std::io::stderr();
        Self {
            is_terminal: stream.is_terminal(),
            writer: Box::new(stream),
        }
    }
}

/// Writes the progress line: redrawn in place on a terminal, as separate lines otherwise.
///
/// The printer owns its stream, so a run can write progress while it waits for the engine.
///
/// # Examples
///
/// ```
/// use luigi_cli::progress::{ProgressCounts, ProgressPrinter, ProgressSink};
///
/// let mut printer = ProgressPrinter::new(ProgressSink { writer: Box::new(std::io::sink()), is_terminal: false });
/// printer.announce("Run started.")?;
/// printer.print(ProgressCounts::default(), 0)?;
/// printer.finish()?;
/// assert_eq!(
///     luigi_cli::progress::progress_line(ProgressCounts::default(), 0),
///     "Progress: 0/0 finished, 0 in flight, 0 waiting, 0.0 attempts/s"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ProgressPrinter {
    sink: ProgressSink,
    has_open_line: bool,
}

impl ProgressPrinter {
    /// A printer writing to `sink`.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    #[must_use]
    pub const fn new(sink: ProgressSink) -> Self {
        Self {
            sink,
            has_open_line: false,
        }
    }

    /// How often [`Self::print`] should be called.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::progress::{LOG_PROGRESS_INTERVAL, ProgressPrinter, ProgressSink};
    ///
    /// let printer = ProgressPrinter::new(ProgressSink { writer: Box::new(std::io::sink()), is_terminal: false });
    /// assert_eq!(printer.interval(), LOG_PROGRESS_INTERVAL);
    /// ```
    #[must_use]
    pub const fn interval(&self) -> Duration {
        if self.sink.is_terminal {
            TERMINAL_PROGRESS_INTERVAL
        } else {
            LOG_PROGRESS_INTERVAL
        }
    }

    /// Writes one message on its own line, ending a redrawn progress line first.
    ///
    /// # Errors
    ///
    /// Returns the write error.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    pub fn announce(&mut self, text: &str) -> std::io::Result<()> {
        self.finish()?;
        writeln!(self.sink.writer, "{text}")?;
        self.sink.writer.flush()
    }

    /// Writes the current progress.
    ///
    /// # Errors
    ///
    /// Returns the write error.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    pub fn print(
        &mut self,
        counts: ProgressCounts,
        elapsed_milliseconds: u64,
    ) -> std::io::Result<()> {
        let line = progress_line(counts, elapsed_milliseconds);
        if self.sink.is_terminal {
            self.has_open_line = true;
            write!(self.sink.writer, "\r{line}\x1b[K")?;
        } else {
            writeln!(self.sink.writer, "{line}")?;
        }
        self.sink.writer.flush()
    }

    /// Ends the redrawn line, so the next output starts on its own line.
    ///
    /// # Errors
    ///
    /// Returns the write error.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    pub fn finish(&mut self) -> std::io::Result<()> {
        if self.has_open_line {
            self.has_open_line = false;
            writeln!(self.sink.writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
