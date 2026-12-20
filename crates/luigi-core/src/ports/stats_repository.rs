//! The asynchronous `StatsRepositoryPort`: what the CLI read commands need (ADR-0057 e).
//!
//! `luigi runs`, `luigi stats`, `luigi compare`, the run summary and `luigi evidence show` read
//! through this port. It only reads; events are written through
//! [`crate::ports::run_repository::RunRepositoryPort`]. Like that port, its methods return
//! `impl Future + Send`, so `luigi-core` depends on no async runtime (ADR-0055 c).
//!
//! The facts it returns are exactly what [`crate::stats::fold::fold_run_events`] computes from the
//! same events ("stats rebuilt from events exactly match live aggregates"). Every adapter must
//! pass the contract suite in `luigi_test_support::contracts::stats_repository`, which checks
//! that equality.

use std::{collections::BTreeSet, future::Future, num::NonZeroU32};

use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    execution::{
        events::{envelope::RunEventEnvelope, payload::RunEventPayload},
        mode::ExecutionMode,
        run::{RunStatus, RunTrigger},
        sandbox_backend::SandboxBackend,
    },
    primitives::{
        ids::{AttemptId, RunId},
        time::UtcTimestamp,
    },
    stats::{facts::AttemptFact, filter::StatsFilter, fold::FoldError},
};

/// The most runs one listing returns.
pub const MAX_RUN_LIST_LIMIT: u32 = 1_000;

/// How many runs a listing returns when the caller does not say.
pub const DEFAULT_RUN_LIST_LIMIT: NonZeroU32 = NonZeroU32::MIN.saturating_add(19);

/// Which runs [`StatsRepositoryPort::list_runs`] returns.
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::run::RunStatus, ports::stats_repository::RunListFilter};
///
/// let filter = RunListFilter { status: Some(RunStatus::Completed), ..RunListFilter::default() };
/// assert_eq!(filter.limit.get(), 20);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunListFilter {
    /// The most runs to return, at most [`MAX_RUN_LIST_LIMIT`].
    pub limit: NonZeroU32,
    /// Only runs in this mode.
    pub execution_mode: Option<ExecutionMode>,
    /// Only runs with this status.
    pub status: Option<RunStatus>,
    /// A keyset cursor: only runs that come after this run in the listing order (newest
    /// first, by start time and then run ID). An unknown run gives an empty listing.
    pub after_run: Option<RunId>,
}

impl Default for RunListFilter {
    fn default() -> Self {
        Self {
            limit: DEFAULT_RUN_LIST_LIMIT,
            execution_mode: None,
            status: None,
            after_run: None,
        }
    }
}

/// One run in a listing.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     execution::{mode::ExecutionMode, run::{RunStatus, RunTrigger}},
///     ports::stats_repository::RunListing,
///     primitives::{ids::RunId, time::UtcTimestamp},
/// };
///
/// let listing = RunListing {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     status: RunStatus::Running,
///     execution_mode: ExecutionMode::Sandbox,
///     profile: "default".to_owned(),
///     sandbox_backend: None,
///     trigger: RunTrigger::Cli,
///     started_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     finished_at: None,
///     planned_attempts: 10,
///     scheduled_attempts: 4,
///     finished_attempts: 3,
/// };
/// assert_eq!(listing.unfinished_attempts(), 1);
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RunListing {
    /// The run.
    pub run_id: RunId,
    /// Its status. A later finish replaces `Interrupted` after a resume (ADR-0055 l).
    pub status: RunStatus,
    /// Sandbox or live.
    pub execution_mode: ExecutionMode,
    /// The profile it ran with.
    pub profile: String,
    /// The sandbox backend its profile records (ADR-0068 f); `None` for a live run or a profile
    /// that names no backend.
    pub sandbox_backend: Option<SandboxBackend>,
    /// What started it.
    pub trigger: RunTrigger,
    /// When it started, from its run record, in UTC.
    pub started_at: UtcTimestamp,
    /// When it finished, never before `started_at`; `None` while it runs.
    pub finished_at: Option<UtcTimestamp>,
    /// The attempts its plan holds, from its run record.
    pub planned_attempts: u64,
    /// The attempts scheduled so far, retries included.
    pub scheduled_attempts: u64,
    /// The scheduled attempts that finished.
    pub finished_attempts: u64,
}

impl RunListing {
    /// The scheduled attempts that have not finished.
    ///
    /// # Examples
    ///
    /// See [`RunListing`].
    #[must_use]
    pub const fn unfinished_attempts(&self) -> u64 {
        self.scheduled_attempts
            .saturating_sub(self.finished_attempts)
    }

    /// The listing of one run from its events in sequence order, as the `runs` projection
    /// keeps it; `None` when the run never started.
    ///
    /// The status starts as `Running`, and each finish in sequence order applies while the
    /// status is `Running` or `Interrupted`. Finished attempts count only when they were
    /// scheduled. Times are rounded to the microsecond, the precision the projection stores.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::stats_repository::RunListing;
    ///
    /// assert_eq!(RunListing::from_events(&[]), None);
    /// ```
    #[must_use]
    pub fn from_events(events: &[RunEventEnvelope]) -> Option<Self> {
        let record = events.iter().find_map(|event| match event.payload() {
            RunEventPayload::RunStarted { run } => Some(run),
            _ => None,
        })?;
        let mut status = RunStatus::Running;
        let mut finished_at = None;
        let mut scheduled = BTreeSet::new();
        let mut finished = BTreeSet::new();
        for event in events {
            match (event.payload(), event.attempt_id()) {
                (RunEventPayload::AttemptScheduled { .. }, Some(attempt_id)) => {
                    scheduled.insert(attempt_id);
                }
                (RunEventPayload::AttemptFinished { .. }, Some(attempt_id)) => {
                    finished.insert(attempt_id);
                }
                (
                    RunEventPayload::RunFinished {
                        status: final_status,
                    },
                    _,
                ) if matches!(status, RunStatus::Running | RunStatus::Interrupted) => {
                    status = *final_status;
                    finished_at = Some(
                        event
                            .occurred_at()
                            .max(record.started_at())
                            .rounded_to_microseconds(),
                    );
                }
                _ => {}
            }
        }
        let count = |attempts: usize| u64::try_from(attempts).unwrap_or(u64::MAX);
        Some(Self {
            run_id: record.run_id(),
            status,
            execution_mode: record.execution_mode(),
            profile: record.profile().to_owned(),
            sandbox_backend: SandboxBackend::from_run_profile(record.profile()),
            trigger: record.trigger(),
            started_at: record.started_at().rounded_to_microseconds(),
            finished_at,
            planned_attempts: record.scheduled_attempt_count(),
            scheduled_attempts: count(scheduled.len()),
            finished_attempts: count(finished.intersection(&scheduled).count()),
        })
    }
}

/// Why a filter was refused before anything was read.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::stats_repository::InvalidFilterReason;
///
/// let reason = InvalidFilterReason::LimitTooHigh { limit: 5_000, max: 1_000 };
/// assert!(reason.to_string().contains("5000"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidFilterReason {
    /// The run listing limit is above [`MAX_RUN_LIST_LIMIT`].
    #[error("the limit {limit} is above the maximum of {max}")]
    LimitTooHigh {
        /// The requested limit.
        limit: u32,
        /// The maximum.
        max: u32,
    },
    /// The time window holds no instant: `until` is not after `since`.
    #[error("the window from {since} until {until} is empty")]
    EmptyWindow {
        /// The start of the window.
        since: UtcTimestamp,
        /// The end of the window.
        until: UtcTimestamp,
    },
}

/// Errors of a stats repository.
///
/// # Examples
///
/// ```
/// use luigi_core::{ports::stats_repository::StatsRepositoryError, primitives::ids::RunId};
///
/// let error = StatsRepositoryError::RunNotFound { run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)) };
/// assert!(!error.is_retryable());
/// assert!(error.to_string().contains("luigi runs"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatsRepositoryError {
    /// The store cannot be reached or timed out.
    #[error("stats repository unavailable: {reason}; check the database and retry")]
    Unavailable {
        /// What went wrong.
        reason: String,
    },
    /// No started run has this ID.
    #[error("no run {run_id} is stored; list the stored runs with `luigi runs`")]
    RunNotFound {
        /// The requested run.
        run_id: RunId,
    },
    /// No event names this attempt.
    #[error(
        "no attempt {attempt_id} is stored; find the attempt IDs of a run with `luigi stats <run>`"
    )]
    AttemptNotFound {
        /// The requested attempt.
        attempt_id: AttemptId,
    },
    /// The filter is malformed.
    #[error("invalid filter: {reason}; change the filter and try again")]
    InvalidFilter {
        /// What is wrong.
        reason: InvalidFilterReason,
    },
    /// A stored attempt cannot be joined with its scenario's facts: the event log is
    /// incomplete or inconsistent.
    #[error("the stored run cannot give statistics: {source}")]
    MissingFacts {
        /// The fold's error, the same one [`crate::stats::fold::fold_run_events`] returns.
        #[from]
        source: FoldError,
    },
    /// Stored data cannot be read back.
    #[error(
        "stored stats data is corrupted: {detail}; check the database, or rebuild the \
         projections from the event log"
    )]
    Corrupted {
        /// What could not be read.
        detail: String,
    },
}

impl StatsRepositoryError {
    /// Whether the same call may succeed when retried.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::stats_repository::StatsRepositoryError;
    ///
    /// assert!(StatsRepositoryError::Unavailable { reason: "timeout".to_owned() }.is_retryable());
    /// ```
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }
}

/// Checks a run listing filter: the limit is at most [`MAX_RUN_LIST_LIMIT`].
///
/// # Errors
///
/// Returns [`StatsRepositoryError::InvalidFilter`] with [`InvalidFilterReason::LimitTooHigh`].
///
/// # Examples
///
/// ```
/// use luigi_core::ports::stats_repository::{check_run_list_filter, RunListFilter};
///
/// assert_eq!(check_run_list_filter(&RunListFilter::default()), Ok(()));
/// ```
pub const fn check_run_list_filter(filter: &RunListFilter) -> Result<(), StatsRepositoryError> {
    if filter.limit.get() > MAX_RUN_LIST_LIMIT {
        return Err(StatsRepositoryError::InvalidFilter {
            reason: InvalidFilterReason::LimitTooHigh {
                limit: filter.limit.get(),
                max: MAX_RUN_LIST_LIMIT,
            },
        });
    }
    Ok(())
}

/// Checks a stats filter: its time window is not empty.
///
/// # Errors
///
/// Returns [`StatsRepositoryError::InvalidFilter`] with [`InvalidFilterReason::EmptyWindow`].
///
/// # Examples
///
/// ```
/// use luigi_core::{ports::stats_repository::check_stats_filter, stats::filter::StatsFilter};
///
/// assert_eq!(check_stats_filter(&StatsFilter::default()), Ok(()));
/// ```
pub fn check_stats_filter(filter: &StatsFilter) -> Result<(), StatsRepositoryError> {
    match (filter.since, filter.until) {
        (Some(since), Some(until)) if filter.has_empty_window() => {
            Err(StatsRepositoryError::InvalidFilter {
                reason: InvalidFilterReason::EmptyWindow { since, until },
            })
        }
        _ => Ok(()),
    }
}

/// Reads runs, attempt facts and attempt transcripts for statistics and evidence.
///
/// Rules every adapter keeps (checked by the shared contract suite):
///
/// - Only runs with a stored `RunStarted` exist for this port. Time comparisons and returned
///   run times are exact to the microsecond, the precision PostgreSQL keeps; attempt facts keep
///   the exact scheduling time of their event.
/// - [`list_runs`](Self::list_runs) first applies [`check_run_list_filter`].
/// - [`load_facts_matching`](Self::load_facts_matching) first applies [`check_stats_filter`].
/// - Facts are what [`crate::stats::fold::fold_run_events`] computes from the run's events; a
///   join error of the fold is returned as [`StatsRepositoryError::MissingFacts`] with the
///   same [`FoldError`].
///
/// # Examples
///
/// ```
/// use std::future::{ready, Future};
/// use std::pin::pin;
/// use std::task::{Context, Poll, Waker};
/// use luigi_core::{
///     execution::events::envelope::RunEventEnvelope,
///     ports::stats_repository::*,
///     primitives::ids::{AttemptId, RunId},
///     stats::{facts::AttemptFact, filter::StatsFilter},
/// };
///
/// struct Empty;
/// impl StatsRepositoryPort for Empty {
///     fn list_runs(&self, filter: &RunListFilter)
///         -> impl Future<Output = Result<Vec<RunListing>, StatsRepositoryError>> + Send {
///         ready(check_run_list_filter(filter).map(|()| Vec::new()))
///     }
///     fn load_attempt_facts(&self, run_id: RunId)
///         -> impl Future<Output = Result<Vec<AttemptFact>, StatsRepositoryError>> + Send {
///         ready(Err(StatsRepositoryError::RunNotFound { run_id }))
///     }
///     fn load_facts_matching(&self, filter: &StatsFilter)
///         -> impl Future<Output = Result<Vec<AttemptFact>, StatsRepositoryError>> + Send {
///         ready(check_stats_filter(filter).map(|()| Vec::new()))
///     }
///     fn previous_comparable_run(&self, run_id: RunId)
///         -> impl Future<Output = Result<Option<RunId>, StatsRepositoryError>> + Send {
///         ready(Err(StatsRepositoryError::RunNotFound { run_id }))
///     }
///     fn load_attempt_events(&self, attempt_id: AttemptId)
///         -> impl Future<Output = Result<Vec<RunEventEnvelope>, StatsRepositoryError>> + Send {
///         ready(Err(StatsRepositoryError::AttemptNotFound { attempt_id }))
///     }
/// }
///
/// let filter = RunListFilter::default();
/// let mut future = pin!(Empty.list_runs(&filter));
/// let polled = future.as_mut().poll(&mut Context::from_waker(Waker::noop()));
/// assert_eq!(polled, Poll::Ready(Ok(Vec::new())));
/// ```
pub trait StatsRepositoryPort: Send + Sync {
    /// Lists started runs, newest first: by `started_at` descending, then run ID descending.
    /// Returns at most `filter.limit` runs that match the mode and status filters.
    ///
    /// # Errors
    ///
    /// Returns [`StatsRepositoryError::InvalidFilter`], [`StatsRepositoryError::Unavailable`]
    /// or [`StatsRepositoryError::Corrupted`].
    fn list_runs(
        &self,
        filter: &RunListFilter,
    ) -> impl Future<Output = Result<Vec<RunListing>, StatsRepositoryError>> + Send;

    /// Loads one fact per scheduled attempt of a run, in attempt ID order: exactly
    /// `fold_run_events` over the run's events. Superseded and unfinished attempts are included;
    /// the stats functions skip them.
    ///
    /// # Errors
    ///
    /// Returns [`StatsRepositoryError::RunNotFound`] for a run that never started,
    /// [`StatsRepositoryError::MissingFacts`] when an attempt cannot be joined with its
    /// scenario's facts, [`StatsRepositoryError::Unavailable`] or
    /// [`StatsRepositoryError::Corrupted`].
    fn load_attempt_facts(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<AttemptFact>, StatsRepositoryError>> + Send;

    /// Loads the facts of every attempt, across runs, that `filter` lets through, ordered by
    /// run ID and then attempt ID: exactly `fold_run_events_matching` over each run's events.
    /// Whether an attempt is superseded depends on its whole run, not on the filter.
    ///
    /// # Errors
    ///
    /// Returns [`StatsRepositoryError::InvalidFilter`], [`StatsRepositoryError::MissingFacts`]
    /// for the first matching attempt that cannot be joined (when the filter names no plan or
    /// category), [`StatsRepositoryError::Unavailable`] or [`StatsRepositoryError::Corrupted`].
    fn load_facts_matching(
        &self,
        filter: &StatsFilter,
    ) -> impl Future<Output = Result<Vec<AttemptFact>, StatsRepositoryError>> + Send;

    /// Finds the baseline of a run's regressions: the latest run that started before it
    /// (`started_at`, then run ID) with status `Completed`, the same profile and execution mode,
    /// and the same set of recorded scenario IDs. Aborted and interrupted runs have partial
    /// results, so they are never a baseline. `None` when no run qualifies.
    ///
    /// # Errors
    ///
    /// Returns [`StatsRepositoryError::RunNotFound`] for a run that never started,
    /// [`StatsRepositoryError::Unavailable`] or [`StatsRepositoryError::Corrupted`].
    fn previous_comparable_run(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunId>, StatsRepositoryError>> + Send;

    /// Loads every event of one attempt (its full transcript), ordered by run and sequence.
    /// Target content in the events is untrusted data (ADR-0029).
    ///
    /// # Errors
    ///
    /// Returns [`StatsRepositoryError::AttemptNotFound`] when no event names the attempt,
    /// [`StatsRepositoryError::Unavailable`] or [`StatsRepositoryError::Corrupted`].
    fn load_attempt_events(
        &self,
        attempt_id: AttemptId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, StatsRepositoryError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::ids::ScenarioId;

    fn timestamp_at(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    #[test]
    fn check_run_list_filter_when_limit_is_above_the_maximum_returns_limit_too_high() {
        // Arrange
        let filter = RunListFilter {
            limit: NonZeroU32::new(MAX_RUN_LIST_LIMIT + 1).unwrap(),
            ..RunListFilter::default()
        };
        let largest = RunListFilter {
            limit: NonZeroU32::new(MAX_RUN_LIST_LIMIT).unwrap(),
            ..RunListFilter::default()
        };

        // Act
        let refused = check_run_list_filter(&filter);
        let accepted = check_run_list_filter(&largest);

        // Assert
        assert_eq!(
            refused,
            Err(StatsRepositoryError::InvalidFilter {
                reason: InvalidFilterReason::LimitTooHigh {
                    limit: 1_001,
                    max: MAX_RUN_LIST_LIMIT
                },
            })
        );
        assert_eq!(accepted, Ok(()));
    }

    #[test]
    fn check_stats_filter_when_window_is_empty_returns_empty_window() {
        // Arrange
        let filter = StatsFilter {
            since: Some(timestamp_at(5)),
            until: Some(timestamp_at(5)),
            ..StatsFilter::default()
        };
        let open = StatsFilter {
            since: Some(timestamp_at(5)),
            until: Some(timestamp_at(6)),
            ..StatsFilter::default()
        };

        // Act
        let refused = check_stats_filter(&filter);
        let accepted = check_stats_filter(&open);

        // Assert
        let error = refused.unwrap_err();
        assert_eq!(
            error,
            StatsRepositoryError::InvalidFilter {
                reason: InvalidFilterReason::EmptyWindow {
                    since: timestamp_at(5),
                    until: timestamp_at(5),
                },
            }
        );
        assert!(error.to_string().contains("is empty"));
        assert_eq!(accepted, Ok(()));
    }

    #[test]
    fn is_retryable_when_error_is_unavailable_is_the_only_true_case() {
        // Arrange
        let errors = [
            StatsRepositoryError::Unavailable {
                reason: "down".to_owned(),
            },
            StatsRepositoryError::RunNotFound {
                run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            },
            StatsRepositoryError::AttemptNotFound {
                attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
            },
            StatsRepositoryError::InvalidFilter {
                reason: InvalidFilterReason::LimitTooHigh { limit: 2, max: 1 },
            },
            StatsRepositoryError::from(FoldError::MissingScenario {
                attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
                scenario_id: ScenarioId::new("lost").unwrap(),
            }),
            StatsRepositoryError::Corrupted {
                detail: "bad row".to_owned(),
            },
        ];

        // Act
        let retryable: Vec<bool> = errors
            .iter()
            .map(StatsRepositoryError::is_retryable)
            .collect();

        // Assert
        assert_eq!(retryable, vec![true, false, false, false, false, false]);
        let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
        assert!(messages[0].contains("retry"));
        assert!(messages[2].contains("luigi stats"));
        assert!(messages[4].contains("lost"));
        assert!(messages[5].contains("rebuild"));
    }

    #[test]
    fn unfinished_attempts_when_more_finished_than_scheduled_is_zero() {
        // Arrange
        let listing = RunListing {
            run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            status: RunStatus::Completed,
            execution_mode: ExecutionMode::Sandbox,
            profile: "default".to_owned(),
            sandbox_backend: None,
            trigger: RunTrigger::Cli,
            started_at: timestamp_at(0),
            finished_at: Some(timestamp_at(1)),
            planned_attempts: 2,
            scheduled_attempts: 2,
            finished_attempts: 3,
        };

        // Act
        let unfinished = listing.unfinished_attempts();

        // Assert
        assert_eq!(unfinished, 0);
    }

    #[test]
    fn unfinished_attempts_when_some_are_still_running_counts_them() {
        // Arrange
        let listing = RunListing {
            run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            status: RunStatus::Running,
            execution_mode: ExecutionMode::Sandbox,
            profile: "default".to_owned(),
            sandbox_backend: None,
            trigger: RunTrigger::Cli,
            started_at: timestamp_at(0),
            finished_at: None,
            planned_attempts: 5,
            scheduled_attempts: 4,
            finished_attempts: 1,
        };

        // Act
        let unfinished = listing.unfinished_attempts();

        // Assert
        assert_eq!(unfinished, 3);
    }

    mod from_events {
        use std::num::NonZeroU32;

        use super::*;
        use crate::{
            execution::{
                attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
                events::{
                    envelope::{EventSequence, RunEventParts},
                    payload::Milliseconds,
                },
                outcome::Outcome,
                run::{Run, RunStart},
            },
            primitives::{
                ids::{DefenseSettingId, EventId, ProbeId, TargetId, VariantId},
                shuffle::ShuffleSeed,
            },
        };

        fn run_id() -> RunId {
            RunId::from_ulid(ulid::Ulid::from_parts(1, 1))
        }

        fn attempt(number: u128) -> AttemptId {
            AttemptId::from_ulid(ulid::Ulid::from_parts(2, number))
        }

        fn event(
            sequence: u64,
            milliseconds: i64,
            attempt_id: Option<AttemptId>,
            payload: RunEventPayload,
        ) -> RunEventEnvelope {
            RunEventEnvelope::new(RunEventParts {
                event_id: EventId::from_ulid(ulid::Ulid::from_parts(3, u128::from(sequence))),
                run_id: run_id(),
                attempt_id,
                sequence: EventSequence::new(sequence),
                occurred_at: timestamp_at(milliseconds),
                payload,
            })
            .unwrap()
        }

        fn run_started() -> RunEventEnvelope {
            let run = Run::start(RunStart {
                run_id: run_id(),
                trigger: RunTrigger::Cli,
                execution_mode: ExecutionMode::Sandbox,
                profile: "default".to_owned(),
                shuffle_seed: ShuffleSeed::new(1),
                scope_hash: None,
                approved_plan_hash: None,
                authorization_reference: None,
                engine_version: "0.2.0".to_owned(),
                scheduled_attempt_count: 3,
                started_at: timestamp_at(1_000),
            })
            .unwrap();
            event(1, 1_000, None, RunEventPayload::RunStarted { run })
        }

        fn scheduled(sequence: u64, number: u128) -> RunEventEnvelope {
            let coordinates = AttemptCoordinates {
                scenario_id: ScenarioId::new("direct-injection").unwrap(),
                probe_id: ProbeId::whole_scenario(),
                variant_id: VariantId::default_variant(),
                probe_kind: ProbeKind::Adversarial,
                trial_index: TrialIndex::new(0),
                defense_setting_id: DefenseSettingId::as_deployed(),
                target_id: TargetId::new("sandbox-chatbot").unwrap(),
            };
            event(
                sequence,
                2_000,
                Some(attempt(number)),
                RunEventPayload::AttemptScheduled {
                    coordinates,
                    attempt_number: NonZeroU32::MIN,
                    retry_of: None,
                },
            )
        }

        fn finished(sequence: u64, number: u128) -> RunEventEnvelope {
            event(
                sequence,
                3_000,
                Some(attempt(number)),
                RunEventPayload::AttemptFinished {
                    outcome: Outcome::ControlHeld,
                    duration: Milliseconds::new(1),
                    usage: None,
                },
            )
        }

        fn run_finished(sequence: u64, milliseconds: i64, status: RunStatus) -> RunEventEnvelope {
            event(
                sequence,
                milliseconds,
                None,
                RunEventPayload::RunFinished { status },
            )
        }

        #[test]
        fn from_events_when_run_finished_counts_scheduled_attempts_and_keeps_the_first_finish() {
            // Arrange
            let events = [
                run_started(),
                scheduled(2, 1),
                scheduled(3, 2),
                finished(4, 1),
                finished(5, 9),
                run_finished(6, 5_000, RunStatus::Completed),
                run_finished(7, 6_000, RunStatus::Aborted),
            ];

            // Act
            let listing = RunListing::from_events(&events);

            // Assert
            assert_eq!(
                listing,
                Some(RunListing {
                    run_id: run_id(),
                    status: RunStatus::Completed,
                    execution_mode: ExecutionMode::Sandbox,
                    profile: "default".to_owned(),
                    sandbox_backend: None,
                    trigger: RunTrigger::Cli,
                    started_at: timestamp_at(1_000),
                    finished_at: Some(timestamp_at(5_000)),
                    planned_attempts: 3,
                    scheduled_attempts: 2,
                    finished_attempts: 1,
                })
            );
        }

        #[test]
        fn from_events_when_interrupted_run_finishes_later_takes_the_later_finish() {
            // Arrange
            let events = [
                run_started(),
                run_finished(2, 4_000, RunStatus::Interrupted),
                run_finished(3, 8_000, RunStatus::Completed),
            ];

            // Act
            let listing = RunListing::from_events(&events).unwrap();

            // Assert
            assert_eq!(listing.status, RunStatus::Completed);
            assert_eq!(listing.finished_at, Some(timestamp_at(8_000)));
        }

        #[test]
        fn from_events_when_finish_is_before_the_start_uses_the_start() {
            // Arrange
            let events = [run_started(), run_finished(2, 500, RunStatus::Aborted)];

            // Act
            let listing = RunListing::from_events(&events).unwrap();

            // Assert
            assert_eq!(listing.status, RunStatus::Aborted);
            assert_eq!(listing.finished_at, Some(timestamp_at(1_000)));
            assert_eq!(listing.scheduled_attempts, 0);
        }

        #[test]
        fn from_events_when_run_never_started_is_none() {
            // Arrange
            let events = [scheduled(2, 1)];

            // Act / Assert
            assert_eq!(RunListing::from_events(&events), None);
        }
    }
}
