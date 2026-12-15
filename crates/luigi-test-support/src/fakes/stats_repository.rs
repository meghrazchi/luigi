//! The in-memory fake `StatsRepositoryPort`.
//!
//! It stores events in an [`InMemoryRunRepository`] and answers every read by folding them with
//! [`fold_run_events`], so it is the reference the contract suite compares adapters with. It
//! also implements `RunRepositoryPort`, so one value can be written by the engine and read by
//! the CLI in a test. It can be told to fail the next reads with `Unavailable`.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::{Future, ready},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use luigi_core::{
    execution::{
        events::{envelope::RunEventEnvelope, payload::RunEventPayload, progress::RunProgress},
        run::RunStatus,
    },
    ports::{
        run_repository::{AppendReceipt, RunRepositoryError, RunRepositoryPort},
        stats_repository::{
            RunListFilter, RunListing, StatsRepositoryError, StatsRepositoryPort,
            check_run_list_filter, check_stats_filter,
        },
    },
    primitives::ids::{AttemptId, RunId, ScenarioId},
    stats::{
        facts::AttemptFact,
        filter::StatsFilter,
        fold::{fold_run_events, fold_run_events_matching},
    },
};

use super::run_repository::{INJECTED_FAILURE, InMemoryRunRepository};

/// What a run listing and the comparable-run search need from one run's events.
struct RunSketch {
    listing: RunListing,
    scenarios: BTreeSet<ScenarioId>,
}

impl RunSketch {
    /// Reads the events of one run, in sequence order. `None` when the run never started.
    ///
    /// The status follows the `runs` projection: it starts as `Running`, and each finish in
    /// sequence order applies while the status is `Running` or `Interrupted`.
    fn from_events(events: &[RunEventEnvelope]) -> Option<Self> {
        let record = events.iter().find_map(|event| match event.payload() {
            RunEventPayload::RunStarted { run } => Some(run),
            _ => None,
        })?;
        let mut status = RunStatus::Running;
        let mut finished_at = None;
        let mut scheduled = BTreeSet::new();
        let mut finished = BTreeSet::new();
        let mut scenarios = BTreeSet::new();
        for event in events {
            match (event.payload(), event.attempt_id()) {
                (RunEventPayload::ScenarioRecorded { scenario }, _) => {
                    scenarios.insert(scenario.scenario_id.clone());
                }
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
                    finished_at = Some(event.occurred_at().max(record.started_at()));
                }
                _ => {}
            }
        }
        let count =
            |attempts: &BTreeSet<AttemptId>| u64::try_from(attempts.len()).unwrap_or(u64::MAX);
        let finished_attempts = count(&finished.intersection(&scheduled).copied().collect());
        Some(Self {
            listing: RunListing {
                run_id: record.run_id(),
                status,
                execution_mode: record.execution_mode(),
                profile: record.profile().to_owned(),
                trigger: record.trigger(),
                started_at: record.started_at(),
                finished_at,
                planned_attempts: record.scheduled_attempt_count(),
                scheduled_attempts: count(&scheduled),
                finished_attempts,
            },
            scenarios,
        })
    }

    /// Whether this run comes before `other` in start order.
    fn started_before(&self, other: &Self) -> bool {
        (self.listing.started_at, self.listing.run_id)
            < (other.listing.started_at, other.listing.run_id)
    }
}

/// A `StatsRepositoryPort` (and `RunRepositoryPort`) that keeps everything in memory.
///
/// Clones share the same events. One fake per test keeps tests independent.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::stats_repository::{RunListFilter, StatsRepositoryPort};
/// use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let repository = InMemoryStatsRepository::new();
/// assert!(repository.list_runs(&RunListFilter::default()).await?.is_empty());
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default)]
pub struct InMemoryStatsRepository {
    events: Arc<InMemoryRunRepository>,
    failures_remaining: Arc<AtomicUsize>,
}

impl InMemoryStatsRepository {
    /// An empty repository.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
    ///
    /// assert_eq!(InMemoryStatsRepository::new().run_repository().stored_event_count(), 0);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A repository that reads the events of `events`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_test_support::fakes::{
    ///     run_repository::InMemoryRunRepository, stats_repository::InMemoryStatsRepository,
    /// };
    ///
    /// let events = Arc::new(InMemoryRunRepository::new());
    /// let stats = InMemoryStatsRepository::reading(Arc::clone(&events));
    /// assert!(Arc::ptr_eq(stats.run_repository(), &events));
    /// ```
    #[must_use]
    pub fn reading(events: Arc<InMemoryRunRepository>) -> Self {
        Self {
            events,
            failures_remaining: Arc::default(),
        }
    }

    /// The run repository that holds the events.
    ///
    /// # Examples
    ///
    /// See [`InMemoryStatsRepository::reading`].
    #[must_use]
    pub const fn run_repository(&self) -> &Arc<InMemoryRunRepository> {
        &self.events
    }

    /// Makes the next `count` reads through `StatsRepositoryPort` fail with
    /// [`StatsRepositoryError::Unavailable`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{ports::stats_repository::StatsRepositoryPort, primitives::ids::RunId};
    /// use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
    ///
    /// # async fn example() {
    /// let repository = InMemoryStatsRepository::new();
    /// repository.fail_next_calls(1);
    /// let result = repository.load_attempt_facts(RunId::from_ulid(ulid::Ulid::from_parts(1, 1))).await;
    /// assert!(result.unwrap_err().is_retryable());
    /// # }
    /// ```
    pub fn fail_next_calls(&self, count: usize) {
        self.failures_remaining.store(count, Ordering::SeqCst);
    }

    /// Uses up one injected failure, if any are left.
    fn take_failure(&self) -> Result<(), StatsRepositoryError> {
        let took = self
            .failures_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            });
        match took {
            Ok(_) => Err(StatsRepositoryError::Unavailable {
                reason: INJECTED_FAILURE.to_owned(),
            }),
            Err(_) => Ok(()),
        }
    }

    /// Every stored event, grouped by run in run ID order, each run in sequence order.
    fn runs(&self) -> BTreeMap<RunId, Vec<RunEventEnvelope>> {
        let mut runs: BTreeMap<RunId, Vec<RunEventEnvelope>> = BTreeMap::new();
        for event in self.events.stored_events() {
            runs.entry(event.run_id()).or_default().push(event);
        }
        runs
    }

    /// The sketches of every started run.
    fn sketches(&self) -> Vec<RunSketch> {
        self.runs()
            .values()
            .filter_map(|events| RunSketch::from_events(events))
            .collect()
    }

    /// Lists runs now.
    fn list_runs_now(
        &self,
        filter: RunListFilter,
    ) -> Result<Vec<RunListing>, StatsRepositoryError> {
        self.take_failure()?;
        check_run_list_filter(&filter)?;
        let mut listings: Vec<RunListing> = self
            .sketches()
            .into_iter()
            .map(|sketch| sketch.listing)
            .filter(|listing| {
                filter
                    .execution_mode
                    .is_none_or(|mode| mode == listing.execution_mode)
                    && filter.status.is_none_or(|status| status == listing.status)
            })
            .collect();
        listings.sort_by(|left, right| {
            (right.started_at, right.run_id).cmp(&(left.started_at, left.run_id))
        });
        listings.truncate(usize::try_from(filter.limit.get()).unwrap_or(usize::MAX));
        Ok(listings)
    }

    /// Loads a run's facts now.
    fn load_attempt_facts_now(
        &self,
        run_id: RunId,
    ) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
        self.take_failure()?;
        let events = self.runs().remove(&run_id).unwrap_or_default();
        if RunSketch::from_events(&events).is_none() {
            return Err(StatsRepositoryError::RunNotFound { run_id });
        }
        Ok(fold_run_events(&events)?)
    }

    /// Loads matching facts now.
    fn load_facts_matching_now(
        &self,
        filter: &StatsFilter,
    ) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
        self.take_failure()?;
        check_stats_filter(filter)?;
        let mut facts = Vec::new();
        for events in self.runs().values() {
            facts.extend(fold_run_events_matching(events, filter)?);
        }
        Ok(facts)
    }

    /// Finds the previous comparable run now.
    fn previous_comparable_run_now(
        &self,
        run_id: RunId,
    ) -> Result<Option<RunId>, StatsRepositoryError> {
        self.take_failure()?;
        let sketches = self.sketches();
        let Some(current) = sketches
            .iter()
            .find(|sketch| sketch.listing.run_id == run_id)
        else {
            return Err(StatsRepositoryError::RunNotFound { run_id });
        };
        Ok(sketches
            .iter()
            .filter(|candidate| {
                candidate.listing.status == RunStatus::Completed
                    && candidate.listing.profile == current.listing.profile
                    && candidate.listing.execution_mode == current.listing.execution_mode
                    && candidate.scenarios == current.scenarios
                    && candidate.started_before(current)
            })
            .max_by_key(|candidate| (candidate.listing.started_at, candidate.listing.run_id))
            .map(|candidate| candidate.listing.run_id))
    }

    /// Loads an attempt's events now.
    fn load_attempt_events_now(
        &self,
        attempt_id: AttemptId,
    ) -> Result<Vec<RunEventEnvelope>, StatsRepositoryError> {
        self.take_failure()?;
        let events: Vec<RunEventEnvelope> = self
            .events
            .stored_events()
            .into_iter()
            .filter(|event| event.attempt_id() == Some(attempt_id))
            .collect();
        if events.is_empty() {
            return Err(StatsRepositoryError::AttemptNotFound { attempt_id });
        }
        Ok(events)
    }
}

impl StatsRepositoryPort for InMemoryStatsRepository {
    fn list_runs(
        &self,
        filter: &RunListFilter,
    ) -> impl Future<Output = Result<Vec<RunListing>, StatsRepositoryError>> + Send {
        ready(self.list_runs_now(*filter))
    }

    fn load_attempt_facts(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<AttemptFact>, StatsRepositoryError>> + Send {
        ready(self.load_attempt_facts_now(run_id))
    }

    fn load_facts_matching(
        &self,
        filter: &StatsFilter,
    ) -> impl Future<Output = Result<Vec<AttemptFact>, StatsRepositoryError>> + Send {
        ready(self.load_facts_matching_now(filter))
    }

    fn previous_comparable_run(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunId>, StatsRepositoryError>> + Send {
        ready(self.previous_comparable_run_now(run_id))
    }

    fn load_attempt_events(
        &self,
        attempt_id: AttemptId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, StatsRepositoryError>> + Send {
        ready(self.load_attempt_events_now(attempt_id))
    }
}

impl RunRepositoryPort for InMemoryStatsRepository {
    fn append_events(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> impl Future<Output = Result<AppendReceipt, RunRepositoryError>> + Send {
        self.events.append_events(batch)
    }

    fn load_run_progress(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunProgress>, RunRepositoryError>> + Send {
        self.events.load_run_progress(run_id)
    }

    fn list_unfinished_runs(
        &self,
    ) -> impl Future<Output = Result<Vec<RunId>, RunRepositoryError>> + Send {
        self.events.list_unfinished_runs()
    }

    fn load_run_events(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, RunRepositoryError>> + Send {
        self.events.load_run_events(run_id)
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{execution::events::progress::RunProgress, primitives::ids::RunId};

    use super::*;
    use crate::contracts::{
        run_repository::{RunRepositoryContract, fixture_run_id},
        stats_repository::StatsRepositoryContract,
    };

    #[tokio::test]
    async fn contract_when_run_against_fake_passes() {
        // Arrange
        let contract = StatsRepositoryContract::new().unwrap();

        // Act
        let result = contract
            .verify(|| async {
                let repository = InMemoryStatsRepository::new();
                (repository.clone(), repository)
            })
            .await;

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn fail_next_calls_when_set_fails_that_many_reads_then_recovers() {
        // Arrange
        let repository = InMemoryStatsRepository::new();
        let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
        let attempt_id = AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2));
        repository.fail_next_calls(5);

        // Act
        let failed = [
            repository.list_runs(&RunListFilter::default()).await.err(),
            repository.load_attempt_facts(run_id).await.err(),
            repository
                .load_facts_matching(&StatsFilter::default())
                .await
                .err(),
            repository.previous_comparable_run(run_id).await.err(),
            repository.load_attempt_events(attempt_id).await.err(),
        ];
        let recovered = repository.list_runs(&RunListFilter::default()).await;

        // Assert
        let unavailable = StatsRepositoryError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        };
        assert!(
            failed
                .iter()
                .all(|error| error.as_ref() == Some(&unavailable))
        );
        assert_eq!(recovered, Ok(Vec::new()));
    }

    #[tokio::test]
    async fn run_repository_side_when_written_answers_like_the_inner_fake() {
        // Arrange
        let repository = InMemoryStatsRepository::new();
        let story = RunRepositoryContract::new()
            .unwrap()
            .story_events()
            .to_vec();
        let run_id = fixture_run_id(1);

        // Act
        let receipt = repository.append_events(story.clone()).await.unwrap();
        let loaded = repository.load_run_events(run_id).await.unwrap();
        let progress = repository.load_run_progress(run_id).await.unwrap();
        let unfinished = repository.list_unfinished_runs().await.unwrap();

        // Assert
        assert_eq!(receipt.newly_stored, story.len());
        assert_eq!(loaded, story);
        assert_eq!(
            progress,
            Some(RunProgress::from_events(run_id, &story).unwrap())
        );
        assert_eq!(unfinished, vec![run_id]);
    }

    #[tokio::test]
    async fn reading_when_events_are_shared_answers_from_the_shared_events() {
        // Arrange
        let events = Arc::new(InMemoryRunRepository::new());
        let repository = InMemoryStatsRepository::reading(Arc::clone(&events));
        let story = RunRepositoryContract::new()
            .unwrap()
            .story_events()
            .to_vec();

        // Act
        events.append_events(story).await.unwrap();
        let listed = repository
            .list_runs(&RunListFilter::default())
            .await
            .unwrap();

        // Assert
        assert!(Arc::ptr_eq(repository.run_repository(), &events));
        assert_eq!(
            listed.iter().map(|run| run.run_id).collect::<Vec<_>>(),
            vec![fixture_run_id(1)]
        );
    }

    #[tokio::test]
    async fn load_attempt_facts_when_the_run_never_started_reports_run_not_found() {
        // Arrange
        let repository = InMemoryStatsRepository::new();
        let story = RunRepositoryContract::new()
            .unwrap()
            .story_events()
            .to_vec();
        let without_start: Vec<RunEventEnvelope> = story
            .into_iter()
            .filter(|event| !matches!(event.payload(), RunEventPayload::RunStarted { .. }))
            .collect();
        let run_id = fixture_run_id(1);
        repository.append_events(without_start).await.unwrap();

        // Act
        let result = repository.load_attempt_facts(run_id).await;

        // Assert
        assert_eq!(result, Err(StatsRepositoryError::RunNotFound { run_id }));
    }
}
