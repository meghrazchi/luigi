//! The in-memory fake `FindingTriagePort`.
//!
//! Records are kept in append order, as the database keeps them. The fake can be told to fail
//! the next calls with `Unavailable`.

use std::{
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    execution::mode::ExecutionMode,
    ports::finding_triage::{FindingTriageError, FindingTriagePort, check_history_limit},
    results::triage::{TriageKey, TriageRecord},
};

/// The reason given by injected failures.
pub const INJECTED_FAILURE: &str = "injected failure";

/// What the fake shares between its clones.
#[derive(Debug, Default)]
struct TriageState {
    records: Vec<TriageRecord>,
    failures_remaining: usize,
}

impl TriageState {
    /// Uses up one injected failure, if any are left.
    fn take_failure(&mut self) -> Result<(), FindingTriageError> {
        if self.failures_remaining == 0 {
            return Ok(());
        }
        self.failures_remaining = self.failures_remaining.saturating_sub(1);
        Err(FindingTriageError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        })
    }
}

/// Locks the shared state, recovering from a poisoned lock.
fn lock_state(state: &Mutex<TriageState>) -> MutexGuard<'_, TriageState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The records of `keep`, newest first: by time descending, the later append first.
fn newest_first(
    records: &[TriageRecord],
    keep: impl Fn(&TriageRecord) -> bool,
) -> Vec<TriageRecord> {
    let mut kept: Vec<TriageRecord> = records
        .iter()
        .filter(|record| keep(record))
        .cloned()
        .collect();
    kept.reverse();
    // A stable sort keeps the later append first among equal times.
    kept.sort_by_key(|record| std::cmp::Reverse(record.recorded_at()));
    kept
}

/// A `FindingTriagePort` that keeps the records in memory.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::ports::finding_triage::FindingTriagePort;
/// use luigi_core::primitives::{ids::PlanId, time::UtcTimestamp};
/// use luigi_core::results::triage::{TriageKey, TriageRecord, TriageState};
/// use luigi_test_support::fakes::finding_triage::InMemoryFindingTriage;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let triage = InMemoryFindingTriage::new();
/// let key = TriageKey {
///     plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///     technique_id: None,
///     execution_mode: ExecutionMode::Sandbox,
/// };
/// let record = TriageRecord::new(
///     key.clone(),
///     TriageState::Acknowledged,
///     "alice",
///     UtcTimestamp::from_unix_milliseconds(1_000)?,
///     None,
/// )?;
/// triage.append(&record).await?;
/// assert_eq!(triage.history(&key, 10).await?, vec![record]);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default)]
pub struct InMemoryFindingTriage {
    state: Arc<Mutex<TriageState>>,
}

impl InMemoryFindingTriage {
    /// No record is stored.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes the next `count` calls fail with [`FindingTriageError::Unavailable`].
    pub fn fail_next_calls(&self, count: usize) {
        lock_state(&self.state).failures_remaining = count;
    }

    /// Every stored record, in append order (for assertions).
    #[must_use]
    pub fn records(&self) -> Vec<TriageRecord> {
        lock_state(&self.state).records.clone()
    }

    /// Uses up one injected failure, then returns a copy of the records.
    fn stored_records(&self) -> Result<Vec<TriageRecord>, FindingTriageError> {
        let mut state = lock_state(&self.state);
        state.take_failure()?;
        Ok(state.records.clone())
    }

    /// Appends now.
    fn append_now(&self, record: &TriageRecord) -> Result<(), FindingTriageError> {
        let mut state = lock_state(&self.state);
        state.take_failure()?;
        state.records.push(record.clone());
        drop(state);
        Ok(())
    }

    /// Reads one finding's history now.
    fn history_now(
        &self,
        key: &TriageKey,
        limit: usize,
    ) -> Result<Vec<TriageRecord>, FindingTriageError> {
        let records = self.stored_records()?;
        check_history_limit(limit)?;
        let mut history = newest_first(&records, |record| record.key() == key);
        history.truncate(limit);
        Ok(history)
    }

    /// Reads the newest record of every finding of a mode now.
    fn current_now(
        &self,
        execution_mode: ExecutionMode,
    ) -> Result<Vec<TriageRecord>, FindingTriageError> {
        let records = self.stored_records()?;
        let mut current: Vec<TriageRecord> = Vec::new();
        for record in newest_first(&records, |record| {
            record.key().execution_mode == execution_mode
        }) {
            if !current.iter().any(|kept| kept.key() == record.key()) {
                current.push(record);
            }
        }
        current.sort_by(|left, right| {
            (&left.key().plan_id, &left.key().technique_id)
                .cmp(&(&right.key().plan_id, &right.key().technique_id))
        });
        Ok(current)
    }
}

impl FindingTriagePort for InMemoryFindingTriage {
    fn append(
        &self,
        record: &TriageRecord,
    ) -> impl Future<Output = Result<(), FindingTriageError>> + Send {
        ready(self.append_now(record))
    }

    fn history(
        &self,
        key: &TriageKey,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send {
        ready(self.history_now(key, limit))
    }

    fn current_records(
        &self,
        execution_mode: ExecutionMode,
    ) -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send {
        ready(self.current_now(execution_mode))
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        primitives::{ids::PlanId, time::UtcTimestamp},
        results::triage::TriageState,
    };

    use super::*;
    use crate::contracts::finding_triage::FindingTriageContract;

    fn record() -> TriageRecord {
        TriageRecord::new(
            TriageKey {
                plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap(),
                technique_id: None,
                execution_mode: ExecutionMode::Sandbox,
            },
            TriageState::Fixed,
            "alice",
            UtcTimestamp::from_unix_milliseconds(1).unwrap(),
            None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn contract_when_run_against_fake_passes() {
        // Arrange
        let contract = FindingTriageContract::new().unwrap();

        // Act
        let result = contract
            .verify(|| async { InMemoryFindingTriage::new() })
            .await;

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn fail_next_calls_when_set_fails_that_many_calls_then_recovers() {
        // Arrange
        let triage = InMemoryFindingTriage::new();
        triage.fail_next_calls(3);

        // Act
        let failed = [
            triage.append(&record()).await.err(),
            triage.history(record().key(), 1).await.err(),
            triage.current_records(ExecutionMode::Sandbox).await.err(),
        ];
        let recovered = triage.append(&record()).await;

        // Assert
        let unavailable = FindingTriageError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        };
        assert!(
            failed
                .iter()
                .all(|error| error.as_ref() == Some(&unavailable))
        );
        assert_eq!(recovered, Ok(()));
        assert_eq!(triage.records(), vec![record()]);
    }
}
