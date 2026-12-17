//! The asynchronous `FindingTriagePort`: the append-only triage records of findings
//! (ADR-0066 b, ADR-0012).
//!
//! Records are appended and never changed or deleted. Every adapter must pass the contract
//! suite in `luigi_test_support::contracts::finding_triage`.

use std::future::Future;

use crate::{
    execution::mode::ExecutionMode,
    results::triage::{TriageKey, TriageRecord},
};

/// The most records one [`FindingTriagePort::history`] call may return.
pub const MAX_TRIAGE_HISTORY: usize = 500;

/// Errors of a triage store.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::finding_triage::FindingTriageError;
///
/// let error = FindingTriageError::Unavailable { reason: "timeout".to_owned() };
/// assert!(error.to_string().contains("try again"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FindingTriageError {
    /// The store cannot be reached or timed out. Nothing from the call was stored.
    #[error(
        "the triage store is unavailable: {reason}; check that the database is reachable and \
         try again"
    )]
    Unavailable {
        /// What went wrong.
        reason: String,
    },
    /// A stored record does not read back as a valid record.
    #[error(
        "a stored triage record is not valid: {reason}; check the database migrations with \
         `luigi doctor`"
    )]
    Corrupted {
        /// What is wrong with it.
        reason: String,
    },
    /// A history of zero or more than [`MAX_TRIAGE_HISTORY`] records was asked for.
    #[error("cannot load {limit} triage records; ask for 1 to {maximum}")]
    InvalidLimit {
        /// The requested limit.
        limit: usize,
        /// The largest allowed limit.
        maximum: usize,
    },
}

/// Checks a [`FindingTriagePort::history`] limit: 1 to [`MAX_TRIAGE_HISTORY`].
///
/// # Errors
///
/// Returns [`FindingTriageError::InvalidLimit`] for any other limit.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::finding_triage::{check_history_limit, MAX_TRIAGE_HISTORY};
///
/// assert!(check_history_limit(1).is_ok());
/// assert!(check_history_limit(0).is_err());
/// assert!(check_history_limit(MAX_TRIAGE_HISTORY + 1).is_err());
/// ```
pub const fn check_history_limit(limit: usize) -> Result<(), FindingTriageError> {
    if limit == 0 || limit > MAX_TRIAGE_HISTORY {
        return Err(FindingTriageError::InvalidLimit {
            limit,
            maximum: MAX_TRIAGE_HISTORY,
        });
    }
    Ok(())
}

/// Stores triage records. Records are never changed or deleted.
///
/// Rules every adapter keeps (checked by the shared contract suite):
///
/// - [`append`](Self::append) stores the record as given; appending the same record twice stores
///   two records.
/// - [`history`](Self::history) applies [`check_history_limit`] and returns up to `limit`
///   records of exactly that key (plan, technique or none, and mode), newest first: by
///   `recorded_at` descending, and among equal times the later append first.
/// - [`current_records`](Self::current_records) returns, for every key of the mode with at
///   least one record, its newest record as `history` orders them, sorted by plan and then technique (none
///   first).
///
/// # Examples
///
/// ```
/// use std::future::{ready, Future};
/// use std::pin::pin;
/// use std::task::{Context, Poll, Waker};
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::ports::finding_triage::*;
/// use luigi_core::results::triage::{TriageKey, TriageRecord};
///
/// struct Empty;
/// impl FindingTriagePort for Empty {
///     fn append(&self, _record: &TriageRecord) -> impl Future<Output = Result<(), FindingTriageError>> + Send {
///         ready(Err(FindingTriageError::Unavailable { reason: "read-only".to_owned() }))
///     }
///     fn history(&self, _key: &TriageKey, limit: usize)
///         -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send {
///         ready(check_history_limit(limit).map(|()| Vec::new()))
///     }
///     fn current_records(&self, _mode: ExecutionMode)
///         -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send {
///         ready(Ok(Vec::new()))
///     }
/// }
///
/// let mut future = pin!(Empty.current_records(ExecutionMode::Sandbox));
/// let polled = future.as_mut().poll(&mut Context::from_waker(Waker::noop()));
/// assert_eq!(polled, Poll::Ready(Ok(Vec::new())));
/// ```
pub trait FindingTriagePort: Send + Sync {
    /// Appends one record.
    ///
    /// # Errors
    ///
    /// Returns [`FindingTriageError::Unavailable`] when the store cannot be reached.
    fn append(
        &self,
        record: &TriageRecord,
    ) -> impl Future<Output = Result<(), FindingTriageError>> + Send;

    /// Loads up to `limit` records of one finding, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`FindingTriageError::InvalidLimit`] for a bad limit,
    /// [`FindingTriageError::Corrupted`] for a record that does not read back and
    /// [`FindingTriageError::Unavailable`] when the store cannot be reached.
    fn history(
        &self,
        key: &TriageKey,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send;

    /// Loads the newest record of every finding of one mode, sorted by plan and technique.
    ///
    /// # Errors
    ///
    /// Returns [`FindingTriageError::Corrupted`] for a record that does not read back and
    /// [`FindingTriageError::Unavailable`] when the store cannot be reached.
    fn current_records(
        &self,
        execution_mode: ExecutionMode,
    ) -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_history_limit_when_limit_is_within_bounds_accepts_it() {
        // Arrange
        let limits = [
            0,
            1,
            MAX_TRIAGE_HISTORY,
            MAX_TRIAGE_HISTORY.saturating_add(1),
        ];

        // Act
        let accepted: Vec<bool> = limits
            .iter()
            .map(|limit| check_history_limit(*limit).is_ok())
            .collect();

        // Assert
        assert_eq!(accepted, vec![false, true, true, false]);
    }

    #[test]
    fn errors_when_shown_say_what_to_do_next() {
        // Arrange
        let errors = [
            FindingTriageError::Unavailable {
                reason: "timeout".to_owned(),
            },
            FindingTriageError::Corrupted {
                reason: "bad state".to_owned(),
            },
            FindingTriageError::InvalidLimit {
                limit: 0,
                maximum: MAX_TRIAGE_HISTORY,
            },
        ];

        // Act
        let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();

        // Assert
        assert!(texts[0].ends_with("try again"));
        assert!(texts[1].contains("luigi doctor"));
        assert_eq!(texts[2], "cannot load 0 triage records; ask for 1 to 500");
    }
}
