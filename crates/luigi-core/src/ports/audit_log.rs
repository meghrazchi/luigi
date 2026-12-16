//! The asynchronous `AuditLogPort`: the append-only, hash-chained audit log (ADR-0021, ADR-0055).
//!
//! The chain itself is computed by [`crate::results::audit_chain`]; adapters store its records.
//! Every adapter must pass the contract suite in `luigi_test_support::contracts::audit_log`.

use std::future::Future;

use crate::{
    primitives::{content_hash::ContentHash, ids::AuditId},
    results::audit_chain::{
        AuditChainError, AuditEntry, AuditHead, AuditRecord, AuditSequence, ChainBreak,
    },
};

/// The most records one [`AuditLogPort::load_range`] call may return.
pub const MAX_AUDIT_RANGE: usize = 1_000;

/// Where an appended entry landed in the chain.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::audit_log::AuditReceipt;
/// use luigi_core::primitives::content_hash::ContentHash;
/// use luigi_core::results::audit_chain::AuditSequence;
///
/// let receipt = AuditReceipt { sequence: AuditSequence::FIRST, entry_hash: ContentHash::of_bytes(b"x") };
/// assert_eq!(receipt.sequence.get(), 1);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AuditReceipt {
    /// The record's sequence number.
    pub sequence: AuditSequence,
    /// The record's chain hash.
    pub entry_hash: ContentHash,
}

impl From<&AuditRecord> for AuditReceipt {
    fn from(record: &AuditRecord) -> Self {
        Self {
            sequence: record.sequence,
            entry_hash: record.entry_hash,
        }
    }
}

/// Errors of an audit log.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::audit_log::AuditLogError;
///
/// let error = AuditLogError::Unavailable { reason: "timeout".to_owned() };
/// assert!(error.is_retryable());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditLogError {
    /// The store cannot be reached or timed out. Nothing from the call was stored.
    #[error("audit log unavailable: {reason}; retry the same entry with back-off")]
    Unavailable {
        /// What went wrong.
        reason: String,
    },
    /// The audit ID is already stored with a different entry.
    #[error("audit entry {audit_id} is already stored with different content; use a new audit ID")]
    Conflict {
        /// The reused ID.
        audit_id: AuditId,
    },
    /// A range of zero or more than [`MAX_AUDIT_RANGE`] records was asked for.
    #[error("cannot load {limit} audit records; ask for 1 to {maximum}")]
    InvalidRange {
        /// The requested limit.
        limit: usize,
        /// The largest allowed limit.
        maximum: usize,
    },
    /// The chain could not be extended.
    #[error("cannot extend the audit chain: {source}")]
    Chain {
        /// Why.
        #[from]
        source: AuditChainError,
    },
    /// The stored chain does not verify.
    #[error("the stored audit chain is broken: {source}")]
    Broken {
        /// Where and why.
        #[from]
        source: ChainBreak,
    },
}

impl AuditLogError {
    /// Whether the same call may succeed when retried.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::audit_log::AuditLogError;
    ///
    /// assert!(!AuditLogError::InvalidRange { limit: 0, maximum: 1_000 }.is_retryable());
    /// ```
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }
}

/// Checks a [`AuditLogPort::load_range`] limit: 1 to [`MAX_AUDIT_RANGE`].
///
/// # Errors
///
/// Returns [`AuditLogError::InvalidRange`] for any other limit.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::audit_log::{check_audit_range, MAX_AUDIT_RANGE};
///
/// assert!(check_audit_range(1).is_ok());
/// assert!(check_audit_range(0).is_err());
/// assert!(check_audit_range(MAX_AUDIT_RANGE + 1).is_err());
/// ```
pub const fn check_audit_range(limit: usize) -> Result<(), AuditLogError> {
    if limit == 0 || limit > MAX_AUDIT_RANGE {
        return Err(AuditLogError::InvalidRange {
            limit,
            maximum: MAX_AUDIT_RANGE,
        });
    }
    Ok(())
}

/// Stores audit entries as a BLAKE3 hash chain. Records are never changed or deleted.
///
/// Rules every adapter keeps (checked by the shared contract suite):
///
/// - [`append`](Self::append) links the entry to the current head with
///   [`AuditChain`](crate::results::audit_chain::AuditChain), atomically with respect to other
///   appends. It is idempotent by [`AuditId`]: the same entry again returns the original
///   receipt; a different entry with a stored ID fails with [`AuditLogError::Conflict`].
/// - [`load_range`](Self::load_range) applies [`check_audit_range`] and returns up to `limit`
///   records from `first` on, in sequence order.
/// - [`latest_head`](Self::latest_head) returns the last record's head, or
///   [`AuditHead::genesis`] for an empty log.
///
/// # Examples
///
/// ```
/// use std::future::{ready, Future};
/// use std::pin::pin;
/// use std::task::{Context, Poll, Waker};
/// use luigi_core::ports::audit_log::*;
/// use luigi_core::results::audit_chain::*;
///
/// struct Empty;
/// impl AuditLogPort for Empty {
///     fn append(&self, _entry: AuditEntry) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send {
///         ready(Err(AuditLogError::Unavailable { reason: "read-only".to_owned() }))
///     }
///     fn load_range(
///         &self,
///         _first: AuditSequence,
///         limit: usize,
///     ) -> impl Future<Output = Result<Vec<AuditRecord>, AuditLogError>> + Send {
///         ready(check_audit_range(limit).map(|()| Vec::new()))
///     }
///     fn latest_head(&self) -> impl Future<Output = Result<AuditHead, AuditLogError>> + Send {
///         ready(Ok(AuditHead::genesis()))
///     }
/// }
///
/// let mut future = pin!(Empty.latest_head());
/// let polled = future.as_mut().poll(&mut Context::from_waker(Waker::noop()));
/// assert_eq!(polled, Poll::Ready(Ok(AuditHead::genesis())));
/// ```
pub trait AuditLogPort: Send + Sync {
    /// Appends one entry to the chain.
    ///
    /// # Errors
    ///
    /// Returns [`AuditLogError::Conflict`] for a reused audit ID,
    /// [`AuditLogError::Chain`] when the chain is full, [`AuditLogError::Broken`] when the stored
    /// head does not verify, and [`AuditLogError::Unavailable`] when the store cannot be reached.
    fn append(
        &self,
        entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send;

    /// Loads up to `limit` records starting at `first`, in sequence order.
    ///
    /// # Errors
    ///
    /// Returns [`AuditLogError::InvalidRange`] for a bad limit and
    /// [`AuditLogError::Unavailable`] when the store cannot be reached.
    fn load_range(
        &self,
        first: AuditSequence,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<AuditRecord>, AuditLogError>> + Send;

    /// Returns the head of the chain.
    ///
    /// # Errors
    ///
    /// Returns [`AuditLogError::Unavailable`] when the store cannot be reached.
    fn latest_head(&self) -> impl Future<Output = Result<AuditHead, AuditLogError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::results::audit_chain::{
        AuditActor, AuditChain, AuditSafetyDecision, ChainBreakReason,
    };

    #[test]
    fn check_audit_range_when_limit_is_within_bounds_accepts_it() {
        // Arrange
        let limits = [0, 1, MAX_AUDIT_RANGE, MAX_AUDIT_RANGE.saturating_add(1)];

        // Act
        let accepted: Vec<bool> = limits
            .iter()
            .map(|limit| check_audit_range(*limit).is_ok())
            .collect();

        // Assert
        assert_eq!(accepted, vec![false, true, true, false]);
    }

    #[test]
    fn receipt_when_built_from_a_record_copies_sequence_and_hash() {
        // Arrange
        let record = AuditChain::new()
            .append(AuditEntry {
                audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
                occurred_at: crate::primitives::time::UtcTimestamp::from_unix_milliseconds(0)
                    .unwrap(),
                actor: AuditActor::CliUser {
                    user: "alice".to_owned(),
                },
                action: "db.migrate".to_owned(),
                target: "database".to_owned(),
                safety_decision: AuditSafetyDecision::NotEvaluated,
                details: serde_json::Value::Null,
            })
            .unwrap();

        // Act
        let receipt = AuditReceipt::from(&record);

        // Assert
        assert_eq!(receipt.sequence, record.sequence);
        assert_eq!(receipt.entry_hash, record.entry_hash);
    }

    #[test]
    fn is_retryable_when_error_is_unavailable_is_the_only_true_case() {
        // Arrange
        let errors = [
            AuditLogError::Unavailable {
                reason: "down".to_owned(),
            },
            AuditLogError::Conflict {
                audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            },
            AuditLogError::InvalidRange {
                limit: 0,
                maximum: MAX_AUDIT_RANGE,
            },
            AuditLogError::from(AuditChainError::SequenceExhausted),
            AuditLogError::from(ChainBreak {
                index: 0,
                sequence: AuditSequence::FIRST,
                reason: ChainBreakReason::EntryHashMismatch,
            }),
        ];

        // Act
        let retryable: Vec<bool> = errors.iter().map(AuditLogError::is_retryable).collect();

        // Assert
        assert_eq!(retryable, vec![true, false, false, false, false]);
        assert!(errors.iter().all(|error| !error.to_string().is_empty()));
        let with_source: Vec<bool> = errors
            .iter()
            .map(|error| std::error::Error::source(error).is_some())
            .collect();
        assert_eq!(with_source, vec![false, false, false, true, true]);
    }
}
