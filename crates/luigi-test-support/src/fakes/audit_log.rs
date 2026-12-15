//! The in-memory fake `AuditLogPort`.
//!
//! It builds the real BLAKE3 chain with `AuditChain`, is idempotent by audit ID, and can be told
//! to fail the next calls with `Unavailable` for retry tests.

use std::{
    collections::BTreeMap,
    future::{Future, ready},
    sync::{Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    ports::audit_log::{AuditLogError, AuditLogPort, AuditReceipt, check_audit_range},
    primitives::ids::AuditId,
    results::audit_chain::{AuditChain, AuditEntry, AuditHead, AuditRecord, AuditSequence},
};

/// The reason given by injected failures.
pub const INJECTED_FAILURE: &str = "injected failure";

/// Everything the fake stores.
#[derive(Debug, Default)]
struct LogState {
    base: AuditHead,
    records: Vec<AuditRecord>,
    by_id: BTreeMap<AuditId, AuditRecord>,
    failures_remaining: usize,
}

impl LogState {
    /// Uses up one injected failure, if any are left.
    fn take_failure(&mut self) -> Result<(), AuditLogError> {
        if self.failures_remaining == 0 {
            return Ok(());
        }
        self.failures_remaining = self.failures_remaining.saturating_sub(1);
        Err(AuditLogError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        })
    }

    /// The current head.
    fn head(&self) -> AuditHead {
        self.records.last().map_or(self.base, AuditRecord::head)
    }
}

/// An `AuditLogPort` that keeps the chain in memory.
///
/// # Examples
///
/// ```
/// use luigi_test_support::fakes::audit_log::InMemoryAuditLog;
///
/// assert!(InMemoryAuditLog::new().records().is_empty());
/// ```
#[derive(Debug, Default)]
pub struct InMemoryAuditLog {
    state: Mutex<LogState>,
}

impl InMemoryAuditLog {
    /// An empty log that starts at the genesis head.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty log whose chain continues after `head`, as if earlier records were archived.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::audit_chain::AuditHead;
    /// use luigi_test_support::fakes::audit_log::InMemoryAuditLog;
    ///
    /// assert!(InMemoryAuditLog::continuing_after(AuditHead::genesis()).records().is_empty());
    /// ```
    #[must_use]
    pub fn continuing_after(head: AuditHead) -> Self {
        Self {
            state: Mutex::new(LogState {
                base: head,
                ..LogState::default()
            }),
        }
    }

    /// Makes the next `count` calls (of any method) fail with [`AuditLogError::Unavailable`].
    pub fn fail_next_calls(&self, count: usize) {
        self.lock().failures_remaining = count;
    }

    /// Every stored record, in order (for assertions).
    #[must_use]
    pub fn records(&self) -> Vec<AuditRecord> {
        self.lock().records.clone()
    }

    /// Locks the state, recovering from a poisoned lock.
    fn lock(&self) -> MutexGuard<'_, LogState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends one entry now.
    fn append_now(&self, entry: AuditEntry) -> Result<AuditReceipt, AuditLogError> {
        let mut state = self.lock();
        state.take_failure()?;
        if let Some(stored) = state.by_id.get(&entry.audit_id) {
            if stored.entry != entry {
                return Err(AuditLogError::Conflict {
                    audit_id: entry.audit_id,
                });
            }
            return Ok(AuditReceipt::from(stored));
        }
        let record = AuditChain::resume(state.head()).append(entry)?;
        state.by_id.insert(record.entry.audit_id, record.clone());
        let receipt = AuditReceipt::from(&record);
        state.records.push(record);
        drop(state);
        Ok(receipt)
    }

    /// Loads a range now.
    fn load_range_now(
        &self,
        first: AuditSequence,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, AuditLogError> {
        let mut state = self.lock();
        state.take_failure()?;
        check_audit_range(limit)?;
        Ok(state
            .records
            .iter()
            .filter(|record| record.sequence >= first)
            .take(limit)
            .cloned()
            .collect())
    }

    /// Reads the head now.
    fn latest_head_now(&self) -> Result<AuditHead, AuditLogError> {
        let mut state = self.lock();
        state.take_failure()?;
        Ok(state.head())
    }
}

impl AuditLogPort for InMemoryAuditLog {
    fn append(
        &self,
        entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send {
        ready(self.append_now(entry))
    }

    fn load_range(
        &self,
        first: AuditSequence,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<AuditRecord>, AuditLogError>> + Send {
        ready(self.load_range_now(first, limit))
    }

    fn latest_head(&self) -> impl Future<Output = Result<AuditHead, AuditLogError>> + Send {
        ready(self.latest_head_now())
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        primitives::content_hash::ContentHash,
        results::audit_chain::{AuditChainError, verify_chain_from},
    };

    use super::*;
    use crate::contracts::audit_log::AuditLogContract;

    fn sample_audit_entry(index: usize) -> AuditEntry {
        AuditLogContract::new().unwrap().entries()[index].clone()
    }

    #[tokio::test]
    async fn contract_when_run_against_fake_passes() {
        // Arrange
        let contract = AuditLogContract::new().unwrap();

        // Act
        let result = contract.verify(|| async { InMemoryAuditLog::new() }).await;

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn fail_next_calls_when_set_fails_that_many_calls_then_recovers() {
        // Arrange
        let log = InMemoryAuditLog::new();
        log.fail_next_calls(3);

        // Act
        let failed = [
            log.append(sample_audit_entry(1)).await.err(),
            log.load_range(AuditSequence::FIRST, 1).await.err(),
            log.latest_head().await.err(),
        ];
        let recovered = log.append(sample_audit_entry(1)).await;

        // Assert
        let unavailable = AuditLogError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        };
        assert!(
            failed
                .iter()
                .all(|error| error.as_ref() == Some(&unavailable))
        );
        assert_eq!(recovered.unwrap().sequence, AuditSequence::FIRST);
        assert_eq!(log.records().len(), 1);
    }

    #[tokio::test]
    async fn continuing_after_when_appending_links_to_the_given_head() {
        // Arrange
        let anchor = AuditHead {
            sequence: AuditSequence::new(41),
            entry_hash: ContentHash::of_bytes(b"archived"),
        };
        let log = InMemoryAuditLog::continuing_after(anchor);

        // Act
        let receipt = log.append(sample_audit_entry(1)).await.unwrap();

        // Assert
        assert_eq!(receipt.sequence, AuditSequence::new(42));
        assert_eq!(
            verify_chain_from(anchor, &log.records()),
            Ok(log.latest_head().await.unwrap())
        );
    }

    #[tokio::test]
    async fn append_when_the_chain_is_full_returns_chain_error() {
        // Arrange
        let log = InMemoryAuditLog::continuing_after(AuditHead {
            sequence: AuditSequence::new(u64::MAX),
            entry_hash: ContentHash::of_bytes(b"full"),
        });

        // Act
        let result = log.append(sample_audit_entry(1)).await;

        // Assert
        assert_eq!(
            result,
            Err(AuditLogError::Chain {
                source: AuditChainError::SequenceExhausted
            })
        );
        assert_eq!(log.records(), Vec::new());
    }
}
