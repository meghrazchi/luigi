//! The contract suite for `AuditLogPort` (ADR-0021, ADR-0055).
//!
//! The in-memory fake and the PostgreSQL adapter in `luigi-store` run the same suite. Every check
//! gets a fresh, empty log from the factory. The fixture entries carry details that a database
//! round trip can damage (non-ASCII text, nested JSON with unsorted keys, floating-point
//! numbers), because the chain hashes their canonical JSON.

use std::{fmt, future::Future};

use luigi_core::{
    ports::audit_log::{AuditLogError, AuditLogPort, AuditReceipt, MAX_AUDIT_RANGE},
    primitives::ids::AuditId,
    results::audit_chain::{
        AuditChain, AuditEntry, AuditHead, AuditRecord, AuditSequence, verify_chain,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};

/// A broken port contract: which check failed and why.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::audit_log::ContractViolation;
///
/// let violation = ContractViolation { check: "append-chain", detail: "wrong hash".to_owned() };
/// assert!(violation.to_string().contains("append-chain"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractViolation {
    /// The name of the failed check.
    pub check: &'static str,
    /// What went wrong.
    pub detail: String,
}

impl fmt::Display for ContractViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "audit log contract violated by check `{}`: {}",
            self.check, self.detail
        )
    }
}

impl std::error::Error for ContractViolation {}

/// How many fixture entries the suite uses.
const ENTRY_COUNT: u64 = 5;

/// The JSON of fixture entry `number`.
fn entry_json(number: u64) -> Value {
    let actor = match number % 4 {
        0 => json!({ "kind": "cli-user", "user": "alice" }),
        1 => json!({ "kind": "mcp-client", "client": "ide-assistant" }),
        2 => json!({ "kind": "ui-session", "user": "bob", "session": "session-7" }),
        _ => json!({ "kind": "system", "component": "reconciler" }),
    };
    let safety_decision = match number % 3 {
        0 => json!({ "decision": "not-evaluated" }),
        1 => json!({ "decision": "allowed" }),
        _ => {
            json!({ "decision": "blocked", "violations": ["live mode requires a scope authorization"] })
        }
    };
    json!({
        "audit_id": AuditId::from_ulid(ulid::Ulid::from_parts(number, 1)).to_string(),
        "occurred_at": "2026-12-15T10:00:00Z",
        "actor": actor,
        "action": "run.start",
        "target": format!("run/{number}"),
        "safety_decision": safety_decision,
        "details": {
            "zeta": [number, 0.25, "Grüße ✓"],
            "alpha": { "mode": "sandbox", "approved": null },
        },
    })
}

/// Decodes the fixtures, naming the `fixtures` check when they no longer match the audit model.
fn decode_fixtures(fixtures: Value) -> Result<Fixtures, ContractViolation> {
    serde_json::from_value(fixtures).map_err(|error| ContractViolation {
        check: "fixtures",
        detail: format!("the fixture entries do not decode: {error}"),
    })
}

/// Builds the error mapper of one check.
fn failed_in(check: &'static str) -> impl Fn(AuditLogError) -> ContractViolation {
    move |error| ContractViolation {
        check,
        detail: error.to_string(),
    }
}

/// Compares what a check observed with what the contract expects.
fn expect_equal<Observed: PartialEq + fmt::Debug>(
    check: &'static str,
    observed: &Observed,
    expected: &Observed,
) -> Result<(), ContractViolation> {
    if observed == expected {
        return Ok(());
    }
    Err(ContractViolation {
        check,
        detail: format!("expected {expected:?}, observed {observed:?}"),
    })
}

/// The contract suite for `AuditLogPort`, with its fixture entries.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::audit_log::AuditLogContract;
/// use luigi_test_support::fakes::audit_log::InMemoryAuditLog;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let contract = AuditLogContract::new()?;
/// contract.verify(|| async { InMemoryAuditLog::new() }).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct AuditLogContract {
    fixtures: Fixtures,
}

/// Every entry the suite uses, decoded from JSON.
#[derive(Clone, Debug, Deserialize)]
struct Fixtures {
    first: AuditEntry,
    entries: Vec<AuditEntry>,
}

impl AuditLogContract {
    /// Builds the suite and decodes its fixture entries.
    ///
    /// # Errors
    ///
    /// Returns a [`ContractViolation`] for the check `fixtures` when the fixture entries no
    /// longer match the audit model.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::contracts::audit_log::AuditLogContract;
    ///
    /// assert_eq!(AuditLogContract::new()?.entries().len(), 5);
    /// # Ok::<(), luigi_test_support::contracts::audit_log::ContractViolation>(())
    /// ```
    pub fn new() -> Result<Self, ContractViolation> {
        let entries: Vec<Value> = (1..=ENTRY_COUNT).map(entry_json).collect();
        decode_fixtures(json!({ "first": entry_json(1), "entries": entries }))
            .map(|fixtures| Self { fixtures })
    }

    /// The fixture entries, with distinct audit IDs and every actor and decision kind.
    #[must_use]
    pub fn entries(&self) -> &[AuditEntry] {
        &self.fixtures.entries
    }

    /// Runs every check, each against a fresh log from `factory`:
    ///
    /// 1. `append-chain`: an empty log's head is the genesis head; appends return the receipts
    ///    and store the records that [`AuditChain`] computes; the stored chain verifies;
    /// 2. `idempotent-append`: the same entry again returns its first receipt; another entry
    ///    with a stored audit ID is a conflict and changes nothing;
    /// 3. `range`: ranges return the right records in order, an empty range past the end, and
    ///    reject a limit of 0 or above [`MAX_AUDIT_RANGE`].
    ///
    /// # Errors
    ///
    /// Returns the first [`ContractViolation`].
    pub async fn verify<Log, Factory, Creating>(
        &self,
        mut factory: Factory,
    ) -> Result<(), ContractViolation>
    where
        Log: AuditLogPort,
        Factory: FnMut() -> Creating,
        Creating: Future<Output = Log>,
    {
        self.check_append_chain(&factory().await).await?;
        self.check_idempotent_append(&factory().await).await?;
        self.check_range(&factory().await).await
    }

    /// Appends every fixture entry.
    async fn append_all(
        &self,
        log: &impl AuditLogPort,
        check: &'static str,
    ) -> Result<Vec<AuditReceipt>, ContractViolation> {
        let mut receipts = Vec::new();
        for entry in &self.fixtures.entries {
            receipts.push(log.append(entry.clone()).await.map_err(failed_in(check))?);
        }
        Ok(receipts)
    }

    /// Check 1: appends build the expected chain.
    async fn check_append_chain(&self, log: &impl AuditLogPort) -> Result<(), ContractViolation> {
        const CHECK: &str = "append-chain";
        let map = failed_in(CHECK);
        let head_before = log.latest_head().await.map_err(&map)?;
        let receipts = self.append_all(log, CHECK).await?;
        let records = log
            .load_range(AuditSequence::FIRST, MAX_AUDIT_RANGE)
            .await
            .map_err(&map)?;
        let head_after = log.latest_head().await.map_err(&map)?;
        let mut chain = AuditChain::new();
        let expected_records: Option<Vec<AuditRecord>> = self
            .fixtures
            .entries
            .iter()
            .map(|entry| chain.append(entry.clone()).ok())
            .collect();
        let expected_receipts: Option<Vec<AuditReceipt>> = expected_records
            .as_ref()
            .map(|expected| expected.iter().map(AuditReceipt::from).collect());
        let verified = verify_chain(&records);
        expect_equal(
            CHECK,
            &(
                head_before,
                Some(receipts),
                Some(records),
                verified,
                head_after,
            ),
            &(
                AuditHead::genesis(),
                expected_receipts,
                expected_records,
                Ok(()),
                chain.head(),
            ),
        )
    }

    /// Check 2: appends are idempotent by audit ID.
    async fn check_idempotent_append(
        &self,
        log: &impl AuditLogPort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "idempotent-append";
        let map = failed_in(CHECK);
        let original = &self.fixtures.first;
        let first = log.append(original.clone()).await.map_err(&map)?;
        let again = log.append(original.clone()).await.map_err(&map)?;
        let changed = AuditEntry {
            action: "run.abort".to_owned(),
            ..original.clone()
        };
        let conflicting = log.append(changed).await;
        let head = log.latest_head().await.map_err(&map)?;
        expect_equal(
            CHECK,
            &(again, conflicting, head.sequence),
            &(
                first,
                Err(AuditLogError::Conflict {
                    audit_id: original.audit_id,
                }),
                AuditSequence::FIRST,
            ),
        )
    }

    /// Check 3: ranges and their limits.
    async fn check_range(&self, log: &impl AuditLogPort) -> Result<(), ContractViolation> {
        const CHECK: &str = "range";
        let map = failed_in(CHECK);
        self.append_all(log, CHECK).await?;
        let middle = log
            .load_range(AuditSequence::new(2), 2)
            .await
            .map_err(&map)?;
        let past_end = log
            .load_range(AuditSequence::new(ENTRY_COUNT.saturating_add(1)), 10)
            .await
            .map_err(&map)?;
        let zero = log.load_range(AuditSequence::FIRST, 0).await;
        let too_many = log
            .load_range(AuditSequence::FIRST, MAX_AUDIT_RANGE.saturating_add(1))
            .await;
        let invalid = |limit| {
            Err(AuditLogError::InvalidRange {
                limit,
                maximum: MAX_AUDIT_RANGE,
            })
        };
        expect_equal(
            CHECK,
            &(
                middle
                    .iter()
                    .map(|record| record.sequence.get())
                    .collect::<Vec<u64>>(),
                past_end,
                zero,
                too_many,
            ),
            &(
                vec![2, 3],
                Vec::new(),
                invalid(0),
                invalid(MAX_AUDIT_RANGE.saturating_add(1)),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;
    use crate::fakes::audit_log::InMemoryAuditLog;

    /// A deliberate misbehaviour of the wrapped fake.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// Fail the n-th call (counted from 1 across every log of one suite run).
        FailCall(usize),
        /// Append a repeated entry again instead of returning the first receipt.
        DuplicatesAppended,
        /// Ignore the range limit.
        IgnoresLimit,
    }

    struct FaultyLog {
        inner: InMemoryAuditLog,
        fault: Fault,
        calls: Arc<AtomicUsize>,
    }

    impl FaultyLog {
        fn check_call(&self) -> Result<(), AuditLogError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            match self.fault {
                Fault::FailCall(failing) if failing == call => Err(AuditLogError::Unavailable {
                    reason: "injected".to_owned(),
                }),
                _ => Ok(()),
            }
        }
    }

    impl AuditLogPort for FaultyLog {
        async fn append(&self, entry: AuditEntry) -> Result<AuditReceipt, AuditLogError> {
            self.check_call()?;
            match self.fault {
                Fault::DuplicatesAppended => {
                    let fresh = AuditEntry {
                        audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(
                            99,
                            u128::try_from(self.inner.records().len()).unwrap(),
                        )),
                        ..entry
                    };
                    self.inner.append(fresh).await
                }
                _ => self.inner.append(entry).await,
            }
        }

        async fn load_range(
            &self,
            first: AuditSequence,
            limit: usize,
        ) -> Result<Vec<AuditRecord>, AuditLogError> {
            self.check_call()?;
            match self.fault {
                Fault::IgnoresLimit => self.inner.load_range(first, MAX_AUDIT_RANGE).await,
                _ => self.inner.load_range(first, limit).await,
            }
        }

        async fn latest_head(&self) -> Result<AuditHead, AuditLogError> {
            self.check_call()?;
            self.inner.latest_head().await
        }
    }

    /// Runs the suite against fresh faulty logs that share one call counter.
    async fn run(fault: Fault) -> (Result<(), ContractViolation>, usize) {
        let calls = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&calls);
        let result = AuditLogContract::new()
            .unwrap()
            .verify(move || {
                let calls = Arc::clone(&shared);
                async move {
                    FaultyLog {
                        inner: InMemoryAuditLog::new(),
                        fault,
                        calls,
                    }
                }
            })
            .await;
        (result, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn verify_when_log_behaves_returns_ok() {
        // Arrange
        let fault = Fault::FailCall(0);

        // Act
        let (result, calls) = run(fault).await;

        // Assert
        assert_eq!(result, Ok(()));
        assert!(calls > 0);
    }

    #[tokio::test]
    async fn verify_when_any_single_call_fails_reports_a_violation() {
        // Arrange
        let (_, total_calls) = run(Fault::FailCall(0)).await;

        for failing in 1..=total_calls {
            // Act
            let (result, _) = run(Fault::FailCall(failing)).await;

            // Assert
            assert!(result.is_err(), "failing call {failing} went unnoticed");
        }
    }

    #[tokio::test]
    async fn verify_when_duplicates_are_appended_names_the_first_check_that_sees_it() {
        // Arrange
        let fault = Fault::DuplicatesAppended;

        // Act
        let (result, _) = run(fault).await;

        // Assert
        let violation = result.unwrap_err();
        assert_eq!(violation.check, "append-chain");
        assert!(violation.detail.starts_with("expected"));
    }

    #[tokio::test]
    async fn verify_when_range_limit_is_ignored_names_range_check() {
        // Arrange
        let fault = Fault::IgnoresLimit;

        // Act
        let (result, _) = run(fault).await;

        // Assert
        assert_eq!(result.unwrap_err().check, "range");
    }

    #[test]
    fn decode_fixtures_when_json_does_not_decode_names_the_fixtures_check() {
        // Arrange
        let broken = json!({ "first": {} });

        // Act
        let violation = decode_fixtures(broken).unwrap_err();

        // Assert
        assert_eq!(violation.check, "fixtures");
        assert!(violation.detail.contains("do not decode"));
    }

    #[test]
    fn display_when_violation_formatted_names_check_and_detail() {
        // Arrange
        let violation = ContractViolation {
            check: "range",
            detail: "boom".to_owned(),
        };

        // Act
        let text = violation.to_string();

        // Assert
        assert_eq!(text, "audit log contract violated by check `range`: boom");
    }
}
