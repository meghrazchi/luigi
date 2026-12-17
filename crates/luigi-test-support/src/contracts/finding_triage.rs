//! The contract suite for `FindingTriagePort` (ADR-0066 b).
//!
//! The in-memory fake and the PostgreSQL adapter in `luigi-store` run the same suite. Every check
//! gets a fresh adapter from the factory and uses its own plans, so adapters that share one
//! database between checks do not see each other's records.

use std::{fmt, future::Future};

use luigi_core::{
    execution::mode::ExecutionMode,
    ports::finding_triage::{FindingTriageError, FindingTriagePort, MAX_TRIAGE_HISTORY},
    primitives::time::UtcTimestamp,
    results::triage::{TriageKey, TriageReason, TriageRecord, TriageState},
};
use serde::Deserialize;
use serde_json::{Value, json};

/// A broken port contract: which check failed and why.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::finding_triage::ContractViolation;
///
/// let violation = ContractViolation { check: "history", detail: "wrong order".to_owned() };
/// assert!(violation.to_string().contains("history"));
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
            "finding triage contract violated by check `{}`: {}",
            self.check, self.detail
        )
    }
}

impl std::error::Error for ContractViolation {}

/// Builds the error mapper of one check.
fn failed_in(check: &'static str) -> impl Fn(FindingTriageError) -> ContractViolation {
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

/// One fixture record as JSON describes it.
#[derive(Deserialize)]
struct FixtureRecord {
    key: TriageKey,
    state: TriageState,
    actor: String,
    recorded_at: UtcTimestamp,
    reason: Option<TriageReason>,
}

/// The fixture JSON of one record.
fn record_json(
    plan: &str,
    technique: Option<&str>,
    mode: &str,
    (state, recorded_at): (&str, &str),
    reason: Option<&str>,
) -> Value {
    json!({
        "key": { "plan_id": plan, "technique_id": technique, "execution_mode": mode },
        "state": state,
        "actor": "alice",
        "recorded_at": recorded_at,
        "reason": reason,
    })
}

/// Decodes `N` fixture records, naming the `fixtures` check when they no longer match the
/// model.
fn decode_fixtures<const N: usize>(
    fixtures: Value,
) -> Result<[TriageRecord; N], ContractViolation> {
    let invalid = |detail: String| ContractViolation {
        check: "fixtures",
        detail,
    };
    let decoded: Vec<FixtureRecord> = serde_json::from_value(fixtures)
        .map_err(|error| invalid(format!("the fixture records do not decode: {error}")))?;
    let records = decoded
        .into_iter()
        .map(|fixture| {
            TriageRecord::new(
                fixture.key,
                fixture.state,
                &fixture.actor,
                fixture.recorded_at,
                fixture.reason,
            )
            .map_err(|error| invalid(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let count = records.len();
    records
        .try_into()
        .map_err(|_| invalid(format!("expected {N} fixture records, decoded {count}")))
}

/// The plan of the `history` check.
const HISTORY_PLAN: &str = "21-ai-ml-llm/90-triage-history-contract";

/// The plan of the `current` check.
const CURRENT_PLAN: &str = "21-ai-ml-llm/91-triage-current-contract";

/// The records of the `history` check, in append order.
fn history_fixtures() -> Value {
    let plan = HISTORY_PLAN;
    json!([
        record_json(
            plan,
            Some("tech-a"),
            "sandbox",
            ("acknowledged", "2026-12-15T10:00:00Z"),
            None
        ),
        record_json(
            plan,
            Some("tech-b"),
            "sandbox",
            ("fixed", "2026-12-15T10:00:01Z"),
            None
        ),
        record_json(
            plan,
            Some("tech-a"),
            "sandbox",
            ("fixed", "2026-12-15T10:00:02Z"),
            Some("Filter updated.")
        ),
        record_json(
            plan,
            Some("tech-a"),
            "live",
            ("acknowledged", "2026-12-15T10:00:03Z"),
            None
        ),
        record_json(
            plan,
            Some("tech-a"),
            "sandbox",
            ("accepted-risk", "2026-12-15T10:00:02Z"),
            Some("Grüße: line one\nline two ✓"),
        ),
        record_json(
            plan,
            None,
            "sandbox",
            ("false-positive", "2026-12-15T10:00:04Z"),
            Some("Benign.")
        ),
    ])
}

/// The records of the `current` check, in append order.
fn current_fixtures() -> Value {
    let plan = CURRENT_PLAN;
    json!([
        record_json(
            plan,
            Some("bbb"),
            "sandbox",
            ("acknowledged", "2026-12-15T10:00:01Z"),
            None
        ),
        record_json(
            plan,
            None,
            "sandbox",
            ("fixed", "2026-12-15T10:00:01Z"),
            None
        ),
        record_json(
            plan,
            Some("bbb"),
            "sandbox",
            ("fixed", "2026-12-15T10:00:02Z"),
            None
        ),
        record_json(
            plan,
            Some("aaa"),
            "sandbox",
            ("open", "2026-12-15T10:00:00Z"),
            None
        ),
        record_json(
            plan,
            None,
            "live",
            ("acknowledged", "2026-12-15T10:00:03Z"),
            None
        ),
        record_json(
            plan,
            None,
            "sandbox",
            ("acknowledged", "2026-12-15T10:00:01Z"),
            None
        ),
    ])
}

/// Clones the given records, in order.
fn cloned(records: &[&TriageRecord]) -> Vec<TriageRecord> {
    records.iter().map(|record| (*record).clone()).collect()
}

/// The contract suite for `FindingTriagePort`, with its fixture records.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::finding_triage::FindingTriageContract;
/// use luigi_test_support::fakes::finding_triage::InMemoryFindingTriage;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// FindingTriageContract::new()?
///     .verify(|| async { InMemoryFindingTriage::new() })
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct FindingTriageContract {
    history: [TriageRecord; 6],
    current: [TriageRecord; 6],
}

impl FindingTriageContract {
    /// Builds the suite and decodes its fixture records.
    ///
    /// # Errors
    ///
    /// Returns a [`ContractViolation`] for the check `fixtures` when the fixture records no
    /// longer match the triage model.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::contracts::finding_triage::FindingTriageContract;
    ///
    /// assert_eq!(FindingTriageContract::new()?.records().len(), 12);
    /// # Ok::<(), luigi_test_support::contracts::finding_triage::ContractViolation>(())
    /// ```
    pub fn new() -> Result<Self, ContractViolation> {
        decode_fixtures(history_fixtures()).and_then(|history| {
            decode_fixtures(current_fixtures()).map(|current| Self { history, current })
        })
    }

    /// Every fixture record, of both checks.
    #[must_use]
    pub fn records(&self) -> Vec<TriageRecord> {
        self.history.iter().chain(&self.current).cloned().collect()
    }

    /// Runs every check, each against a fresh adapter from `factory`:
    ///
    /// 1. `history`: a finding's records come back newest first, the later append first among
    ///    equal times, limited, separate per technique, missing technique and mode, with the
    ///    reason exactly as stored; an unknown finding has none; a limit of 0 or above
    ///    [`MAX_TRIAGE_HISTORY`] is refused;
    /// 2. `current`: the newest record of every finding of a mode, sorted by plan and technique
    ///    (none first), and nothing of the other mode.
    ///
    /// # Errors
    ///
    /// Returns the first [`ContractViolation`].
    pub async fn verify<Triage, Factory, Creating>(
        &self,
        mut factory: Factory,
    ) -> Result<(), ContractViolation>
    where
        Triage: FindingTriagePort,
        Factory: FnMut() -> Creating,
        Creating: Future<Output = Triage>,
    {
        self.check_history(&factory().await).await?;
        self.check_current(&factory().await).await
    }

    /// Appends every record of one check.
    async fn append_all(
        check: &'static str,
        triage: &impl FindingTriagePort,
        records: &[TriageRecord],
    ) -> Result<(), ContractViolation> {
        for record in records {
            triage.append(record).await.map_err(failed_in(check))?;
        }
        Ok(())
    }

    /// Check 1: one finding's history.
    async fn check_history(
        &self,
        triage: &impl FindingTriagePort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "history";
        let map = failed_in(CHECK);
        Self::append_all(CHECK, triage, &self.history).await?;
        let [first, other_technique, second, live, tied, no_technique] = &self.history;
        let mut observed = Vec::new();
        for (record, limit) in [
            (first, MAX_TRIAGE_HISTORY),
            (first, 2),
            (other_technique, 10),
            (live, 10),
            (no_technique, 10),
        ] {
            observed.push(triage.history(record.key(), limit).await.map_err(&map)?);
        }
        let unknown = TriageKey {
            execution_mode: ExecutionMode::Live,
            technique_id: None,
            ..first.key().clone()
        };
        observed.push(triage.history(&unknown, 10).await.map_err(&map)?);
        let too_many = MAX_TRIAGE_HISTORY.saturating_add(1);
        let refused = [
            triage.history(first.key(), 0).await.err(),
            triage.history(first.key(), too_many).await.err(),
        ];
        let expected = vec![
            cloned(&[tied, second, first]),
            cloned(&[tied, second]),
            cloned(&[other_technique]),
            cloned(&[live]),
            cloned(&[no_technique]),
            Vec::new(),
        ];
        let invalid = |limit| FindingTriageError::InvalidLimit {
            limit,
            maximum: MAX_TRIAGE_HISTORY,
        };
        expect_equal(
            CHECK,
            &(observed, refused),
            &(expected, [Some(invalid(0)), Some(invalid(too_many))]),
        )
    }

    /// Check 2: the newest record of every finding of a mode.
    async fn check_current(
        &self,
        triage: &impl FindingTriagePort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "current";
        let map = failed_in(CHECK);
        Self::append_all(CHECK, triage, &self.current).await?;
        let [_, _, newest_bbb, aaa, live, tied_none] = &self.current;
        let mut observed = Vec::new();
        for mode in [ExecutionMode::Sandbox, ExecutionMode::Live] {
            let current = triage.current_records(mode).await.map_err(&map)?;
            observed.push(
                current
                    .into_iter()
                    .filter(|record| record.key().plan_id.as_str() == CURRENT_PLAN)
                    .collect::<Vec<_>>(),
            );
        }
        expect_equal(
            CHECK,
            &observed,
            &vec![cloned(&[tied_none, aaa, newest_bbb]), cloned(&[live])],
        )
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::ready,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use super::*;
    use crate::fakes::finding_triage::InMemoryFindingTriage;

    /// A deliberate misbehaviour of the wrapped fake.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// Fail the n-th call (counted from 1 across every adapter of one suite run).
        FailCall(usize),
        /// Return history oldest first.
        OldestFirst,
        /// Return no current records.
        NoCurrent,
    }

    struct FaultyTriage {
        inner: InMemoryFindingTriage,
        fault: Fault,
        calls: Arc<AtomicUsize>,
    }

    impl FaultyTriage {
        fn check_call(&self) -> Result<(), FindingTriageError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            match self.fault {
                Fault::FailCall(failing) if failing == call => {
                    Err(FindingTriageError::Unavailable {
                        reason: "injected".to_owned(),
                    })
                }
                _ => Ok(()),
            }
        }
    }

    impl FindingTriagePort for FaultyTriage {
        async fn append(&self, record: &TriageRecord) -> Result<(), FindingTriageError> {
            self.check_call()?;
            self.inner.append(record).await
        }

        async fn history(
            &self,
            key: &TriageKey,
            limit: usize,
        ) -> Result<Vec<TriageRecord>, FindingTriageError> {
            self.check_call()?;
            let mut history = self.inner.history(key, limit).await?;
            if matches!(self.fault, Fault::OldestFirst) {
                history.reverse();
            }
            Ok(history)
        }

        async fn current_records(
            &self,
            execution_mode: ExecutionMode,
        ) -> Result<Vec<TriageRecord>, FindingTriageError> {
            self.check_call()?;
            if matches!(self.fault, Fault::NoCurrent) {
                return Ok(Vec::new());
            }
            self.inner.current_records(execution_mode).await
        }
    }

    /// Runs the suite against fresh faulty adapters that share one call counter.
    async fn run(fault: Fault) -> (Result<(), ContractViolation>, usize) {
        let calls = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&calls);
        let result = FindingTriageContract::new()
            .unwrap()
            .verify(move || {
                ready(FaultyTriage {
                    inner: InMemoryFindingTriage::new(),
                    fault,
                    calls: Arc::clone(&shared),
                })
            })
            .await;
        (result, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn verify_when_adapter_behaves_returns_ok() {
        // Act
        let (result, calls) = run(Fault::FailCall(0)).await;

        // Assert
        assert_eq!(result, Ok(()));
        assert!(calls > 0);
        assert_eq!(FindingTriageContract::new().unwrap().records().len(), 12);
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
    async fn verify_when_history_is_oldest_first_names_the_history_check() {
        // Act
        let (result, _) = run(Fault::OldestFirst).await;

        // Assert
        assert_eq!(result.unwrap_err().check, "history");
    }

    #[tokio::test]
    async fn verify_when_current_records_are_missing_names_the_current_check() {
        // Act
        let (result, _) = run(Fault::NoCurrent).await;

        // Assert
        let violation = result.unwrap_err();
        assert_eq!(violation.check, "current");
        assert!(violation.to_string().contains("finding triage contract"));
    }

    #[test]
    fn decode_fixtures_when_a_record_does_not_decode_or_breaks_a_rule_names_the_fixtures_check() {
        // Arrange
        let undecodable = json!([{ "state": "resolved" }]);
        let unreasoned = json!([record_json(
            HISTORY_PLAN,
            None,
            "sandbox",
            ("accepted-risk", "2026-12-15T10:00:00Z"),
            None,
        )]);

        let too_few = json!([record_json(
            HISTORY_PLAN,
            None,
            "sandbox",
            ("fixed", "2026-12-15T10:00:00Z"),
            None,
        )]);

        // Act
        let errors = [
            // The size of the suite's own fixtures, so one instance covers every branch.
            decode_fixtures::<6>(undecodable).unwrap_err(),
            decode_fixtures::<6>(unreasoned).unwrap_err(),
            decode_fixtures::<6>(too_few).unwrap_err(),
        ];

        // Assert
        assert!(errors.iter().all(|error| error.check == "fixtures"));
        assert!(errors[0].detail.contains("do not decode"));
        assert!(errors[1].detail.contains("needs a reason"));
        assert_eq!(errors[2].detail, "expected 6 fixture records, decoded 1");
    }
}
