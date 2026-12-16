//! The contract suite for `RunLockPort` (ADR-0059 d).
//!
//! The in-memory fake and the PostgreSQL adapter in `luigi-store` run the same suite. Every check
//! gets a fresh adapter from the factory and uses its own run IDs, so adapters that share one
//! database between checks do not see each other's locks. Every check releases what it took.

use std::{fmt, future::Future};

use luigi_core::{
    ports::run_lock::{HeldRunLock, RunLockError, RunLockPort},
    primitives::ids::RunId,
};

/// A broken port contract: which check failed and why.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::run_lock::ContractViolation;
///
/// let violation = ContractViolation { check: "exclusive", detail: "taken twice".to_owned() };
/// assert!(violation.to_string().contains("exclusive"));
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
            "run lock contract violated by check `{}`: {}",
            self.check, self.detail
        )
    }
}

impl std::error::Error for ContractViolation {}

/// Builds the error mapper of one check.
fn failed_in(check: &'static str) -> impl Fn(RunLockError) -> ContractViolation {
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

/// The run of a held lock, if one was granted.
fn granted<Lock: HeldRunLock>(lock: Option<&Lock>) -> Option<RunId> {
    lock.map(HeldRunLock::run_id)
}

/// Releases every granted lock, mapping errors to the check.
async fn release_all<Lock: HeldRunLock>(
    check: &'static str,
    locks: Vec<Option<Lock>>,
) -> Result<(), ContractViolation> {
    for lock in locks.into_iter().flatten() {
        lock.release().await.map_err(failed_in(check))?;
    }
    Ok(())
}

/// The contract suite for `RunLockPort`, with the run IDs it locks.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::run_lock::RunLockContract;
/// use luigi_test_support::fakes::run_lock::InMemoryRunLocks;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// RunLockContract::new().verify(|| async { InMemoryRunLocks::new() }).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct RunLockContract {
    /// The salt that makes this suite's run IDs differ from other suites' on a shared database.
    salt: u64,
}

impl Default for RunLockContract {
    fn default() -> Self {
        Self::new()
    }
}

impl RunLockContract {
    /// The suite with its fixed run IDs.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::contracts::run_lock::RunLockContract;
    ///
    /// let contract = RunLockContract::new();
    /// assert_ne!(contract.run(1), contract.run(2));
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            salt: 0x0059_0059_0059,
        }
    }

    /// The suite's run number `number`.
    #[must_use]
    pub const fn run(&self, number: u128) -> RunId {
        RunId::from_ulid(ulid::Ulid::from_parts(self.salt, number))
    }

    /// Runs every check, each against a fresh adapter from `factory`:
    ///
    /// 1. `exclusive`: a free run is not locked; the first try takes it and it is then locked;
    ///    a second try on the same run is refused; another run is independent;
    /// 2. `release`: after a release the run is free and can be taken again at once.
    ///
    /// # Errors
    ///
    /// Returns the first [`ContractViolation`].
    pub async fn verify<Locks, Factory, Creating>(
        &self,
        mut factory: Factory,
    ) -> Result<(), ContractViolation>
    where
        Locks: RunLockPort,
        Factory: FnMut() -> Creating,
        Creating: Future<Output = Locks>,
    {
        self.check_exclusive(&factory().await).await?;
        self.check_release(&factory().await).await
    }

    /// Check 1: one holder per run, runs independent.
    async fn check_exclusive(&self, locks: &impl RunLockPort) -> Result<(), ContractViolation> {
        const CHECK: &str = "exclusive";
        let map = failed_in(CHECK);
        let (first, second) = (self.run(1), self.run(2));
        let was_free = !locks.is_run_locked(first).await.map_err(&map)?;
        let held = locks.try_lock_run(first).await.map_err(&map)?;
        let is_locked = locks.is_run_locked(first).await.map_err(&map)?;
        let contended = locks.try_lock_run(first).await.map_err(&map)?;
        let other = locks.try_lock_run(second).await.map_err(&map)?;
        let observed = (
            was_free,
            granted(held.as_ref()),
            is_locked,
            granted(contended.as_ref()),
            granted(other.as_ref()),
        );
        release_all(CHECK, vec![held, contended, other]).await?;
        expect_equal(
            CHECK,
            &observed,
            &(true, Some(first), true, None, Some(second)),
        )
    }

    /// Check 2: a released run is free at once.
    async fn check_release(&self, locks: &impl RunLockPort) -> Result<(), ContractViolation> {
        const CHECK: &str = "release";
        let map = failed_in(CHECK);
        let run_id = self.run(3);
        let held = locks.try_lock_run(run_id).await.map_err(&map)?;
        let was_granted = granted(held.as_ref());
        release_all(CHECK, vec![held]).await?;
        let is_locked = locks.is_run_locked(run_id).await.map_err(&map)?;
        let again = locks.try_lock_run(run_id).await.map_err(&map)?;
        let observed = (was_granted, is_locked, granted(again.as_ref()));
        release_all(CHECK, vec![again]).await?;
        expect_equal(CHECK, &observed, &(Some(run_id), false, Some(run_id)))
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
    use crate::fakes::run_lock::{InMemoryRunLock, InMemoryRunLocks};

    /// A deliberate misbehaviour of the wrapped fake.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// Fail the n-th call (counted from 1 across every adapter of one suite run).
        FailCall(usize),
        /// Report every run as unlocked.
        NeverLocked,
        /// Keep the run locked after a release.
        ReleaseKeepsLock,
    }

    struct FaultyLocks {
        inner: InMemoryRunLocks,
        fault: Fault,
        calls: Arc<AtomicUsize>,
        kept: Arc<std::sync::Mutex<Vec<InMemoryRunLock>>>,
    }

    struct FaultyLock {
        inner: InMemoryRunLock,
        fault: Fault,
        calls: Arc<AtomicUsize>,
        kept: Arc<std::sync::Mutex<Vec<InMemoryRunLock>>>,
    }

    fn check_call(calls: &AtomicUsize, fault: Fault) -> Result<(), RunLockError> {
        let call = calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        match fault {
            Fault::FailCall(failing) if failing == call => Err(RunLockError::Unavailable {
                reason: "injected".to_owned(),
            }),
            _ => Ok(()),
        }
    }

    impl HeldRunLock for FaultyLock {
        fn run_id(&self) -> RunId {
            self.inner.run_id()
        }

        async fn release(self) -> Result<(), RunLockError> {
            check_call(&self.calls, self.fault)?;
            if matches!(self.fault, Fault::ReleaseKeepsLock) {
                self.kept.lock().unwrap().push(self.inner);
                return Ok(());
            }
            self.inner.release().await
        }
    }

    impl RunLockPort for FaultyLocks {
        type Lock = FaultyLock;

        async fn try_lock_run(&self, run_id: RunId) -> Result<Option<FaultyLock>, RunLockError> {
            check_call(&self.calls, self.fault)?;
            let held = self.inner.try_lock_run(run_id).await;
            held.map(|held| {
                held.map(|inner| FaultyLock {
                    inner,
                    fault: self.fault,
                    calls: Arc::clone(&self.calls),
                    kept: Arc::clone(&self.kept),
                })
            })
        }

        async fn is_run_locked(&self, run_id: RunId) -> Result<bool, RunLockError> {
            check_call(&self.calls, self.fault)?;
            if matches!(self.fault, Fault::NeverLocked) {
                return Ok(false);
            }
            self.inner.is_run_locked(run_id).await
        }
    }

    /// Runs the suite against fresh faulty adapters that share one call counter.
    async fn run(fault: Fault) -> (Result<(), ContractViolation>, usize) {
        let calls = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&calls);
        let result = RunLockContract::default()
            .verify(move || {
                ready(FaultyLocks {
                    inner: InMemoryRunLocks::new(),
                    fault,
                    calls: Arc::clone(&shared),
                    kept: Arc::default(),
                })
            })
            .await;
        (result, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn verify_when_adapter_behaves_returns_ok() {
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
    async fn verify_when_locks_are_never_reported_names_the_exclusive_check() {
        // Act
        let (result, _) = run(Fault::NeverLocked).await;

        // Assert
        let violation = result.unwrap_err();
        assert_eq!(violation.check, "exclusive");
        assert!(violation.detail.starts_with("expected"));
    }

    #[tokio::test]
    async fn verify_when_a_release_keeps_the_lock_names_the_release_check() {
        // Act
        let (result, _) = run(Fault::ReleaseKeepsLock).await;

        // Assert
        assert_eq!(result.unwrap_err().check, "release");
    }

    #[test]
    fn display_when_violation_formatted_names_check_and_detail() {
        // Arrange
        let violation = ContractViolation {
            check: "release",
            detail: "boom".to_owned(),
        };

        // Act
        let text = violation.to_string();

        // Assert
        assert_eq!(text, "run lock contract violated by check `release`: boom");
    }
}
