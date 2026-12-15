//! The budget ledger: token and cost reservations per target and per run (ADR-0047, ADR-0055).
//!
//! Before an attempt runs, the scheduler reserves its estimated usage. When it ends, the reservation is committed with
//! the real usage or released. A reservation that would pass a budget is refused, which protects paid endpoints
//! against denial of wallet. All arithmetic is checked.

use std::{collections::BTreeMap, fmt};

use crate::{
    execution::scheduling::limits::{Budget, BudgetResource, CostMicros, TokenCount},
    primitives::ids::TargetId,
};

/// Tokens and cost together.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::Usage;
/// use luigi_core::execution::scheduling::limits::{CostMicros, TokenCount};
///
/// let usage = Usage::new(TokenCount::new(10), CostMicros::new(25));
/// assert_eq!(usage.checked_add(usage), Some(Usage::new(TokenCount::new(20), CostMicros::new(50))));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Usage {
    /// Model tokens.
    pub tokens: TokenCount,
    /// Money in micro-units.
    pub cost: CostMicros,
}

impl Usage {
    /// No tokens and no cost.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::Usage;
    ///
    /// assert_eq!(Usage::ZERO, Usage::default());
    /// ```
    pub const ZERO: Self = Self::new(TokenCount::ZERO, CostMicros::ZERO);

    /// Combines tokens and cost.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::Usage;
    /// use luigi_core::execution::scheduling::limits::{CostMicros, TokenCount};
    ///
    /// assert_eq!(Usage::new(TokenCount::new(1), CostMicros::ZERO).tokens.get(), 1);
    /// ```
    #[must_use]
    pub const fn new(tokens: TokenCount, cost: CostMicros) -> Self {
        Self { tokens, cost }
    }

    /// Adds two usages, or `None` when either counter would overflow.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::Usage;
    /// use luigi_core::execution::scheduling::limits::{CostMicros, TokenCount};
    ///
    /// let big = Usage::new(TokenCount::new(u64::MAX), CostMicros::ZERO);
    /// assert_eq!(big.checked_add(big), None);
    /// ```
    #[must_use]
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        let Some(tokens) = self.tokens.get().checked_add(other.tokens.get()) else {
            return None;
        };
        let Some(cost) = self.cost.get().checked_add(other.cost.get()) else {
            return None;
        };
        Some(Self::new(TokenCount::new(tokens), CostMicros::new(cost)))
    }

    /// Subtracts `other`, or `None` when either counter would go below zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::Usage;
    /// use luigi_core::execution::scheduling::limits::{CostMicros, TokenCount};
    ///
    /// let one = Usage::new(TokenCount::new(1), CostMicros::new(1));
    /// assert_eq!(one.checked_sub(one), Some(Usage::ZERO));
    /// assert_eq!(Usage::ZERO.checked_sub(one), None);
    /// ```
    #[must_use]
    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        let Some(tokens) = self.tokens.get().checked_sub(other.tokens.get()) else {
            return None;
        };
        let Some(cost) = self.cost.get().checked_sub(other.cost.get()) else {
            return None;
        };
        Some(Self::new(TokenCount::new(tokens), CostMicros::new(cost)))
    }
}

/// Whose budget a decision is about.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::BudgetScope;
/// use luigi_core::primitives::ids::TargetId;
///
/// assert_eq!(BudgetScope::Run.to_string(), "run");
/// assert_eq!(BudgetScope::Target(TargetId::new("chatbot")?).to_string(), "target `chatbot`");
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BudgetScope {
    /// The whole run.
    Run,
    /// One target in the run.
    Target(TargetId),
}

impl fmt::Display for BudgetScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Run => formatter.write_str("run"),
            Self::Target(target_id) => write!(formatter, "target `{target_id}`"),
        }
    }
}

/// A reservation was refused because it would pass a budget (denial-of-wallet protection).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::{BudgetExhausted, BudgetScope};
/// use luigi_core::execution::scheduling::limits::BudgetResource;
///
/// let exhausted = BudgetExhausted {
///     scope: BudgetScope::Run,
///     resource: BudgetResource::Tokens,
///     limit: 100,
///     committed: 90,
///     reserved: 5,
///     requested: 10,
/// };
/// assert!(exhausted.to_string().contains("raise the budget"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the {scope} {} budget of {limit} would be exceeded ({committed} used, {reserved} reserved, {requested} requested); \
     raise the budget in the target or run config, or run fewer attempts",
    .resource.as_str()
)]
pub struct BudgetExhausted {
    /// Whose budget would be passed.
    pub scope: BudgetScope,
    /// Which resource would be passed.
    pub resource: BudgetResource,
    /// The budget.
    pub limit: u64,
    /// Usage already committed.
    pub committed: u64,
    /// Usage reserved by attempts in flight.
    pub reserved: u64,
    /// The usage that was asked for.
    pub requested: u64,
}

/// Errors from the budget ledger.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::BudgetError;
///
/// assert!(BudgetError::CounterOverflow.to_string().contains("set a token and cost budget"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    /// The reservation would pass a budget.
    #[error(transparent)]
    Exhausted(#[from] BudgetExhausted),
    /// The target has no account in this ledger.
    #[error("target `{target_id}` has no budget account; register the target before reserving")]
    UnknownTarget {
        /// The unknown target.
        target_id: TargetId,
    },
    /// A usage counter would pass `u64::MAX`.
    #[error(
        "a usage counter would overflow; set a token and cost budget for the run and its targets"
    )]
    CounterOverflow,
    /// The reservation is larger than what the ledger holds, so it was made by another ledger.
    #[error(
        "the reservation does not match this ledger; commit or release it on the ledger that made it"
    )]
    ReservationMismatch,
}

/// One budget account: its limits, what attempts in flight reserved and what finished attempts used.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
/// use luigi_core::execution::scheduling::limits::Budget;
///
/// let ledger = BudgetLedger::new(Budget::UNLIMITED);
/// assert_eq!(ledger.run_account().committed(), Usage::ZERO);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BudgetAccount {
    limit: Budget,
    reserved: Usage,
    committed: Usage,
}

impl BudgetAccount {
    /// An empty account with `limit`.
    const fn new(limit: Budget) -> Self {
        Self {
            limit,
            reserved: Usage::ZERO,
            committed: Usage::ZERO,
        }
    }

    /// The budget of this account.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::BudgetLedger;
    /// use luigi_core::execution::scheduling::limits::Budget;
    ///
    /// assert_eq!(BudgetLedger::new(Budget::UNLIMITED).run_account().limit(), Budget::UNLIMITED);
    /// ```
    #[must_use]
    pub const fn limit(&self) -> Budget {
        self.limit
    }

    /// Usage reserved by attempts in flight.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
    /// use luigi_core::execution::scheduling::limits::Budget;
    ///
    /// assert_eq!(BudgetLedger::new(Budget::UNLIMITED).run_account().reserved(), Usage::ZERO);
    /// ```
    #[must_use]
    pub const fn reserved(&self) -> Usage {
        self.reserved
    }

    /// Usage of finished attempts.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
    /// use luigi_core::execution::scheduling::limits::Budget;
    ///
    /// assert_eq!(BudgetLedger::new(Budget::UNLIMITED).run_account().committed(), Usage::ZERO);
    /// ```
    #[must_use]
    pub const fn committed(&self) -> Usage {
        self.committed
    }

    /// The first budget that `requested` would pass, if any.
    fn exhausted_by(&self, scope: &BudgetScope, requested: Usage) -> Option<BudgetExhausted> {
        let checks = [
            (
                BudgetResource::Tokens,
                self.limit.tokens.map(TokenCount::get),
                self.reserved.tokens.get(),
                self.committed.tokens.get(),
                requested.tokens.get(),
            ),
            (
                BudgetResource::Cost,
                self.limit.cost.map(CostMicros::get),
                self.reserved.cost.get(),
                self.committed.cost.get(),
                requested.cost.get(),
            ),
        ];
        checks
            .into_iter()
            .find_map(|(resource, limit, reserved, committed, wanted)| {
                let limit = limit?;
                let passes = reserved
                    .checked_add(committed)
                    .and_then(|used| used.checked_add(wanted))
                    .is_none_or(|total| total > limit);
                passes.then(|| BudgetExhausted {
                    scope: scope.clone(),
                    resource,
                    limit,
                    committed,
                    reserved,
                    requested: wanted,
                })
            })
    }
}

/// A reservation of estimated usage for one attempt. It is consumed by [`BudgetLedger::commit`] or
/// [`BudgetLedger::release`], so it cannot be settled twice.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
/// use luigi_core::execution::scheduling::limits::{Budget, CostMicros, TokenCount};
/// use luigi_core::primitives::ids::TargetId;
///
/// let target_id = TargetId::new("chatbot")?;
/// let mut ledger = BudgetLedger::new(Budget::UNLIMITED);
/// ledger.register_target(target_id.clone(), Budget::UNLIMITED);
/// let estimate = Usage::new(TokenCount::new(500), CostMicros::ZERO);
/// let reservation = ledger.reserve(&target_id, estimate)?;
/// assert_eq!(reservation.amount(), estimate);
/// assert_eq!(reservation.target_id(), &target_id);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct BudgetReservation {
    target_id: TargetId,
    amount: Usage,
}

impl BudgetReservation {
    /// The target the reservation is for.
    #[must_use]
    pub const fn target_id(&self) -> &TargetId {
        &self.target_id
    }

    /// The reserved usage.
    #[must_use]
    pub const fn amount(&self) -> Usage {
        self.amount
    }
}

/// A reservation that was checked but not yet written. Only the scheduler uses it, inside one `&mut` borrow.
#[derive(Debug)]
pub(super) struct PlannedReservation {
    target_id: TargetId,
    amount: Usage,
    target_reserved: Usage,
    run_reserved: Usage,
}

/// Budget accounts for one run and each of its targets.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::{BudgetError, BudgetLedger, Usage};
/// use luigi_core::execution::scheduling::limits::{Budget, CostMicros, TokenCount};
/// use luigi_core::primitives::ids::TargetId;
///
/// let target_id = TargetId::new("paid-chatbot")?;
/// let mut ledger = BudgetLedger::new(Budget::UNLIMITED);
/// ledger.register_target(target_id.clone(), Budget { tokens: Some(TokenCount::new(1_000)), cost: None });
/// let estimate = Usage::new(TokenCount::new(600), CostMicros::ZERO);
/// let first = ledger.reserve(&target_id, estimate)?;
/// assert!(matches!(ledger.reserve(&target_id, estimate), Err(BudgetError::Exhausted(_))));
/// ledger.commit(first, Usage::new(TokenCount::new(300), CostMicros::ZERO))?;
/// assert!(ledger.reserve(&target_id, estimate).is_ok());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetLedger {
    run: BudgetAccount,
    targets: BTreeMap<TargetId, BudgetAccount>,
}

impl BudgetLedger {
    /// An empty ledger with the run's own budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::BudgetLedger;
    /// use luigi_core::execution::scheduling::limits::Budget;
    ///
    /// assert_eq!(BudgetLedger::new(Budget::UNLIMITED).run_account().limit(), Budget::UNLIMITED);
    /// ```
    #[must_use]
    pub const fn new(run_budget: Budget) -> Self {
        Self {
            run: BudgetAccount::new(run_budget),
            targets: BTreeMap::new(),
        }
    }

    /// Sets a target's budget. Usage recorded so far for the target is kept.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::BudgetLedger;
    /// use luigi_core::execution::scheduling::limits::Budget;
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// let target_id = TargetId::new("chatbot")?;
    /// let mut ledger = BudgetLedger::new(Budget::UNLIMITED);
    /// ledger.register_target(target_id.clone(), Budget::UNLIMITED);
    /// assert!(ledger.target_account(&target_id).is_some());
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    pub fn register_target(&mut self, target_id: TargetId, budget: Budget) {
        self.targets
            .entry(target_id)
            .or_insert_with(|| BudgetAccount::new(budget))
            .limit = budget;
    }

    /// The run's account.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
    /// use luigi_core::execution::scheduling::limits::Budget;
    ///
    /// assert_eq!(BudgetLedger::new(Budget::UNLIMITED).run_account().reserved(), Usage::ZERO);
    /// ```
    #[must_use]
    pub const fn run_account(&self) -> &BudgetAccount {
        &self.run
    }

    /// A target's account, or `None` when the target is not registered.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::BudgetLedger;
    /// use luigi_core::execution::scheduling::limits::Budget;
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// let ledger = BudgetLedger::new(Budget::UNLIMITED);
    /// assert!(ledger.target_account(&TargetId::new("missing")?).is_none());
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn target_account(&self, target_id: &TargetId) -> Option<&BudgetAccount> {
        self.targets.get(target_id)
    }

    /// Reserves `amount` for one attempt against `target_id`, in the target's account and the run's account.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::UnknownTarget`] when the target is not registered, [`BudgetError::Exhausted`] when the
    /// reservation would pass the target's or the run's budget, and [`BudgetError::CounterOverflow`] when an
    /// unlimited counter would overflow. Nothing is reserved on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
    /// use luigi_core::execution::scheduling::limits::Budget;
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// let mut ledger = BudgetLedger::new(Budget::UNLIMITED);
    /// assert!(ledger.reserve(&TargetId::new("missing")?, Usage::ZERO).is_err());
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    pub fn reserve(
        &mut self,
        target_id: &TargetId,
        amount: Usage,
    ) -> Result<BudgetReservation, BudgetError> {
        let planned = self.plan(target_id, amount)?;
        Ok(self.apply(planned))
    }

    /// Settles a reservation with the real usage of the attempt. The real usage may be higher than the estimate; the
    /// excess counts against the budgets, so later reservations are refused once a budget is spent.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::UnknownTarget`] or [`BudgetError::ReservationMismatch`] when the reservation was made by
    /// another ledger, and [`BudgetError::CounterOverflow`] when a committed counter would overflow. Nothing changes
    /// on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
    /// use luigi_core::execution::scheduling::limits::{Budget, CostMicros, TokenCount};
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// let target_id = TargetId::new("chatbot")?;
    /// let mut ledger = BudgetLedger::new(Budget::UNLIMITED);
    /// ledger.register_target(target_id.clone(), Budget::UNLIMITED);
    /// let reservation = ledger.reserve(&target_id, Usage::ZERO)?;
    /// let used = Usage::new(TokenCount::new(42), CostMicros::new(7));
    /// ledger.commit(reservation, used)?;
    /// assert_eq!(ledger.run_account().committed(), used);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn commit(
        &mut self,
        reservation: BudgetReservation,
        actual: Usage,
    ) -> Result<(), BudgetError> {
        let BudgetReservation { target_id, amount } = reservation;
        let Some(target) = self.targets.get_mut(&target_id) else {
            return Err(BudgetError::UnknownTarget { target_id });
        };
        let (Some(target_reserved), Some(run_reserved)) = (
            target.reserved.checked_sub(amount),
            self.run.reserved.checked_sub(amount),
        ) else {
            return Err(BudgetError::ReservationMismatch);
        };
        let (Some(target_committed), Some(run_committed)) = (
            target.committed.checked_add(actual),
            self.run.committed.checked_add(actual),
        ) else {
            return Err(BudgetError::CounterOverflow);
        };
        target.reserved = target_reserved;
        target.committed = target_committed;
        self.run.reserved = run_reserved;
        self.run.committed = run_committed;
        Ok(())
    }

    /// Gives back a reservation whose attempt used nothing, for example because it was cancelled before it started.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::UnknownTarget`] or [`BudgetError::ReservationMismatch`] when the reservation was made by
    /// another ledger. Nothing changes on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::budget::{BudgetLedger, Usage};
    /// use luigi_core::execution::scheduling::limits::{Budget, CostMicros, TokenCount};
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// let target_id = TargetId::new("chatbot")?;
    /// let mut ledger = BudgetLedger::new(Budget::UNLIMITED);
    /// ledger.register_target(target_id.clone(), Budget::UNLIMITED);
    /// let reservation = ledger.reserve(&target_id, Usage::new(TokenCount::new(9), CostMicros::ZERO))?;
    /// ledger.release(reservation)?;
    /// assert_eq!(ledger.run_account().reserved(), Usage::ZERO);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn release(&mut self, reservation: BudgetReservation) -> Result<(), BudgetError> {
        self.commit(reservation, Usage::ZERO)
    }

    /// Checks a reservation without writing it.
    pub(super) fn plan(
        &self,
        target_id: &TargetId,
        amount: Usage,
    ) -> Result<PlannedReservation, BudgetError> {
        let target = self
            .targets
            .get(target_id)
            .ok_or_else(|| BudgetError::UnknownTarget {
                target_id: target_id.clone(),
            })?;
        if let Some(exhausted) =
            target.exhausted_by(&BudgetScope::Target(target_id.clone()), amount)
        {
            return Err(exhausted.into());
        }
        if let Some(exhausted) = self.run.exhausted_by(&BudgetScope::Run, amount) {
            return Err(exhausted.into());
        }
        let (Some(target_reserved), Some(run_reserved)) = (
            target.reserved.checked_add(amount),
            self.run.reserved.checked_add(amount),
        ) else {
            return Err(BudgetError::CounterOverflow);
        };
        Ok(PlannedReservation {
            target_id: target_id.clone(),
            amount,
            target_reserved,
            run_reserved,
        })
    }

    /// Writes a reservation planned by [`BudgetLedger::plan`] on this ledger with no change in between.
    pub(super) fn apply(&mut self, planned: PlannedReservation) -> BudgetReservation {
        // `plan` found the target and nothing changed since, so `and_modify` always runs and never inserts.
        self.targets
            .entry(planned.target_id.clone())
            .and_modify(|target| target.reserved = planned.target_reserved);
        self.run.reserved = planned.run_reserved;
        BudgetReservation {
            target_id: planned.target_id,
            amount: planned.amount,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn target(name: &str) -> TargetId {
        TargetId::new(name).unwrap()
    }

    fn tokens(count: u64) -> Usage {
        Usage::new(TokenCount::new(count), CostMicros::ZERO)
    }

    fn cost(micros: u64) -> Usage {
        Usage::new(TokenCount::ZERO, CostMicros::new(micros))
    }

    fn token_budget(count: u64) -> Budget {
        Budget {
            tokens: Some(TokenCount::new(count)),
            cost: None,
        }
    }

    fn ledger_with(run_budget: Budget, target_budget: Budget) -> BudgetLedger {
        let mut ledger = BudgetLedger::new(run_budget);
        ledger.register_target(target("alpha"), target_budget);
        ledger
    }

    #[test]
    fn checked_add_when_cost_overflows_returns_none() {
        // Arrange
        let big = cost(u64::MAX);

        // Act
        let sum = big.checked_add(cost(1));

        // Assert
        assert_eq!(sum, None);
    }

    #[test]
    fn checked_add_when_tokens_overflow_returns_none() {
        // Arrange
        let big = tokens(u64::MAX);

        // Act
        let sum = big.checked_add(tokens(1));

        // Assert
        assert_eq!(sum, None);
    }

    #[test]
    fn checked_sub_when_cost_underflows_returns_none() {
        // Arrange
        let small = cost(1);

        // Act
        let difference = small.checked_sub(cost(2));

        // Assert
        assert_eq!(difference, None);
    }

    #[test]
    fn checked_sub_when_tokens_underflow_returns_none() {
        // Arrange
        let small = tokens(1);

        // Act
        let difference = small.checked_sub(tokens(2));

        // Assert
        assert_eq!(difference, None);
    }

    #[test]
    fn budget_scope_when_displayed_names_run_or_target() {
        // Arrange
        let scopes = [BudgetScope::Run, BudgetScope::Target(target("alpha"))];

        // Act
        let names = scopes.map(|scope| scope.to_string());

        // Assert
        assert_eq!(names, ["run".to_owned(), "target `alpha`".to_owned()]);
    }

    #[test]
    fn reserve_when_within_budgets_records_in_target_and_run() {
        // Arrange
        let mut ledger = ledger_with(token_budget(100), token_budget(50));

        // Act
        let reservation = ledger.reserve(&target("alpha"), tokens(30)).unwrap();

        // Assert
        assert_eq!(reservation.amount(), tokens(30));
        assert_eq!(reservation.target_id(), &target("alpha"));
        assert_eq!(ledger.run_account().reserved(), tokens(30));
        assert_eq!(
            ledger.target_account(&target("alpha")).unwrap().reserved(),
            tokens(30)
        );
    }

    #[test]
    fn reserve_when_target_unknown_is_refused() {
        // Arrange
        let mut ledger = BudgetLedger::new(Budget::UNLIMITED);

        // Act
        let result = ledger.reserve(&target("ghost"), tokens(1));

        // Assert
        assert_eq!(
            result,
            Err(BudgetError::UnknownTarget {
                target_id: target("ghost")
            })
        );
    }

    #[test]
    fn reserve_when_target_tokens_would_pass_budget_reports_target_scope() {
        // Arrange
        let mut ledger = ledger_with(Budget::UNLIMITED, token_budget(10));
        let _held = ledger.reserve(&target("alpha"), tokens(6)).unwrap();

        // Act
        let result = ledger.reserve(&target("alpha"), tokens(5));

        // Assert
        assert_eq!(
            result,
            Err(BudgetError::Exhausted(BudgetExhausted {
                scope: BudgetScope::Target(target("alpha")),
                resource: BudgetResource::Tokens,
                limit: 10,
                committed: 0,
                reserved: 6,
                requested: 5,
            }))
        );
        assert_eq!(ledger.run_account().reserved(), tokens(6));
    }

    #[test]
    fn reserve_when_run_cost_would_pass_budget_reports_run_scope() {
        // Arrange
        let run_budget = Budget {
            tokens: None,
            cost: Some(CostMicros::new(1_000)),
        };
        let mut ledger = ledger_with(run_budget, Budget::UNLIMITED);

        // Act
        let result = ledger.reserve(&target("alpha"), cost(1_001));

        // Assert
        let expected = BudgetExhausted {
            scope: BudgetScope::Run,
            resource: BudgetResource::Cost,
            limit: 1_000,
            committed: 0,
            reserved: 0,
            requested: 1_001,
        };
        assert!(expected.to_string().contains("the run cost budget of 1000"));
        assert_eq!(result, Err(BudgetError::Exhausted(expected)));
    }

    #[test]
    fn reserve_when_exactly_at_budget_is_allowed() {
        // Arrange
        let mut ledger = ledger_with(token_budget(10), token_budget(10));

        // Act
        let result = ledger.reserve(&target("alpha"), tokens(10));

        // Assert
        assert!(result.is_ok());
    }

    #[test]
    fn reserve_when_used_counters_overflow_is_refused_as_exhausted() {
        // Arrange
        let mut ledger = ledger_with(Budget::UNLIMITED, token_budget(u64::MAX));
        let held = ledger.reserve(&target("alpha"), tokens(1)).unwrap();
        ledger.commit(held, tokens(u64::MAX)).unwrap();
        let _held = ledger.reserve(&target("alpha"), tokens(0)).unwrap();

        // Act
        let result = ledger.reserve(&target("alpha"), tokens(1));

        // Assert
        assert!(matches!(result, Err(BudgetError::Exhausted(_))));
    }

    #[test]
    fn reserve_when_unlimited_counter_overflows_reports_overflow() {
        // Arrange
        let mut ledger = ledger_with(Budget::UNLIMITED, Budget::UNLIMITED);
        let _held = ledger.reserve(&target("alpha"), tokens(u64::MAX)).unwrap();

        // Act
        let result = ledger.reserve(&target("alpha"), tokens(1));

        // Assert
        assert_eq!(result, Err(BudgetError::CounterOverflow));
    }

    #[test]
    fn register_target_when_already_registered_keeps_usage_and_updates_limit() {
        // Arrange
        let mut ledger = ledger_with(Budget::UNLIMITED, token_budget(5));
        let _held = ledger.reserve(&target("alpha"), tokens(4)).unwrap();

        // Act
        ledger.register_target(target("alpha"), token_budget(50));

        // Assert
        let account = ledger.target_account(&target("alpha")).unwrap();
        assert_eq!(account.limit(), token_budget(50));
        assert_eq!(account.reserved(), tokens(4));
    }

    #[test]
    fn commit_when_reservation_is_valid_moves_usage_to_committed() {
        // Arrange
        let mut ledger = ledger_with(token_budget(100), token_budget(100));
        let reservation = ledger.reserve(&target("alpha"), tokens(40)).unwrap();

        // Act
        ledger.commit(reservation, tokens(55)).unwrap();

        // Assert
        let account = ledger.target_account(&target("alpha")).unwrap();
        assert_eq!(account.reserved(), Usage::ZERO);
        assert_eq!(account.committed(), tokens(55));
        assert_eq!(ledger.run_account().committed(), tokens(55));
    }

    #[test]
    fn commit_when_target_unknown_is_refused() {
        // Arrange
        let mut source = ledger_with(Budget::UNLIMITED, Budget::UNLIMITED);
        let reservation = source.reserve(&target("alpha"), tokens(1)).unwrap();
        let mut other = BudgetLedger::new(Budget::UNLIMITED);

        // Act
        let result = other.commit(reservation, tokens(1));

        // Assert
        assert_eq!(
            result,
            Err(BudgetError::UnknownTarget {
                target_id: target("alpha")
            })
        );
    }

    #[test]
    fn commit_when_reservation_comes_from_other_ledger_reports_mismatch() {
        // Arrange
        let mut source = ledger_with(Budget::UNLIMITED, Budget::UNLIMITED);
        let reservation = source.reserve(&target("alpha"), tokens(5)).unwrap();
        let mut other = ledger_with(Budget::UNLIMITED, Budget::UNLIMITED);
        let before = other.clone();

        // Act
        let result = other.release(reservation);

        // Assert
        assert_eq!(result, Err(BudgetError::ReservationMismatch));
        assert_eq!(other, before);
    }

    #[test]
    fn commit_when_committed_counter_overflows_reports_overflow() {
        // Arrange
        let mut ledger = ledger_with(Budget::UNLIMITED, Budget::UNLIMITED);
        let first = ledger.reserve(&target("alpha"), Usage::ZERO).unwrap();
        ledger.commit(first, tokens(u64::MAX)).unwrap();
        let second = ledger.reserve(&target("alpha"), Usage::ZERO).unwrap();

        // Act
        let result = ledger.commit(second, tokens(1));

        // Assert
        assert_eq!(result, Err(BudgetError::CounterOverflow));
    }

    #[test]
    fn release_when_reservation_is_valid_frees_the_budget() {
        // Arrange
        let mut ledger = ledger_with(token_budget(10), token_budget(10));
        let reservation = ledger.reserve(&target("alpha"), tokens(10)).unwrap();

        // Act
        ledger.release(reservation).unwrap();

        // Assert
        assert_eq!(ledger.run_account().reserved(), Usage::ZERO);
        assert_eq!(ledger.run_account().committed(), Usage::ZERO);
        assert!(ledger.reserve(&target("alpha"), tokens(10)).is_ok());
    }

    #[test]
    fn budget_errors_when_displayed_say_what_to_do_next() {
        // Arrange
        let errors = [
            BudgetError::UnknownTarget {
                target_id: target("alpha"),
            },
            BudgetError::CounterOverflow,
            BudgetError::ReservationMismatch,
        ];

        // Act
        let messages = errors.map(|error| error.to_string());

        // Assert
        assert!(messages[0].contains("register the target"));
        assert!(messages[1].contains("set a token and cost budget"));
        assert!(messages[2].contains("on the ledger that made it"));
    }

    proptest! {
        #[test]
        fn reserve_when_driven_never_lets_reserved_plus_committed_pass_budget(
            budget in 1_u64..10_000,
            steps in proptest::collection::vec((0_u64..3_000, 0_u8..3, 0_u64..3_000), 1..60),
        ) {
            // Arrange
            let mut ledger = ledger_with(token_budget(budget), Budget::UNLIMITED);
            let mut open = Vec::new();

            // Act and Assert
            for (estimate, action, actual) in steps {
                match action {
                    0 => {
                        if let Ok(reservation) = ledger.reserve(&target("alpha"), tokens(estimate)) {
                            open.push(reservation);
                        }
                    }
                    1 => {
                        if let Some(reservation) = open.pop() {
                            ledger.release(reservation).unwrap();
                        }
                    }
                    _ => {
                        if let Some(reservation) = open.pop() {
                            let capped = actual.min(reservation.amount().tokens.get());
                            ledger.commit(reservation, tokens(capped)).unwrap();
                        }
                    }
                }
                let account = ledger.run_account();
                let used = account
                    .reserved()
                    .tokens
                    .get()
                    .checked_add(account.committed().tokens.get())
                    .unwrap();
                prop_assert!(used <= budget);
            }
        }

        #[test]
        fn reserve_when_refused_changes_nothing(
            budget in 1_u64..1_000,
            held in 0_u64..1_000,
            extra in 1_u64..1_000,
        ) {
            // Arrange
            let mut ledger = ledger_with(Budget::UNLIMITED, token_budget(budget));
            let _held = ledger.reserve(&target("alpha"), tokens(held.min(budget)));
            let before = ledger.clone();

            // Act
            let result = ledger.reserve(&target("alpha"), tokens(budget.saturating_add(extra)));

            // Assert
            prop_assert!(matches!(result, Err(BudgetError::Exhausted(_))));
            prop_assert_eq!(ledger, before);
        }
    }
}
