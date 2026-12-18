//! The admission decision (ADR-0047, ADR-0055).
//!
//! [`SchedulerState`] holds the limits, the attempts in flight per target and in total, one token bucket per target,
//! the budget ledger and the cancellation flag. The async engine asks it whether the next attempt may start and acts
//! on the answer; the state itself never waits, sleeps or reads a clock.

use std::collections::BTreeMap;

use crate::{
    execution::{
        attempt::AttemptStatus,
        outcome::Outcome,
        scheduling::{
            budget::{BudgetError, BudgetLedger, BudgetReservation, Usage},
            limits::{GlobalLimits, TargetLimits},
            rate_limiter::TokenBucket,
        },
    },
    primitives::{ids::TargetId, time::UtcTimestamp},
};

/// Proof that an attempt was admitted: it holds the attempt's slot and budget reservation. Hand it back to
/// [`SchedulerState::finish`] or [`SchedulerState::abandon`] exactly once.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::scheduling::admission::{AdmissionDecision, SchedulerState};
/// use luigi_core::execution::scheduling::budget::Usage;
/// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits, TargetLimits};
/// use luigi_core::primitives::ids::TargetId;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let target_id = TargetId::new("sandbox-chatbot")?;
/// let global = GlobalLimits::new(NonZeroU32::new(4).unwrap(), Budget::UNLIMITED)?;
/// let mut state = SchedulerState::new(global, [(target_id.clone(), TargetLimits::sandbox_default())])?;
/// let now = UtcTimestamp::from_unix_milliseconds(0)?;
/// let AdmissionDecision::Admit(ticket) = state.admit(&target_id, Usage::ZERO, now) else {
///     unreachable!("a fresh sandbox target admits the first attempt");
/// };
/// assert_eq!(ticket.target_id(), &target_id);
/// assert_eq!(ticket.estimate(), Usage::ZERO);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct AdmissionTicket {
    reservation: BudgetReservation,
}

impl AdmissionTicket {
    /// The target the attempt was admitted for.
    #[must_use]
    pub const fn target_id(&self) -> &TargetId {
        self.reservation.target_id()
    }

    /// The usage reserved for the attempt.
    #[must_use]
    pub const fn estimate(&self) -> Usage {
        self.reservation.amount()
    }
}

/// Why an attempt will not be admitted, now or later.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::admission::RefusalReason;
///
/// assert_eq!(RefusalReason::Cancelled, RefusalReason::Cancelled);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalReason {
    /// The run was cancelled; nothing new is admitted.
    Cancelled,
    /// The target has no limits in this run.
    UnknownTarget {
        /// The unknown target.
        target_id: TargetId,
    },
    /// The budget ledger refused the reservation, usually because a budget is spent
    /// ([`BudgetError::Exhausted`]).
    Budget(BudgetError),
}

/// What the engine should do with the next attempt for a target.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::admission::{AdmissionDecision, RefusalReason};
///
/// let decision = AdmissionDecision::Refuse(RefusalReason::Cancelled);
/// assert!(matches!(decision, AdmissionDecision::Refuse(RefusalReason::Cancelled)));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Start the attempt now. Its slot, token and budget reservation are taken.
    Admit(AdmissionTicket),
    /// The target's request rate is used up; ask again at this time.
    WaitUntil(UtcTimestamp),
    /// The global or the target's concurrency is used up; ask again when an attempt finishes.
    WaitForSlot,
    /// Do not start the attempt.
    Refuse(RefusalReason),
}

impl AdmissionDecision {
    /// The ticket when the attempt was admitted, otherwise `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::admission::AdmissionDecision;
    ///
    /// assert_eq!(AdmissionDecision::WaitForSlot.into_ticket(), None);
    /// ```
    #[must_use]
    pub fn into_ticket(self) -> Option<AdmissionTicket> {
        match self {
            Self::Admit(ticket) => Some(ticket),
            Self::WaitUntil(_) | Self::WaitForSlot | Self::Refuse(_) => None,
        }
    }
}

/// Errors from settling an admission ticket.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::admission::SchedulingError;
/// use luigi_core::primitives::ids::TargetId;
///
/// let error = SchedulingError::DuplicateTarget { target_id: TargetId::new("chatbot")? };
/// assert!(error.to_string().contains("once"));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchedulingError {
    /// A target was given limits twice.
    #[error("target `{target_id}` has limits twice; list each target once in the run")]
    DuplicateTarget {
        /// The repeated target.
        target_id: TargetId,
    },
    /// The ticket's target is not part of this scheduler.
    #[error(
        "target `{target_id}` is not scheduled in this run; settle the ticket with the scheduler that issued it"
    )]
    UnknownTarget {
        /// The unknown target.
        target_id: TargetId,
    },
    /// The ticket's target has no attempt in flight, so the ticket was issued by another scheduler.
    #[error(
        "target `{target_id}` has no attempt in flight; settle the ticket with the scheduler that issued it"
    )]
    NothingInFlight {
        /// The target with nothing in flight.
        target_id: TargetId,
    },
    /// The budget ledger refused to settle the reservation.
    #[error(transparent)]
    Budget(#[from] BudgetError),
}

/// The scheduler state for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetSlot {
    limits: TargetLimits,
    bucket: TokenBucket,
    in_flight: u32,
}

/// The pure scheduler state for one run.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::scheduling::admission::{AdmissionDecision, SchedulerState};
/// use luigi_core::execution::scheduling::budget::Usage;
/// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits, TargetLimits};
/// use luigi_core::primitives::ids::TargetId;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let target_id = TargetId::new("live-chatbot")?;
/// let global = GlobalLimits::new(NonZeroU32::new(8).unwrap(), Budget::UNLIMITED)?;
/// let mut state = SchedulerState::new(global, [(target_id.clone(), TargetLimits::live_default())])?;
/// let now = UtcTimestamp::from_unix_milliseconds(0)?;
/// let AdmissionDecision::Admit(ticket) = state.admit(&target_id, Usage::ZERO, now) else {
///     unreachable!("the first live attempt is admitted");
/// };
/// // Live default: 1 request per second.
/// assert_eq!(
///     state.admit(&target_id, Usage::ZERO, now),
///     AdmissionDecision::WaitUntil(UtcTimestamp::from_unix_milliseconds(1_000)?),
/// );
/// state.finish(ticket, Usage::ZERO)?;
/// assert_eq!(state.global_in_flight(), 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerState {
    global: GlobalLimits,
    targets: BTreeMap<TargetId, TargetSlot>,
    global_in_flight: u32,
    ledger: BudgetLedger,
    cancelled: bool,
}

impl SchedulerState {
    /// A scheduler with nothing in flight for the given global limits and per-target limits.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulingError::DuplicateTarget`] when a target is listed twice.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::admission::SchedulerState;
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits, TargetLimits};
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// let target_id = TargetId::new("chatbot")?;
    /// let global = GlobalLimits::new(NonZeroU32::MIN, Budget::UNLIMITED)?;
    /// let twice = [
    ///     (target_id.clone(), TargetLimits::sandbox_default()),
    ///     (target_id, TargetLimits::sandbox_default()),
    /// ];
    /// assert!(SchedulerState::new(global, twice).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(
        global: GlobalLimits,
        targets: impl IntoIterator<Item = (TargetId, TargetLimits)>,
    ) -> Result<Self, SchedulingError> {
        Self::from_target_list(global, targets.into_iter().collect())
    }

    /// The non-generic body of [`SchedulerState::new`], so every branch is shared by all callers.
    fn from_target_list(
        global: GlobalLimits,
        targets: Vec<(TargetId, TargetLimits)>,
    ) -> Result<Self, SchedulingError> {
        let mut ledger = BudgetLedger::new(global.run_budget());
        let mut slots = BTreeMap::new();
        for (target_id, limits) in targets {
            if slots.contains_key(&target_id) {
                return Err(SchedulingError::DuplicateTarget { target_id });
            }
            ledger.register_target(target_id.clone(), limits.budget());
            slots.insert(
                target_id,
                TargetSlot {
                    limits,
                    bucket: TokenBucket::new(limits.request_rate()),
                    in_flight: 0,
                },
            );
        }
        Ok(Self {
            global,
            targets: slots,
            global_in_flight: 0,
            ledger,
            cancelled: false,
        })
    }

    /// Decides whether an attempt against `target_id` with estimated usage `estimate` may start at `now`.
    ///
    /// The checks run in this order: cancellation, known target, global concurrency, target concurrency, budgets,
    /// request rate. Only [`AdmissionDecision::Admit`] changes the state: it takes a slot, a rate token and the
    /// budget reservation together.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::admission::{AdmissionDecision, RefusalReason, SchedulerState};
    /// use luigi_core::execution::scheduling::budget::Usage;
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
    /// use luigi_core::primitives::ids::TargetId;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let global = GlobalLimits::new(NonZeroU32::MIN, Budget::UNLIMITED)?;
    /// let mut state = SchedulerState::new(global, [])?;
    /// let decision = state.admit(&TargetId::new("ghost")?, Usage::ZERO, UtcTimestamp::from_unix_milliseconds(0)?);
    /// assert!(matches!(decision, AdmissionDecision::Refuse(RefusalReason::UnknownTarget { .. })));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn admit(
        &mut self,
        target_id: &TargetId,
        estimate: Usage,
        now: UtcTimestamp,
    ) -> AdmissionDecision {
        if self.cancelled {
            return AdmissionDecision::Refuse(RefusalReason::Cancelled);
        }
        let Some(slot) = self.targets.get_mut(target_id) else {
            return AdmissionDecision::Refuse(RefusalReason::UnknownTarget {
                target_id: target_id.clone(),
            });
        };
        let global_max = self.global.max_concurrency().get();
        let Some(global_next) = self
            .global_in_flight
            .checked_add(1)
            .filter(|next| *next <= global_max)
        else {
            return AdmissionDecision::WaitForSlot;
        };
        let target_max = slot.limits.max_concurrency().get();
        let Some(target_next) = slot
            .in_flight
            .checked_add(1)
            .filter(|next| *next <= target_max)
        else {
            return AdmissionDecision::WaitForSlot;
        };
        let planned = match self.ledger.plan(target_id, estimate) {
            Ok(planned) => planned,
            Err(error) => return AdmissionDecision::Refuse(RefusalReason::Budget(error)),
        };
        if let Err(retry) = slot.bucket.check(now) {
            return AdmissionDecision::WaitUntil(retry.not_before);
        }
        slot.bucket.record(now);
        slot.in_flight = target_next;
        self.global_in_flight = global_next;
        AdmissionDecision::Admit(AdmissionTicket {
            reservation: self.ledger.apply(planned),
        })
    }

    /// Settles an admitted attempt with its real usage and frees its slot.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulingError::UnknownTarget`] or [`SchedulingError::NothingInFlight`] when the ticket was issued
    /// by another scheduler, and [`SchedulingError::Budget`] when the ledger cannot settle the reservation. Nothing
    /// changes on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::admission::{AdmissionDecision, SchedulerState};
    /// use luigi_core::execution::scheduling::budget::Usage;
    /// use luigi_core::execution::scheduling::limits::{Budget, CostMicros, GlobalLimits, TargetLimits, TokenCount};
    /// use luigi_core::primitives::ids::TargetId;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let target_id = TargetId::new("chatbot")?;
    /// let global = GlobalLimits::new(NonZeroU32::MIN, Budget::UNLIMITED)?;
    /// let mut state = SchedulerState::new(global, [(target_id.clone(), TargetLimits::sandbox_default())])?;
    /// let now = UtcTimestamp::from_unix_milliseconds(0)?;
    /// let AdmissionDecision::Admit(ticket) = state.admit(&target_id, Usage::ZERO, now) else {
    ///     unreachable!("the first attempt is admitted");
    /// };
    /// let used = Usage::new(TokenCount::new(80), CostMicros::ZERO);
    /// state.finish(ticket, used)?;
    /// assert_eq!(state.ledger().run_account().committed(), used);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn finish(
        &mut self,
        ticket: AdmissionTicket,
        actual: Usage,
    ) -> Result<(), SchedulingError> {
        let target_id = ticket.target_id().clone();
        let Some(slot) = self.targets.get_mut(&target_id) else {
            return Err(SchedulingError::UnknownTarget { target_id });
        };
        let (Some(target_next), Some(global_next)) = (
            slot.in_flight.checked_sub(1),
            self.global_in_flight.checked_sub(1),
        ) else {
            return Err(SchedulingError::NothingInFlight { target_id });
        };
        self.ledger.commit(ticket.reservation, actual)?;
        slot.in_flight = target_next;
        self.global_in_flight = global_next;
        Ok(())
    }

    /// Frees the slot and budget of an admitted attempt that used nothing, for example one cancelled before it sent
    /// a request.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`SchedulerState::finish`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::admission::{AdmissionDecision, SchedulerState};
    /// use luigi_core::execution::scheduling::budget::Usage;
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits, TargetLimits};
    /// use luigi_core::primitives::ids::TargetId;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let target_id = TargetId::new("chatbot")?;
    /// let global = GlobalLimits::new(NonZeroU32::MIN, Budget::UNLIMITED)?;
    /// let mut state = SchedulerState::new(global, [(target_id.clone(), TargetLimits::sandbox_default())])?;
    /// let now = UtcTimestamp::from_unix_milliseconds(0)?;
    /// let AdmissionDecision::Admit(ticket) = state.admit(&target_id, Usage::ZERO, now) else {
    ///     unreachable!("the first attempt is admitted");
    /// };
    /// state.abandon(ticket)?;
    /// assert_eq!(state.in_flight(&target_id), Some(0));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn abandon(&mut self, ticket: AdmissionTicket) -> Result<(), SchedulingError> {
        self.finish(ticket, Usage::ZERO)
    }

    /// Cancels the run: from now on every admission is refused. Attempts in flight keep their tickets until the
    /// engine settles them; record them with [`outcome_on_cancel`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::admission::SchedulerState;
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
    ///
    /// let mut state = SchedulerState::new(GlobalLimits::new(NonZeroU32::MIN, Budget::UNLIMITED)?, [])?;
    /// state.cancel();
    /// assert!(state.is_cancelled());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub const fn cancel(&mut self) {
        self.cancelled = true;
    }

    /// Whether the run was cancelled.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Attempts in flight across all targets.
    #[must_use]
    pub const fn global_in_flight(&self) -> u32 {
        self.global_in_flight
    }

    /// Attempts in flight against `target_id`, or `None` when the target is not in this run.
    #[must_use]
    pub fn in_flight(&self, target_id: &TargetId) -> Option<u32> {
        self.targets.get(target_id).map(|slot| slot.in_flight)
    }

    /// The limits of `target_id`, or `None` when the target is not in this run.
    #[must_use]
    pub fn limits(&self, target_id: &TargetId) -> Option<&TargetLimits> {
        self.targets.get(target_id).map(|slot| &slot.limits)
    }

    /// The global limits of the run.
    #[must_use]
    pub const fn global_limits(&self) -> &GlobalLimits {
        &self.global
    }

    /// The budget ledger of the run.
    #[must_use]
    pub const fn ledger(&self) -> &BudgetLedger {
        &self.ledger
    }
}

/// The outcome to record for an attempt when its run is cancelled (ADR-0047).
///
/// Attempts that have not finished are recorded as [`Outcome::Interrupted`], so the persisted attempt count still
/// matches the scheduled count. A finished attempt keeps its outcome, so this returns `None`.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt::AttemptStatus;
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::execution::scheduling::admission::outcome_on_cancel;
///
/// assert_eq!(outcome_on_cancel(AttemptStatus::Running), Some(Outcome::Interrupted));
/// assert_eq!(outcome_on_cancel(AttemptStatus::Finished { outcome: Outcome::ControlHeld }), None);
/// ```
#[must_use]
pub const fn outcome_on_cancel(status: AttemptStatus) -> Option<Outcome> {
    match status {
        AttemptStatus::Scheduled | AttemptStatus::Running => Some(Outcome::Interrupted),
        AttemptStatus::Finished { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::*;

    use super::*;
    use crate::execution::scheduling::{
        budget::BudgetExhausted,
        limits::{Budget, BudgetResource, CostMicros, RequestRate, TokenCount},
    };

    fn target(name: &str) -> TargetId {
        TargetId::new(name).unwrap()
    }

    fn moment(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    fn non_zero(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    fn tokens(count: u64) -> Usage {
        Usage::new(TokenCount::new(count), CostMicros::ZERO)
    }

    fn limits(concurrency: u32, per_second: u32, token_budget: Option<u64>) -> TargetLimits {
        TargetLimits::new(
            non_zero(concurrency),
            RequestRate::per_second(non_zero(per_second)),
            Budget {
                tokens: token_budget.map(TokenCount::new),
                cost: None,
            },
        )
        .unwrap()
    }

    fn state(global: u32, targets: &[(&str, TargetLimits)]) -> SchedulerState {
        SchedulerState::new(
            GlobalLimits::new(non_zero(global), Budget::UNLIMITED).unwrap(),
            targets
                .iter()
                .map(|(name, target_limits)| (target(name), *target_limits)),
        )
        .unwrap()
    }

    fn admitted(decision: AdmissionDecision) -> AdmissionTicket {
        decision.into_ticket().unwrap()
    }

    #[test]
    fn new_when_target_repeats_is_rejected() {
        // Arrange
        let global = GlobalLimits::new(non_zero(2), Budget::UNLIMITED).unwrap();
        let targets = [
            (target("alpha"), TargetLimits::sandbox_default()),
            (target("alpha"), TargetLimits::live_default()),
        ];

        // Act
        let result = SchedulerState::new(global, targets);

        // Assert
        assert_eq!(
            result,
            Err(SchedulingError::DuplicateTarget {
                target_id: target("alpha")
            })
        );
    }

    #[test]
    fn new_when_built_exposes_limits_and_empty_counts() {
        // Arrange
        let live = TargetLimits::live_default();

        // Act
        let scheduler = state(3, &[("alpha", live)]);

        // Assert
        assert_eq!(scheduler.limits(&target("alpha")), Some(&live));
        assert_eq!(scheduler.limits(&target("ghost")), None);
        assert_eq!(scheduler.in_flight(&target("alpha")), Some(0));
        assert_eq!(scheduler.in_flight(&target("ghost")), None);
        assert_eq!(scheduler.global_limits().max_concurrency(), non_zero(3));
        assert_eq!(
            scheduler
                .ledger()
                .target_account(&target("alpha"))
                .unwrap()
                .limit(),
            live.budget()
        );
        assert!(!scheduler.is_cancelled());
    }

    #[test]
    fn into_ticket_when_not_admitted_returns_none() {
        // Arrange
        let decisions = [
            AdmissionDecision::WaitUntil(moment(5)),
            AdmissionDecision::WaitForSlot,
            AdmissionDecision::Refuse(RefusalReason::Cancelled),
        ];

        // Act
        let tickets = decisions.map(AdmissionDecision::into_ticket);

        // Assert
        assert_eq!(tickets, [None, None, None]);
    }

    #[test]
    fn admit_when_cancelled_refuses() {
        // Arrange
        let mut scheduler = state(2, &[("alpha", TargetLimits::sandbox_default())]);
        scheduler.cancel();

        // Act
        let decision = scheduler.admit(&target("alpha"), Usage::ZERO, moment(0));

        // Assert
        assert!(scheduler.is_cancelled());
        assert_eq!(
            decision,
            AdmissionDecision::Refuse(RefusalReason::Cancelled)
        );
        assert_eq!(scheduler.global_in_flight(), 0);
    }

    #[test]
    fn admit_when_target_unknown_refuses() {
        // Arrange
        let mut scheduler = state(2, &[]);

        // Act
        let decision = scheduler.admit(&target("ghost"), Usage::ZERO, moment(0));

        // Assert
        assert_eq!(
            decision,
            AdmissionDecision::Refuse(RefusalReason::UnknownTarget {
                target_id: target("ghost")
            })
        );
    }

    #[test]
    fn admit_when_global_slots_are_full_waits_for_slot() {
        // Arrange
        let mut scheduler = state(
            1,
            &[
                ("alpha", TargetLimits::sandbox_default()),
                ("beta", TargetLimits::sandbox_default()),
            ],
        );
        let _ticket = admitted(scheduler.admit(&target("alpha"), Usage::ZERO, moment(0)));

        // Act
        let decision = scheduler.admit(&target("beta"), Usage::ZERO, moment(0));

        // Assert
        assert_eq!(decision, AdmissionDecision::WaitForSlot);
    }

    #[test]
    fn admit_when_target_slots_are_full_waits_for_slot() {
        // Arrange
        let mut scheduler = state(8, &[("alpha", limits(1, 100, None))]);
        let _ticket = admitted(scheduler.admit(&target("alpha"), Usage::ZERO, moment(0)));

        // Act
        let decision = scheduler.admit(&target("alpha"), Usage::ZERO, moment(0));

        // Assert
        assert_eq!(decision, AdmissionDecision::WaitForSlot);
        assert_eq!(scheduler.in_flight(&target("alpha")), Some(1));
    }

    #[test]
    fn admit_when_budget_is_spent_refuses_with_exhausted() {
        // Arrange
        let mut scheduler = state(8, &[("alpha", limits(4, 100, Some(100)))]);
        let ticket = admitted(scheduler.admit(&target("alpha"), tokens(60), moment(0)));
        scheduler.finish(ticket, tokens(90)).unwrap();

        // Act
        let decision = scheduler.admit(&target("alpha"), tokens(20), moment(10));

        // Assert
        assert_eq!(
            decision,
            AdmissionDecision::Refuse(RefusalReason::Budget(BudgetError::Exhausted(
                BudgetExhausted {
                    scope: crate::execution::scheduling::budget::BudgetScope::Target(target(
                        "alpha"
                    )),
                    resource: BudgetResource::Tokens,
                    limit: 100,
                    committed: 90,
                    reserved: 0,
                    requested: 20,
                }
            )))
        );
    }

    #[test]
    fn admit_when_rate_is_used_up_waits_until_next_token_and_takes_nothing() {
        // Arrange
        let mut scheduler = state(8, &[("alpha", limits(4, 1, Some(100)))]);
        let _ticket = admitted(scheduler.admit(&target("alpha"), tokens(10), moment(0)));
        let before = scheduler.clone();

        // Act
        let decision = scheduler.admit(&target("alpha"), tokens(10), moment(250));

        // Assert
        assert_eq!(decision, AdmissionDecision::WaitUntil(moment(1_000)));
        assert_eq!(scheduler, before);
    }

    #[test]
    fn admit_when_allowed_takes_slot_token_and_reservation() {
        // Arrange
        let mut scheduler = state(8, &[("alpha", limits(4, 10, Some(100)))]);

        // Act
        let ticket = admitted(scheduler.admit(&target("alpha"), tokens(30), moment(0)));

        // Assert
        assert_eq!(ticket.target_id(), &target("alpha"));
        assert_eq!(ticket.estimate(), tokens(30));
        assert_eq!(scheduler.global_in_flight(), 1);
        assert_eq!(scheduler.in_flight(&target("alpha")), Some(1));
        assert_eq!(scheduler.ledger().run_account().reserved(), tokens(30));
    }

    #[test]
    fn finish_when_ticket_is_valid_frees_slot_and_commits_usage() {
        // Arrange
        let mut scheduler = state(8, &[("alpha", limits(4, 10, Some(100)))]);
        let ticket = admitted(scheduler.admit(&target("alpha"), tokens(30), moment(0)));

        // Act
        scheduler.finish(ticket, tokens(25)).unwrap();

        // Assert
        assert_eq!(scheduler.global_in_flight(), 0);
        assert_eq!(scheduler.in_flight(&target("alpha")), Some(0));
        assert_eq!(scheduler.ledger().run_account().reserved(), Usage::ZERO);
        assert_eq!(scheduler.ledger().run_account().committed(), tokens(25));
    }

    #[test]
    fn abandon_when_ticket_is_valid_releases_everything() {
        // Arrange
        let mut scheduler = state(8, &[("alpha", limits(4, 10, Some(100)))]);
        let ticket = admitted(scheduler.admit(&target("alpha"), tokens(30), moment(0)));

        // Act
        scheduler.abandon(ticket).unwrap();

        // Assert
        assert_eq!(scheduler.global_in_flight(), 0);
        assert_eq!(scheduler.ledger().run_account().committed(), Usage::ZERO);
        assert_eq!(scheduler.ledger().run_account().reserved(), Usage::ZERO);
    }

    #[test]
    fn finish_when_ticket_target_is_unknown_is_rejected() {
        // Arrange
        let mut issuer = state(8, &[("alpha", TargetLimits::sandbox_default())]);
        let ticket = admitted(issuer.admit(&target("alpha"), Usage::ZERO, moment(0)));
        let mut other = state(8, &[]);

        // Act
        let result = other.finish(ticket, Usage::ZERO);

        // Assert
        assert_eq!(
            result,
            Err(SchedulingError::UnknownTarget {
                target_id: target("alpha")
            })
        );
    }

    #[test]
    fn finish_when_nothing_is_in_flight_is_rejected() {
        // Arrange
        let mut issuer = state(8, &[("alpha", TargetLimits::sandbox_default())]);
        let ticket = admitted(issuer.admit(&target("alpha"), Usage::ZERO, moment(0)));
        let mut other = state(8, &[("alpha", TargetLimits::sandbox_default())]);

        // Act
        let result = other.finish(ticket, Usage::ZERO);

        // Assert
        assert_eq!(
            result,
            Err(SchedulingError::NothingInFlight {
                target_id: target("alpha")
            })
        );
    }

    #[test]
    fn finish_when_ledger_cannot_settle_changes_nothing() {
        // Arrange
        let mut issuer = state(8, &[("alpha", TargetLimits::sandbox_default())]);
        let ticket = admitted(issuer.admit(&target("alpha"), tokens(50), moment(0)));
        let mut other = state(8, &[("alpha", TargetLimits::sandbox_default())]);
        let _held = admitted(other.admit(&target("alpha"), tokens(1), moment(0)));
        let before = other.clone();

        // Act
        let result = other.finish(ticket, Usage::ZERO);

        // Assert
        assert_eq!(
            result,
            Err(SchedulingError::Budget(BudgetError::ReservationMismatch))
        );
        assert_eq!(other, before);
    }

    #[test]
    fn scheduling_errors_when_displayed_say_what_to_do_next() {
        // Arrange
        let errors = [
            SchedulingError::UnknownTarget {
                target_id: target("alpha"),
            },
            SchedulingError::NothingInFlight {
                target_id: target("alpha"),
            },
            SchedulingError::Budget(BudgetError::CounterOverflow),
        ];

        // Act
        let messages = errors.map(|error| error.to_string());

        // Assert
        assert!(messages[0].contains("scheduler that issued it"));
        assert!(messages[1].contains("no attempt in flight"));
        assert!(messages[2].contains("overflow"));
    }

    #[test]
    fn outcome_on_cancel_when_not_finished_is_interrupted() {
        // Arrange
        let statuses = [AttemptStatus::Scheduled, AttemptStatus::Running];

        // Act
        let outcomes = statuses.map(outcome_on_cancel);

        // Assert
        assert_eq!(outcomes, [Some(Outcome::Interrupted); 2]);
    }

    #[test]
    fn outcome_on_cancel_when_finished_keeps_outcome() {
        // Arrange
        let status = AttemptStatus::Finished {
            outcome: Outcome::ControlFailed,
        };

        // Act
        let outcome = outcome_on_cancel(status);

        // Assert
        assert_eq!(outcome, None);
    }

    proptest! {
        #[test]
        fn admit_when_driven_never_exceeds_concurrency_limits(
            global in 1_u32..6,
            target_max in 1_u32..6,
            steps in proptest::collection::vec((any::<bool>(), 0_usize..2), 1..80),
        ) {
            // Arrange
            let names = ["alpha", "beta"];
            let mut scheduler = state(
                global,
                &[("alpha", limits(target_max, 1_000, None)), ("beta", limits(target_max, 1_000, None))],
            );
            let mut tickets = Vec::new();
            let mut now_millis = 0_i64;

            // Act and Assert
            for (start, which) in steps {
                now_millis = now_millis.saturating_add(10);
                if start {
                    let decision = scheduler.admit(&target(names[which]), Usage::ZERO, moment(now_millis));
                    if let AdmissionDecision::Admit(ticket) = decision {
                        tickets.push(ticket);
                    }
                } else if let Some(ticket) = tickets.pop() {
                    scheduler.finish(ticket, Usage::ZERO).unwrap();
                }
                prop_assert!(scheduler.global_in_flight() <= global);
                for name in names {
                    prop_assert!(scheduler.in_flight(&target(name)).unwrap() <= target_max);
                }
                prop_assert_eq!(usize::try_from(scheduler.global_in_flight()).unwrap(), tickets.len());
            }
        }
    }
}
