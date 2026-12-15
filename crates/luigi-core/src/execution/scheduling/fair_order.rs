//! The fair, randomized attempt order (ADR-0047, ADR-0055).
//!
//! Attempts are shuffled with the recorded seed, then interleaved round-robin across plans. Any prefix of the order is
//! representative, so a stopped or partial run still gives balanced stats, and time-based drift is spread evenly.

use std::collections::{BTreeMap, VecDeque};

use crate::primitives::{
    ids::{AttemptId, PlanId, TargetId},
    shuffle::{ShuffleSeed, shuffle_in_place},
};

/// What the scheduler needs to know about one scheduled attempt to order and admit it.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::fair_order::ScheduledAttemptRef;
/// use luigi_core::primitives::ids::{AttemptId, PlanId, TargetId};
///
/// let attempt = ScheduledAttemptRef {
///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///     target_id: TargetId::new("sandbox-chatbot")?,
/// };
/// assert_eq!(attempt.plan_id.plan_number(), 1);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScheduledAttemptRef {
    /// The attempt.
    pub attempt_id: AttemptId,
    /// The plan whose scenario the attempt runs.
    pub plan_id: PlanId,
    /// The target the attempt runs against.
    pub target_id: TargetId,
}

/// Orders attempts fairly: a seeded shuffle, then a round-robin across plans.
///
/// Plans take turns in the order in which they first appear after the shuffle; a plan that runs out drops out of the
/// rotation. The same input and seed always give the same order.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::fair_order::{ScheduledAttemptRef, fair_order};
/// use luigi_core::primitives::ids::{AttemptId, PlanId, TargetId};
/// use luigi_core::primitives::shuffle::ShuffleSeed;
///
/// let attempt = |index: u64, plan: &str| -> Result<ScheduledAttemptRef, Box<dyn std::error::Error>> {
///     Ok(ScheduledAttemptRef {
///         attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(index, 0)),
///         plan_id: PlanId::new(plan)?,
///         target_id: TargetId::new("sandbox")?,
///     })
/// };
/// let attempts = vec![
///     attempt(1, "21-ai/01-a")?,
///     attempt(2, "21-ai/01-a")?,
///     attempt(3, "21-ai/02-b")?,
///     attempt(4, "21-ai/02-b")?,
/// ];
/// let ordered = fair_order(attempts, ShuffleSeed::new(7));
/// assert_ne!(ordered[0].plan_id, ordered[1].plan_id);
/// assert_ne!(ordered[2].plan_id, ordered[3].plan_id);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn fair_order(
    mut attempts: Vec<ScheduledAttemptRef>,
    seed: ShuffleSeed,
) -> Vec<ScheduledAttemptRef> {
    let total = attempts.len();
    shuffle_in_place(&mut attempts, seed);
    let mut by_plan: BTreeMap<PlanId, (usize, VecDeque<ScheduledAttemptRef>)> = BTreeMap::new();
    for attempt in attempts {
        let first_seen = by_plan.len();
        by_plan
            .entry(attempt.plan_id.clone())
            .or_insert_with(|| (first_seen, VecDeque::new()))
            .1
            .push_back(attempt);
    }
    let mut queues: Vec<_> = by_plan.into_values().collect();
    queues.sort_by_key(|(first_seen, _)| *first_seen);
    let mut ordered = Vec::with_capacity(total);
    while ordered.len() < total {
        for (_, queue) in &mut queues {
            if let Some(attempt) = queue.pop_front() {
                ordered.push(attempt);
            }
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;

    fn attempt(index: u64, plan: usize) -> ScheduledAttemptRef {
        ScheduledAttemptRef {
            attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(index, 0)),
            plan_id: PlanId::new(format!("21-ai/{plan:02}-plan")).unwrap(),
            target_id: TargetId::new("sandbox").unwrap(),
        }
    }

    /// Attempts for plans with the given sizes, numbered from 0.
    fn attempts_for(sizes: &[usize]) -> Vec<ScheduledAttemptRef> {
        let mut attempts = Vec::new();
        for (plan, size) in sizes.iter().enumerate() {
            for _ in 0..*size {
                let index = u64::try_from(attempts.len()).unwrap();
                attempts.push(attempt(index, plan));
            }
        }
        attempts
    }

    fn counts(prefix: &[ScheduledAttemptRef]) -> BTreeMap<PlanId, usize> {
        let mut counts = BTreeMap::new();
        for attempt in prefix {
            let count = counts.entry(attempt.plan_id.clone()).or_insert(0_usize);
            *count = count.saturating_add(1);
        }
        counts
    }

    #[test]
    fn fair_order_when_empty_returns_empty() {
        // Arrange
        let attempts = Vec::new();

        // Act
        let ordered = fair_order(attempts, ShuffleSeed::new(1));

        // Assert
        assert_eq!(ordered, Vec::new());
    }

    #[test]
    fn fair_order_when_plans_are_uneven_lets_the_larger_plan_finish_last() {
        // Arrange
        let attempts = attempts_for(&[1, 4]);

        // Act
        let ordered = fair_order(attempts, ShuffleSeed::new(3));

        // Assert
        let tail: Vec<_> = ordered
            .iter()
            .skip(2)
            .map(|item| item.plan_id.clone())
            .collect();
        assert_eq!(tail, vec![attempt(0, 1).plan_id; 3]);
    }

    proptest! {
        #[test]
        fn fair_order_when_applied_returns_a_permutation(
            sizes in proptest::collection::vec(0_usize..8, 0..6),
            seed in any::<u64>(),
        ) {
            // Arrange
            let attempts = attempts_for(&sizes);
            let mut expected = attempts.clone();
            expected.sort();

            // Act
            let mut ordered = fair_order(attempts, ShuffleSeed::new(seed));

            // Assert
            ordered.sort();
            prop_assert_eq!(ordered, expected);
        }

        #[test]
        fn fair_order_when_seed_repeats_gives_the_same_order(
            sizes in proptest::collection::vec(0_usize..8, 0..6),
            seed in any::<u64>(),
        ) {
            // Arrange
            let attempts = attempts_for(&sizes);

            // Act
            let first = fair_order(attempts.clone(), ShuffleSeed::new(seed));
            let second = fair_order(attempts, ShuffleSeed::new(seed));

            // Assert
            prop_assert_eq!(first, second);
        }

        #[test]
        fn fair_order_when_any_prefix_is_taken_keeps_unfinished_plans_within_one(
            sizes in proptest::collection::vec(1_usize..8, 1..6),
            seed in any::<u64>(),
        ) {
            // Arrange
            let attempts = attempts_for(&sizes);
            let totals = counts(&attempts);

            // Act
            let ordered = fair_order(attempts, ShuffleSeed::new(seed));

            // Assert
            for length in 0..=ordered.len() {
                let prefix = counts(ordered.get(..length).unwrap());
                let unfinished: Vec<usize> = totals
                    .iter()
                    .filter(|(plan, total)| prefix.get(*plan).copied().unwrap_or(0) < **total)
                    .map(|(plan, _)| prefix.get(plan).copied().unwrap_or(0))
                    .collect();
                let most = prefix.values().copied().max().unwrap_or(0);
                if let Some(fewest) = unfinished.iter().copied().min() {
                    prop_assert!(most.saturating_sub(fewest) <= 1);
                }
            }
        }

        #[test]
        fn fair_order_when_plans_are_equal_gives_exact_counts_per_round(
            plans in 1_usize..6,
            per_plan in 1_usize..8,
            seed in any::<u64>(),
        ) {
            // Arrange
            let attempts = attempts_for(&vec![per_plan; plans]);

            // Act
            let ordered = fair_order(attempts, ShuffleSeed::new(seed));

            // Assert
            for round in 1..=per_plan {
                let prefix = counts(ordered.get(..round.saturating_mul(plans)).unwrap());
                prop_assert_eq!(prefix.len(), plans);
                prop_assert!(prefix.values().all(|count| *count == round));
            }
        }
    }
}
