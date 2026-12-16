//! Nearest-rank percentiles over milliseconds (ADR-0057 d).

use schemars::JsonSchema;
use serde::Serialize;

use super::numeric::length_to_u64;
use crate::execution::events::payload::Milliseconds;

/// The nearest-rank percentile of values sorted in ascending order.
///
/// It is the smallest value with at least `percentile`% of the values at or below it.
/// `percentile` is clamped to `1..=100`. Returns `None` for no values.
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::events::payload::Milliseconds, stats::percentile::nearest_rank};
///
/// let sorted: Vec<Milliseconds> = [15, 20, 35, 40, 50].map(Milliseconds::new).to_vec();
/// assert_eq!(nearest_rank(&sorted, 30), Some(Milliseconds::new(20)));
/// assert_eq!(nearest_rank(&sorted, 100), Some(Milliseconds::new(50)));
/// assert_eq!(nearest_rank(&[], 50), None);
/// ```
#[must_use]
pub fn nearest_rank(sorted: &[Milliseconds], percentile: u8) -> Option<Milliseconds> {
    let clamped = usize::from(percentile.clamp(1, 100));
    let rank = clamped.saturating_mul(sorted.len()).div_ceil(100);
    sorted.get(rank.saturating_sub(1)).copied()
}

/// The 50th and 95th nearest-rank percentiles of a set of durations, with its size.
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::events::payload::Milliseconds, stats::percentile::LatencySummary};
///
/// let summary = LatencySummary::from_values((1..=100).map(Milliseconds::new));
/// assert_eq!(summary.samples, 100);
/// assert_eq!(summary.p50, Some(Milliseconds::new(50)));
/// assert_eq!(summary.p95, Some(Milliseconds::new(95)));
/// assert_eq!(LatencySummary::from_values([]).p50, None);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LatencySummary {
    /// How many values there were.
    pub samples: u64,
    /// The median; `None` (n/a) without values.
    pub p50: Option<Milliseconds>,
    /// The 95th percentile; `None` (n/a) without values.
    pub p95: Option<Milliseconds>,
}

impl LatencySummary {
    /// Summarizes the values in any order.
    ///
    /// # Examples
    ///
    /// See [`LatencySummary`].
    #[must_use]
    pub fn from_values(values: impl IntoIterator<Item = Milliseconds>) -> Self {
        let mut sorted: Vec<Milliseconds> = values.into_iter().collect();
        sorted.sort_unstable();
        Self {
            samples: length_to_u64(sorted.len()),
            p50: nearest_rank(&sorted, 50),
            p95: nearest_rank(&sorted, 95),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LatencySummary, nearest_rank};
    use crate::execution::events::payload::Milliseconds;

    fn milliseconds(values: &[u64]) -> Vec<Milliseconds> {
        values.iter().copied().map(Milliseconds::new).collect()
    }

    #[test]
    fn nearest_rank_when_single_value_returns_it_for_every_percentile() {
        // Arrange
        let sorted = milliseconds(&[7]);

        for percentile in [0, 1, 50, 95, 100, 255] {
            // Act
            let value = nearest_rank(&sorted, percentile);

            // Assert
            assert_eq!(value, Some(Milliseconds::new(7)));
        }
    }

    #[test]
    fn nearest_rank_when_percentile_is_zero_returns_minimum() {
        // Arrange
        let sorted = milliseconds(&[3, 4, 5]);

        // Act
        let value = nearest_rank(&sorted, 0);

        // Assert
        assert_eq!(value, Some(Milliseconds::new(3)));
    }

    #[test]
    fn nearest_rank_when_wikipedia_example_returns_published_values() {
        // Arrange
        let sorted = milliseconds(&[15, 20, 35, 40, 50]);

        // Act
        let values = [5, 30, 40, 50, 100].map(|percentile| nearest_rank(&sorted, percentile));

        // Assert
        assert_eq!(
            values,
            [15, 20, 20, 35, 50].map(|value| Some(Milliseconds::new(value)))
        );
    }

    #[test]
    fn from_values_when_unsorted_sorts_before_ranking() {
        // Arrange
        let values = milliseconds(&[90, 10, 50, 30, 70]);

        // Act
        let summary = LatencySummary::from_values(values);

        // Assert
        assert_eq!(summary.samples, 5);
        assert_eq!(summary.p50, Some(Milliseconds::new(50)));
        assert_eq!(summary.p95, Some(Milliseconds::new(90)));
    }

    proptest! {
        #[test]
        fn nearest_rank_when_compared_with_sort_and_index_agrees(
            values in proptest::collection::vec(0_u64..10_000, 1..200),
            percentile in 1_u8..=100,
        ) {
            // Arrange
            let mut sorted = values;
            sorted.sort_unstable();
            let wanted = usize::from(percentile).checked_mul(sorted.len()).unwrap();
            let rank = (1..=sorted.len())
                .find(|rank| rank.checked_mul(100).unwrap() >= wanted)
                .unwrap();
            let expected = Milliseconds::new(sorted[rank.checked_sub(1).unwrap()]);
            let typed = milliseconds(&sorted);

            // Act
            let value = nearest_rank(&typed, percentile);

            // Assert
            prop_assert_eq!(value, Some(expected));
        }
    }
}
