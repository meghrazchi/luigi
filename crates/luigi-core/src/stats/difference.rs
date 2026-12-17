//! The difference of two rates with Newcombe's hybrid score interval (Newcombe 1998, method 10).

use std::fmt;

use schemars::JsonSchema;
use serde::Serialize;

use super::rate::{Interval, Rate};

/// A difference of two proportions with enough data on both sides.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::{difference::RateDifference, rate::Rate};
///
/// let difference = RateDifference::between(&Rate::from_counts(8, 2), &Rate::from_counts(2, 8));
/// let estimate = difference.estimate().unwrap();
/// assert!((estimate.point - 0.6).abs() < 1e-12);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct DifferenceEstimate {
    /// `first − second`, between −1 and 1.
    pub point: f64,
    /// The 95% Newcombe hybrid score interval.
    pub interval: Interval,
}

/// `first − second` for two rates, or not enough data when either side has too little.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::{difference::RateDifference, rate::Rate};
///
/// let difference = RateDifference::between(&Rate::from_counts(8, 2), &Rate::from_counts(2, 8));
/// assert_eq!(difference.to_string(), "+60.0 pp (95% CI +16.2 to +80.3 pp)");
/// let thin = RateDifference::between(&Rate::from_counts(1, 1), &Rate::from_counts(2, 8));
/// assert_eq!(thin.to_string(), "not enough data (n=2 and n=10)");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum RateDifference {
    /// Both rates have enough data.
    Estimated(DifferenceEstimate),
    /// At least one rate has too little data.
    NotEnoughData {
        /// Decisive attempts behind the first rate.
        first_decisive: u64,
        /// Decisive attempts behind the second rate.
        second_decisive: u64,
    },
}

impl RateDifference {
    /// `first − second` with its Newcombe hybrid score interval, built from the two Wilson
    /// intervals.
    ///
    /// # Examples
    ///
    /// See [`RateDifference`].
    #[must_use]
    pub fn between(first: &Rate, second: &Rate) -> Self {
        match (first.estimate(), second.estimate()) {
            (Some(first_estimate), Some(second_estimate)) => {
                let point = first_estimate.point - second_estimate.point;
                let lower_reach = root_sum_of_squares(
                    first_estimate.point - first_estimate.interval.lower,
                    second_estimate.interval.upper - second_estimate.point,
                );
                let upper_reach = root_sum_of_squares(
                    first_estimate.interval.upper - first_estimate.point,
                    second_estimate.point - second_estimate.interval.lower,
                );
                Self::Estimated(DifferenceEstimate {
                    point,
                    interval: Interval {
                        lower: (point - lower_reach).max(-1.0),
                        upper: (point + upper_reach).min(1.0),
                    },
                })
            }
            _ => Self::NotEnoughData {
                first_decisive: first.decisive(),
                second_decisive: second.decisive(),
            },
        }
    }

    /// The estimate, or `None` when there is not enough data.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::{difference::RateDifference, rate::Rate};
    ///
    /// let thin = RateDifference::between(&Rate::from_counts(0, 0), &Rate::from_counts(5, 5));
    /// assert!(thin.estimate().is_none());
    /// ```
    #[must_use]
    pub const fn estimate(&self) -> Option<&DifferenceEstimate> {
        match self {
            Self::Estimated(estimate) => Some(estimate),
            Self::NotEnoughData { .. } => None,
        }
    }
}

/// Percentage points, without a negative zero.
const fn percentage_points(proportion: f64) -> f64 {
    proportion.mul_add(100.0, 0.0)
}

impl fmt::Display for RateDifference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Estimated(estimate) => write!(
                formatter,
                "{:+.1} pp (95% CI {:+.1} to {:+.1} pp)",
                percentage_points(estimate.point),
                percentage_points(estimate.interval.lower),
                percentage_points(estimate.interval.upper)
            ),
            Self::NotEnoughData {
                first_decisive,
                second_decisive,
            } => write!(
                formatter,
                "not enough data (n={first_decisive} and n={second_decisive})"
            ),
        }
    }
}

/// `sqrt(first² + second²)` from correctly rounded IEEE 754 operations only.
///
/// `f64::hypot` comes from the platform's math library, which is not correctly rounded, so its
/// last bit differs between macOS and Linux; stored and printed statistics must be identical on
/// every platform. Both arguments are Wilson half-widths in `[0, 1]`, so the squares cannot
/// overflow or lose meaningful precision.
#[allow(clippy::imprecise_flops)] // `hypot` is what this avoids: its last bit is platform-dependent
fn root_sum_of_squares(first: f64, second: f64) -> f64 {
    first.mul_add(first, second * second).sqrt()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::RateDifference;
    use crate::stats::rate::{Rate, Z_95};

    fn to_f64(count: u64) -> f64 {
        f64::from(u32::try_from(count).unwrap())
    }

    /// Textbook Wilson bounds.
    fn reference_wilson(hits: u64, trials: u64) -> (f64, f64) {
        let size = to_f64(trials);
        let proportion = to_f64(hits) / size;
        let z_squared = Z_95.powi(2);
        let root = Z_95
            * (proportion * (1.0 - proportion) / size + z_squared / (4.0 * size.powi(2))).sqrt();
        let denominator = 1.0 + z_squared / size;
        let centre = proportion + z_squared / (2.0 * size);
        (
            ((centre - root) / denominator).max(0.0),
            ((centre + root) / denominator).min(1.0),
        )
    }

    /// Newcombe (1998) method 10, written directly from the paper.
    fn reference_newcombe(
        first_hits: u64,
        first_trials: u64,
        second_hits: u64,
        second_trials: u64,
    ) -> (f64, f64, f64) {
        let first_point = to_f64(first_hits) / to_f64(first_trials);
        let second_point = to_f64(second_hits) / to_f64(second_trials);
        let (first_lower, first_upper) = reference_wilson(first_hits, first_trials);
        let (second_lower, second_upper) = reference_wilson(second_hits, second_trials);
        let point = first_point - second_point;
        // sqrt(a² + b²), written as `hypot` for accuracy.
        let delta = (first_point - first_lower).hypot(second_upper - second_point);
        let epsilon = (first_upper - first_point).hypot(second_point - second_lower);
        (point, point - delta, point + epsilon)
    }

    #[test]
    fn between_when_both_sides_have_data_matches_newcombe_example() {
        // Arrange: Newcombe (1998) table II, example (a): 56/70 vs 48/80.
        let first = Rate::from_counts(56, 14);
        let second = Rate::from_counts(48, 32);

        // Act
        let difference = RateDifference::between(&first, &second);

        // Assert
        let estimate = difference.estimate().unwrap();
        assert!((estimate.point - 0.2).abs() < 1e-12);
        assert!((estimate.interval.lower - 0.0524).abs() < 1e-4);
        assert!((estimate.interval.upper - 0.3339).abs() < 1e-4);
    }

    #[test]
    fn between_when_first_side_is_thin_is_not_enough_data() {
        // Arrange
        let first = Rate::from_counts(1, 2);
        let second = Rate::from_counts(5, 5);

        // Act
        let difference = RateDifference::between(&first, &second);

        // Assert
        assert_eq!(
            difference,
            RateDifference::NotEnoughData {
                first_decisive: 3,
                second_decisive: 10
            }
        );
    }

    #[test]
    fn between_when_second_side_is_thin_is_not_enough_data() {
        // Arrange
        let first = Rate::from_counts(5, 5);
        let second = Rate::from_counts(0, 0);

        // Act
        let difference = RateDifference::between(&first, &second);

        // Assert
        assert!(difference.estimate().is_none());
    }

    #[test]
    fn between_when_extremes_stays_within_minus_one_and_one() {
        // Arrange
        let first = Rate::from_counts(10, 0);
        let second = Rate::from_counts(0, 10);

        // Act
        let difference = RateDifference::between(&first, &second);

        // Assert
        let estimate = difference.estimate().unwrap();
        assert!((estimate.point - 1.0).abs() < 1e-12);
        assert!(estimate.interval.upper <= 1.0);
        assert!(estimate.interval.lower >= -1.0);
    }

    #[test]
    fn display_when_rates_differ_shows_percentage_points_with_the_interval() {
        // Arrange
        let difference =
            RateDifference::between(&Rate::from_counts(8, 2), &Rate::from_counts(2, 8));

        // Act
        let shown = difference.to_string();

        // Assert
        assert_eq!(shown, "+60.0 pp (95% CI +16.2 to +80.3 pp)");
    }

    #[test]
    fn display_when_equal_rates_shows_no_negative_zero() {
        // Arrange
        let difference =
            RateDifference::between(&Rate::from_counts(0, 10), &Rate::from_counts(0, 10));

        // Act
        let shown = difference.to_string();

        // Assert
        assert!(shown.starts_with("+0.0 pp"), "{shown}");
    }

    #[test]
    fn display_when_not_enough_data_shows_both_sizes() {
        // Arrange
        let difference =
            RateDifference::between(&Rate::from_counts(1, 1), &Rate::from_counts(2, 8));

        // Act
        let shown = difference.to_string();

        // Assert
        assert_eq!(shown, "not enough data (n=2 and n=10)");
    }

    #[test]
    fn serialize_when_not_enough_data_names_both_sizes() {
        // Arrange
        let difference =
            RateDifference::between(&Rate::from_counts(0, 1), &Rate::from_counts(0, 2));

        // Act
        let json = serde_json::to_value(difference).unwrap();

        // Assert
        assert_eq!(
            json,
            serde_json::json!({ "status": "not-enough-data", "first_decisive": 1, "second_decisive": 2 })
        );
    }

    proptest! {
        #[test]
        fn between_when_compared_with_textbook_formula_agrees(
            (first_trials, first_hits) in (10_u64..5_000).prop_flat_map(|trials| (Just(trials), 0..=trials)),
            (second_trials, second_hits) in (10_u64..5_000).prop_flat_map(|trials| (Just(trials), 0..=trials)),
        ) {
            // Arrange
            let (point, lower, upper) =
                reference_newcombe(first_hits, first_trials, second_hits, second_trials);
            let first = Rate::from_counts(first_hits, first_trials.checked_sub(first_hits).unwrap());
            let second = Rate::from_counts(second_hits, second_trials.checked_sub(second_hits).unwrap());

            // Act
            let difference = RateDifference::between(&first, &second);

            // Assert
            let estimate = difference.estimate().unwrap();
            prop_assert!((estimate.point - point).abs() < 1e-12);
            prop_assert!((estimate.interval.lower - lower.max(-1.0)).abs() < 1e-12);
            prop_assert!((estimate.interval.upper - upper.min(1.0)).abs() < 1e-12);
            prop_assert!(estimate.interval.lower <= estimate.point + 1e-12);
            prop_assert!(estimate.point <= estimate.interval.upper + 1e-12);
        }
    }
}
