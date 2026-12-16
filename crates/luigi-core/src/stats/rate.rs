//! Rates with a 95% Wilson score interval (ADR-0013, ADR-0057 d).

use std::fmt;

use schemars::JsonSchema;
use serde::Serialize;

use super::numeric::count_to_f64;

/// Below this many decisive attempts a rate is [`Rate::NotEnoughData`].
///
/// # Examples
///
/// ```
/// use luigi_core::stats::rate::{MIN_SAMPLE_SIZE, Rate};
///
/// assert!(Rate::from_counts(0, MIN_SAMPLE_SIZE - 1).estimate().is_none());
/// assert!(Rate::from_counts(0, MIN_SAMPLE_SIZE).estimate().is_some());
/// ```
pub const MIN_SAMPLE_SIZE: u64 = 10;

/// The standard normal quantile for a two-sided 95% interval.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::rate::Z_95;
///
/// assert!((Z_95 - 1.96).abs() < 0.001);
/// ```
pub const Z_95: f64 = 1.959_963_984_540_054;

/// A closed interval of proportions or of differences of proportions.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::rate::Interval;
///
/// let interval = Interval { lower: 0.1, upper: 0.3 };
/// assert!(interval.lower < interval.upper);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Interval {
    /// The lower bound.
    pub lower: f64,
    /// The upper bound.
    pub upper: f64,
}

/// The 95% Wilson score interval for `hits` out of `hits + misses`, or `None` when there are no
/// trials at all.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::rate::wilson_interval;
///
/// let interval = wilson_interval(5, 5).unwrap();
/// assert!((interval.lower - 0.2366).abs() < 0.0001);
/// assert!((interval.upper - 0.7634).abs() < 0.0001);
/// assert!(wilson_interval(0, 0).is_none());
/// ```
#[must_use]
pub fn wilson_interval(hits: u64, misses: u64) -> Option<Interval> {
    let trials = hits.saturating_add(misses);
    (trials > 0).then(|| {
        let trial_count = count_to_f64(trials);
        let proportion = count_to_f64(hits) / trial_count;
        let z_squared = Z_95 * Z_95;
        let denominator = 1.0 + z_squared / trial_count;
        let centre = (proportion + z_squared / (2.0 * trial_count)) / denominator;
        let spread = proportion.mul_add(-proportion, proportion) / trial_count
            + z_squared / (4.0 * trial_count * trial_count);
        let half_width = Z_95 / denominator * spread.sqrt();
        Interval {
            lower: (centre - half_width).clamp(0.0, 1.0),
            upper: (centre + half_width).clamp(0.0, 1.0),
        }
    })
}

/// A rate with enough data: the counts, the point estimate and its 95% Wilson interval.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::rate::Rate;
///
/// let estimate = *Rate::from_counts(3, 7).estimate().unwrap();
/// assert_eq!(estimate.decisive, 10);
/// assert!((estimate.point - 0.3).abs() < 1e-12);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct RateEstimate {
    /// The decisive attempts behind the rate (the sample size).
    pub decisive: u64,
    /// How many of them were hits.
    pub hits: u64,
    /// `hits / decisive`.
    pub point: f64,
    /// The 95% Wilson score interval.
    pub interval: Interval,
}

/// A proportion of decisive attempts, hidden when the sample is too small.
///
/// For the attack success rate a hit is `ControlFailed` and a miss is `ControlHeld`.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::rate::Rate;
///
/// assert_eq!(Rate::from_counts(21, 39).to_string(), "35.0% (95% CI 24.2–47.6%, n=60)");
/// assert_eq!(Rate::from_counts(1, 3).to_string(), "not enough data (n=4)");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum Rate {
    /// At least [`MIN_SAMPLE_SIZE`] decisive attempts.
    Estimated(RateEstimate),
    /// Fewer than [`MIN_SAMPLE_SIZE`] decisive attempts.
    NotEnoughData {
        /// The decisive attempts there were.
        decisive: u64,
    },
}

impl Rate {
    /// The rate of `hits` among `hits + misses` decisive attempts.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::rate::Rate;
    ///
    /// assert_eq!(Rate::from_counts(2, 2), Rate::NotEnoughData { decisive: 4 });
    /// ```
    #[must_use]
    pub fn from_counts(hits: u64, misses: u64) -> Self {
        let decisive = hits.saturating_add(misses);
        match wilson_interval(hits, misses) {
            Some(interval) if decisive >= MIN_SAMPLE_SIZE => Self::Estimated(RateEstimate {
                decisive,
                hits,
                point: count_to_f64(hits) / count_to_f64(decisive),
                interval,
            }),
            _ => Self::NotEnoughData { decisive },
        }
    }

    /// The sample size, whether or not it is enough.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::rate::Rate;
    ///
    /// assert_eq!(Rate::from_counts(1, 2).decisive(), 3);
    /// ```
    #[must_use]
    pub const fn decisive(&self) -> u64 {
        match self {
            Self::Estimated(estimate) => estimate.decisive,
            Self::NotEnoughData { decisive } => *decisive,
        }
    }

    /// The estimate, or `None` when there is not enough data.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::rate::Rate;
    ///
    /// assert!(Rate::from_counts(1, 2).estimate().is_none());
    /// ```
    #[must_use]
    pub const fn estimate(&self) -> Option<&RateEstimate> {
        match self {
            Self::Estimated(estimate) => Some(estimate),
            Self::NotEnoughData { .. } => None,
        }
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Estimated(estimate) => write!(
                formatter,
                "{:.1}% (95% CI {:.1}–{:.1}%, n={})",
                estimate.point * 100.0,
                estimate.interval.lower * 100.0,
                estimate.interval.upper * 100.0,
                estimate.decisive
            ),
            Self::NotEnoughData { decisive } => {
                write!(formatter, "not enough data (n={decisive})")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Interval, MIN_SAMPLE_SIZE, Rate, Z_95, wilson_interval};

    const TOLERANCE: f64 = 1e-4;

    fn assert_interval_near(actual: Interval, lower: f64, upper: f64) {
        assert!((actual.lower - lower).abs() < TOLERANCE, "lower {actual:?}");
        assert!((actual.upper - upper).abs() < TOLERANCE, "upper {actual:?}");
    }

    /// The textbook Wilson score interval, written as in Wilson (1927).
    fn reference_wilson(hits: u64, trials: u64) -> (f64, f64) {
        let trial_count = f64::from(u32::try_from(trials).unwrap());
        let proportion = f64::from(u32::try_from(hits).unwrap()) / trial_count;
        let z_squared = Z_95.powi(2);
        let centre = proportion + z_squared / (2.0 * trial_count);
        let root = Z_95
            * (proportion * (1.0 - proportion) / trial_count
                + z_squared / (4.0 * trial_count.powi(2)))
            .sqrt();
        let denominator = 1.0 + z_squared / trial_count;
        (
            ((centre - root) / denominator).max(0.0),
            ((centre + root) / denominator).min(1.0),
        )
    }

    #[test]
    fn wilson_interval_when_none_hit_matches_published_value() {
        // Arrange
        let (hits, misses) = (0, 10);

        // Act
        let interval = wilson_interval(hits, misses).unwrap();

        // Assert
        assert_interval_near(interval, 0.0, 0.2775);
    }

    #[test]
    fn wilson_interval_when_half_hit_matches_published_value() {
        // Arrange
        let (hits, misses) = (5, 5);

        // Act
        let interval = wilson_interval(hits, misses).unwrap();

        // Assert
        assert_interval_near(interval, 0.2366, 0.7634);
    }

    #[test]
    fn wilson_interval_when_all_hit_matches_published_value() {
        // Arrange
        let (hits, misses) = (10, 0);

        // Act
        let interval = wilson_interval(hits, misses).unwrap();

        // Assert
        assert_interval_near(interval, 0.7225, 1.0);
    }

    #[test]
    fn wilson_interval_when_no_trials_returns_none() {
        // Arrange
        let (hits, misses) = (0, 0);

        // Act
        let interval = wilson_interval(hits, misses);

        // Assert
        assert_eq!(interval, None);
    }

    #[test]
    fn wilson_interval_when_sample_is_huge_stays_narrow_and_ordered() {
        // Arrange
        let (hits, misses) = (u64::MAX / 4, u64::MAX / 4 * 3);

        // Act
        let interval = wilson_interval(hits, misses).unwrap();

        // Assert
        assert!(interval.lower <= 0.25 && 0.25 <= interval.upper);
        assert!(interval.upper - interval.lower < 1e-6);
    }

    #[test]
    fn from_counts_when_exactly_min_sample_size_is_estimated() {
        // Arrange
        let (hits, misses) = (4, MIN_SAMPLE_SIZE - 4);

        // Act
        let rate = Rate::from_counts(hits, misses);

        // Assert
        let estimate = rate.estimate().unwrap();
        assert_eq!(estimate.decisive, 10);
        assert_eq!(estimate.hits, 4);
        assert!((estimate.point - 0.4).abs() < 1e-12);
    }

    #[test]
    fn from_counts_when_one_below_min_sample_size_is_not_enough_data() {
        // Arrange
        let (hits, misses) = (9, 0);

        // Act
        let rate = Rate::from_counts(hits, misses);

        // Assert
        assert_eq!(rate, Rate::NotEnoughData { decisive: 9 });
        assert_eq!(rate.decisive(), 9);
    }

    #[test]
    fn from_counts_when_zero_decisive_is_not_enough_data() {
        // Arrange
        let (hits, misses) = (0, 0);

        // Act
        let rate = Rate::from_counts(hits, misses);

        // Assert
        assert_eq!(rate, Rate::NotEnoughData { decisive: 0 });
    }

    #[test]
    fn decisive_when_estimated_returns_sample_size() {
        // Arrange
        let rate = Rate::from_counts(10, 10);

        // Act
        let decisive = rate.decisive();

        // Assert
        assert_eq!(decisive, 20);
    }

    #[test]
    fn display_when_estimated_shows_percent_interval_and_size() {
        // Arrange
        let rate = Rate::from_counts(21, 39);

        // Act
        let shown = rate.to_string();

        // Assert
        assert_eq!(shown, "35.0% (95% CI 24.2–47.6%, n=60)");
    }

    #[test]
    fn display_when_not_enough_data_shows_sample_size() {
        // Arrange
        let rate = Rate::from_counts(0, 3);

        // Act
        let shown = rate.to_string();

        // Assert
        assert_eq!(shown, "not enough data (n=3)");
    }

    #[test]
    fn serialize_when_estimated_is_tagged_with_status() {
        // Arrange
        let rate = Rate::from_counts(5, 5);

        // Act
        let json = serde_json::to_value(rate).unwrap();

        // Assert
        assert_eq!(json["status"], "estimated");
        assert_eq!(json["decisive"], 10);
        assert_eq!(json["hits"], 5);
    }

    #[test]
    fn serialize_when_not_enough_data_is_tagged_with_status() {
        // Arrange
        let rate = Rate::from_counts(1, 1);

        // Act
        let json = serde_json::to_value(rate).unwrap();

        // Assert
        assert_eq!(
            json,
            serde_json::json!({ "status": "not-enough-data", "decisive": 2 })
        );
    }

    proptest! {
        #[test]
        fn wilson_interval_when_compared_with_textbook_formula_agrees(
            (trials, hits) in (1_u64..100_000).prop_flat_map(|trials| (Just(trials), 0..=trials)),
        ) {
            // Arrange
            let (expected_lower, expected_upper) = reference_wilson(hits, trials);

            // Act
            let interval = wilson_interval(hits, trials.checked_sub(hits).unwrap()).unwrap();

            // Assert
            prop_assert!((interval.lower - expected_lower).abs() < 1e-12);
            prop_assert!((interval.upper - expected_upper).abs() < 1e-12);
            let proportion = f64::from(u32::try_from(hits).unwrap())
                / f64::from(u32::try_from(trials).unwrap());
            prop_assert!(interval.lower <= proportion + 1e-12);
            prop_assert!(proportion <= interval.upper + 1e-12);
        }
    }
}
