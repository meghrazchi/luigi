//! Nearest-rank percentiles for the boot benchmark (ADR-0013, ADR-0020).

use std::time::Duration;

/// Returns the nearest-rank percentile of an ascending slice, or `None` for an empty slice or a
/// percentile above 100.
///
/// The rank is `ceil(percentile / 100 * count)`, at least 1; no interpolation is done.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox_tests::percentiles::nearest_rank;
///
/// let sorted: Vec<Duration> = (1..=20).map(Duration::from_millis).collect();
/// assert_eq!(nearest_rank(&sorted, 95), Some(Duration::from_millis(19)));
/// assert_eq!(nearest_rank(&[], 95), None);
/// ```
#[must_use]
pub fn nearest_rank(sorted: &[Duration], percentile: u8) -> Option<Duration> {
    if percentile > 100 || sorted.is_empty() {
        return None;
    }
    let scaled = u64::from(percentile).checked_mul(u64::try_from(sorted.len()).ok()?)?;
    let rank = scaled.checked_add(99)?.checked_div(100)?.max(1);
    let index = usize::try_from(rank.checked_sub(1)?).ok()?;
    sorted.get(index).copied()
}

/// Summary statistics of the measured restores, with the sample size (ADR-0013).
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox_tests::percentiles::BootStats;
///
/// let stats = BootStats::from_samples(&[Duration::from_millis(30), Duration::from_millis(10)])
///     .expect("two samples");
/// assert_eq!(stats.samples, 2);
/// assert_eq!(stats.min, Duration::from_millis(10));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootStats {
    /// Number of measured samples.
    pub samples: usize,
    /// Median (nearest rank).
    pub p50: Duration,
    /// 95th percentile (nearest rank).
    pub p95: Duration,
    /// Slowest sample.
    pub max: Duration,
    /// Fastest sample.
    pub min: Duration,
}

impl BootStats {
    /// Builds the statistics from unsorted samples; `None` when there are none.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox_tests::percentiles::BootStats;
    ///
    /// assert!(BootStats::from_samples(&[]).is_none());
    /// ```
    #[must_use]
    pub fn from_samples(samples: &[Duration]) -> Option<Self> {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        Some(Self {
            samples: sorted.len(),
            p50: nearest_rank(&sorted, 50)?,
            p95: nearest_rank(&sorted, 95)?,
            max: sorted.last().copied()?,
            min: sorted.first().copied()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn millis(values: &[u64]) -> Vec<Duration> {
        values.iter().copied().map(Duration::from_millis).collect()
    }

    #[test]
    fn nearest_rank_for_known_vector_returns_textbook_values() {
        let sorted = millis(&[15, 20, 35, 40, 50]);
        assert_eq!(nearest_rank(&sorted, 30), Some(Duration::from_millis(20)));
        assert_eq!(nearest_rank(&sorted, 40), Some(Duration::from_millis(20)));
        assert_eq!(nearest_rank(&sorted, 50), Some(Duration::from_millis(35)));
        assert_eq!(nearest_rank(&sorted, 100), Some(Duration::from_millis(50)));
    }

    #[test]
    fn nearest_rank_for_zero_percentile_returns_the_minimum() {
        assert_eq!(
            nearest_rank(&millis(&[7, 9]), 0),
            Some(Duration::from_millis(7))
        );
    }

    #[test]
    fn nearest_rank_for_empty_input_or_percentile_above_100_returns_none() {
        assert_eq!(nearest_rank(&[], 50), None);
        assert_eq!(nearest_rank(&millis(&[1]), 101), None);
    }

    #[test]
    fn from_samples_for_single_sample_reports_it_everywhere() {
        let stats = BootStats::from_samples(&millis(&[42])).unwrap();
        let expected = Duration::from_millis(42);
        assert_eq!(stats.samples, 1);
        assert_eq!(
            (stats.p50, stats.p95, stats.min, stats.max),
            (expected, expected, expected, expected)
        );
    }

    #[test]
    fn from_samples_for_empty_input_returns_none() {
        assert_eq!(BootStats::from_samples(&[]), None);
    }

    #[test]
    fn from_samples_for_100_shuffled_samples_uses_ranks_50_and_95() {
        let mut values: Vec<u64> = (1..=100).collect();
        values.reverse();
        let stats = BootStats::from_samples(&millis(&values)).unwrap();
        assert_eq!(stats.samples, 100);
        assert_eq!(stats.p50, Duration::from_millis(50));
        assert_eq!(stats.p95, Duration::from_millis(95));
        assert_eq!(stats.min, Duration::from_millis(1));
        assert_eq!(stats.max, Duration::from_millis(100));
    }

    #[test]
    fn from_samples_for_50_samples_p95_is_the_48th_value() {
        let values: Vec<u64> = (1..=50).collect();
        let stats = BootStats::from_samples(&millis(&values)).unwrap();
        assert_eq!(stats.p95, Duration::from_millis(48));
    }
}
