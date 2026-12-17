//! Two-sided Fisher's exact test for a 2×2 table and the Benjamini–Hochberg adjustment
//! (ADR-0013, ADR-0057 d).

use std::f64::consts::TAU;

use schemars::JsonSchema;
use serde::Serialize;

use super::numeric::{count_to_f64, length_to_u64};

/// Tables whose probability is within this relative distance of the observed one count as "as
/// extreme" in the two-sided p-value, so rounding never drops a tied table.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fisher::RELATIVE_TOLERANCE;
///
/// assert!(RELATIVE_TOLERANCE < 1e-6);
/// ```
pub const RELATIVE_TOLERANCE: f64 = 1e-7;

/// The false discovery rate `q` at which run comparisons call a change significant.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fisher::FALSE_DISCOVERY_RATE;
///
/// assert!((FALSE_DISCOVERY_RATE - 0.05).abs() < f64::EPSILON);
/// ```
pub const FALSE_DISCOVERY_RATE: f64 = 0.05;

/// Up to this `n`, `ln n!` is taken from the exact factorial.
const EXACT_FACTORIAL_LIMIT: u128 = 20;

/// A 2×2 table of decisive outcomes for two groups, such as one technique in two runs.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fisher::ContingencyTable;
///
/// let table = ContingencyTable { first_failed: 3, first_held: 1, second_failed: 1, second_held: 3 };
/// assert_eq!(table.first_failed + table.second_held, 6);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ContingencyTable {
    /// Failed attempts of the first group.
    pub first_failed: u64,
    /// Held attempts of the first group.
    pub first_held: u64,
    /// Failed attempts of the second group.
    pub second_failed: u64,
    /// Held attempts of the second group.
    pub second_held: u64,
}

/// `ln n!`, exact for `n ≤ 20` and from Stirling's series beyond, accurate to about 1e-15
/// relative for every `n`.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fisher::log_factorial;
///
/// assert!((log_factorial(5) - 120_f64.ln()).abs() < 1e-12);
/// assert!((log_factorial(1_000_000) - 12_815_518.384_658_169).abs() < 1e-6);
/// ```
#[must_use]
pub fn log_factorial(number: u128) -> f64 {
    if number <= EXACT_FACTORIAL_LIMIT {
        count_to_f64((1..=number).product::<u128>()).ln()
    } else {
        let size = count_to_f64(number);
        let inverse = size.recip();
        let inverse_squared = inverse * inverse;
        let series = inverse
            * inverse_squared.mul_add(
                -inverse_squared.mul_add(
                    -inverse_squared.mul_add(-1.0 / 1680.0, 1.0 / 1260.0),
                    1.0 / 360.0,
                ),
                1.0 / 12.0,
            );
        0.5_f64.mul_add((TAU * size).ln(), size.mul_add(size.ln(), -size)) + series
    }
}

/// The two-sided p-value of Fisher's exact test: the total probability, with the margins fixed,
/// of every table at most as likely as the observed one (within [`RELATIVE_TOLERANCE`]).
///
/// Probabilities are exact hypergeometric terms computed in log space. In `f64` their relative
/// error is about `n · ln n · 1e-16` (about 2e-9 at n = 1,000,000), well inside the tie tolerance
/// up to n of about 10 million. The work is linear in the number of tables with the observed
/// margins.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fisher::{ContingencyTable, fisher_exact_two_sided};
///
/// // Fisher's tea-tasting experiment.
/// let table = ContingencyTable { first_failed: 3, first_held: 1, second_failed: 1, second_held: 3 };
/// assert!((fisher_exact_two_sided(&table) - 0.485_714_285_7).abs() < 1e-9);
/// ```
#[must_use]
pub fn fisher_exact_two_sided(table: &ContingencyTable) -> f64 {
    let first_total = u128::from(table.first_failed).saturating_add(u128::from(table.first_held));
    let second_total =
        u128::from(table.second_failed).saturating_add(u128::from(table.second_held));
    let failed_total =
        u128::from(table.first_failed).saturating_add(u128::from(table.second_failed));
    let held_total = u128::from(table.first_held).saturating_add(u128::from(table.second_held));
    let grand_total = first_total.saturating_add(second_total);

    let constant = log_factorial(first_total)
        + log_factorial(second_total)
        + log_factorial(failed_total)
        + log_factorial(held_total)
        - log_factorial(grand_total);
    let log_probability = |first_failed: u128| {
        constant
            - log_factorial(first_failed)
            - log_factorial(first_total.saturating_sub(first_failed))
            - log_factorial(failed_total.saturating_sub(first_failed))
            - log_factorial(
                second_total
                    .saturating_add(first_failed)
                    .saturating_sub(failed_total),
            )
    };

    let threshold = log_probability(u128::from(table.first_failed)) + RELATIVE_TOLERANCE.ln_1p();
    let lowest = failed_total.saturating_sub(second_total);
    let highest = first_total.min(failed_total);
    let total: f64 = (lowest..=highest)
        .map(log_probability)
        .filter(|log_value| *log_value <= threshold)
        .map(f64::exp)
        .sum();
    total.min(1.0)
}

/// Benjamini–Hochberg adjusted p-values, in the input order.
///
/// They are monotone in the raw p-values, never below the raw value and capped at 1. A change
/// is significant when its adjusted value is below [`FALSE_DISCOVERY_RATE`].
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fisher::benjamini_hochberg;
///
/// let adjusted = benjamini_hochberg(&[0.01, 0.04, 0.03]);
/// assert!((adjusted[0] - 0.03).abs() < 1e-12);
/// assert!((adjusted[1] - 0.04).abs() < 1e-12);
/// assert!((adjusted[2] - 0.04).abs() < 1e-12);
/// ```
#[must_use]
pub fn benjamini_hochberg(p_values: &[f64]) -> Vec<f64> {
    let mut ranked: Vec<(usize, f64)> = p_values.iter().copied().enumerate().collect();
    ranked.sort_by(|left, right| left.1.total_cmp(&right.1));
    let total = count_to_f64(length_to_u64(p_values.len()));
    let mut running_minimum = 1.0_f64;
    let mut adjusted: Vec<(usize, f64)> = Vec::with_capacity(ranked.len());
    for (position, (original_index, raw)) in ranked.iter().enumerate().rev() {
        let rank = count_to_f64(length_to_u64(position).saturating_add(1));
        running_minimum = running_minimum.min(raw * total / rank);
        adjusted.push((*original_index, running_minimum));
    }
    adjusted.sort_unstable_by_key(|(original_index, _)| *original_index);
    adjusted.into_iter().map(|(_, value)| value).collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ContingencyTable, benjamini_hochberg, fisher_exact_two_sided, log_factorial};
    use crate::stats::numeric::count_to_f64;

    /// `n choose k` with exact integers (fits `u128` for `n ≤ 60`).
    fn binomial(total: u128, chosen: u128) -> u128 {
        (0..chosen).fold(1, |product, step| {
            product
                .checked_mul(total.checked_sub(step).unwrap())
                .unwrap()
                .checked_div(step.checked_add(1).unwrap())
                .unwrap()
        })
    }

    /// Fisher's two-sided test from exact rational hypergeometric probabilities: every term
    /// shares the denominator `C(n, failed_total)`, so only numerators are compared and summed.
    fn reference_fisher(table: &ContingencyTable) -> f64 {
        let first_total = u128::from(table.first_failed.checked_add(table.first_held).unwrap());
        let second_total = u128::from(table.second_failed.checked_add(table.second_held).unwrap());
        let failed_total = u128::from(table.first_failed.checked_add(table.second_failed).unwrap());
        let numerator = |first_failed: u128| {
            binomial(first_total, first_failed)
                .checked_mul(binomial(
                    second_total,
                    failed_total.checked_sub(first_failed).unwrap(),
                ))
                .unwrap()
        };
        let observed = numerator(u128::from(table.first_failed));
        let lowest = failed_total.saturating_sub(second_total);
        let highest = first_total.min(failed_total);
        let as_extreme: u128 = (lowest..=highest)
            .map(numerator)
            .filter(|candidate| {
                candidate.checked_mul(10_000_000).unwrap()
                    <= observed.checked_mul(10_000_001).unwrap()
            })
            .sum();
        let grand_total = first_total.checked_add(second_total).unwrap();
        count_to_f64(as_extreme) / count_to_f64(binomial(grand_total, failed_total))
    }

    fn table(
        first_failed: u64,
        first_held: u64,
        second_failed: u64,
        second_held: u64,
    ) -> ContingencyTable {
        ContingencyTable {
            first_failed,
            first_held,
            second_failed,
            second_held,
        }
    }

    #[test]
    fn fisher_exact_two_sided_when_tea_tasting_returns_published_value() {
        // Arrange
        let tea = table(3, 1, 1, 3);

        // Act
        let p_value = fisher_exact_two_sided(&tea);

        // Assert
        assert!((p_value - 0.485_714_285_7).abs() < 1e-9);
    }

    #[test]
    fn fisher_exact_two_sided_when_table_is_empty_returns_one() {
        // Arrange
        let empty = table(0, 0, 0, 0);

        // Act
        let p_value = fisher_exact_two_sided(&empty);

        // Assert
        assert!((p_value - 1.0).abs() < 1e-12);
    }

    #[test]
    fn fisher_exact_two_sided_when_one_side_is_empty_returns_one() {
        // Arrange
        let one_sided = table(7, 3, 0, 0);

        // Act
        let p_value = fisher_exact_two_sided(&one_sided);

        // Assert
        assert!((p_value - 1.0).abs() < 1e-12);
    }

    #[test]
    fn fisher_exact_two_sided_when_perfectly_separated_matches_known_value() {
        // Arrange: 10/10 against 0/10 has p = 2 / C(20, 10).
        let separated = table(10, 0, 0, 10);

        // Act
        let p_value = fisher_exact_two_sided(&separated);

        // Assert
        let expected = 2.0 / 184_756.0;
        assert!((p_value - expected).abs() < expected * 1e-9);
    }

    #[test]
    fn fisher_exact_two_sided_when_n_is_a_million_matches_closed_form() {
        // Arrange: with one failure in total, every table has probability row / n, so the
        // two-sided p-value of the first group failing is 1 when the groups are equal.
        let huge = table(1, 499_999, 0, 500_000);

        // Act
        let p_value = fisher_exact_two_sided(&huge);

        // Assert
        assert!((p_value - 1.0).abs() < 1e-8, "{p_value}");
    }

    #[test]
    fn fisher_exact_two_sided_when_n_is_a_million_and_unbalanced_matches_closed_form() {
        // Arrange: one failure in total, groups of 250,000 and 750,000. The observed table
        // (first failed) has probability 1/4, the other 3/4, so p = 1/4.
        let huge = table(1, 249_999, 0, 750_000);

        // Act
        let p_value = fisher_exact_two_sided(&huge);

        // Assert
        assert!((p_value - 0.25).abs() < 1e-8, "{p_value}");
    }

    #[test]
    fn log_factorial_when_crossing_exact_limit_steps_by_log_n() {
        // Arrange
        let numbers: [u128; 4] = [21, 22, 1_000, 1_000_000];

        for number in numbers {
            // Act
            let step = log_factorial(number) - log_factorial(number.checked_sub(1).unwrap());

            // Assert
            assert!((step - count_to_f64(number).ln()).abs() < 1e-8, "{number}");
        }
    }

    #[test]
    fn log_factorial_when_just_past_exact_limit_matches_the_exact_factorial() {
        // Arrange: 21! to 25! fit in u128, so their logarithms are known to about 1e-16.
        let numbers: [u128; 5] = [21, 22, 23, 24, 25];

        for number in numbers {
            let exact = count_to_f64((1..=number).product::<u128>()).ln();

            // Act
            let value = log_factorial(number);

            // Assert: every Stirling term down to 1/(1680 n^7) matters at this precision.
            assert!(
                (value - exact).abs() < 1e-13,
                "{number}: {value} vs {exact}"
            );
        }
    }

    #[test]
    fn log_factorial_when_zero_or_one_returns_zero() {
        // Arrange
        let numbers: [u128; 2] = [0, 1];

        for number in numbers {
            // Act
            let value = log_factorial(number);

            // Assert
            assert!(value.abs() < 1e-15);
        }
    }

    #[test]
    fn log_factorial_when_large_matches_summed_logarithms() {
        // Arrange
        let summed: f64 = (1..=5_000_u32).map(|factor| f64::from(factor).ln()).sum();

        // Act
        let value = log_factorial(5_000);

        // Assert
        assert!((value - summed).abs() < summed * 1e-13);
    }

    #[test]
    fn benjamini_hochberg_when_empty_returns_empty() {
        // Arrange
        let p_values: [f64; 0] = [];

        // Act
        let adjusted = benjamini_hochberg(&p_values);

        // Assert
        assert_eq!(adjusted, Vec::<f64>::new());
    }

    #[test]
    fn benjamini_hochberg_when_large_values_caps_at_one() {
        // Arrange
        let p_values = [0.9, 0.8, 0.95];

        // Act
        let adjusted = benjamini_hochberg(&p_values);

        // Assert
        assert!(adjusted.iter().all(|value| (*value - 0.95).abs() < 1e-12));
    }

    #[test]
    fn benjamini_hochberg_when_textbook_example_matches_published_values() {
        // Arrange: p = 0.01, 0.02, 0.03, 0.04, 0.05 → every adjusted value is 0.05.
        let p_values = [0.05, 0.01, 0.03, 0.02, 0.04];

        // Act
        let adjusted = benjamini_hochberg(&p_values);

        // Assert
        assert!(adjusted.iter().all(|value| (*value - 0.05).abs() < 1e-12));
    }

    proptest! {
        #[test]
        fn fisher_exact_two_sided_when_compared_with_exact_rationals_agrees(
            first_failed in 0_u64..=15,
            first_held in 0_u64..=15,
            second_failed in 0_u64..=15,
            second_held in 0_u64..=15,
        ) {
            // Arrange
            let observed = table(first_failed, first_held, second_failed, second_held);
            let expected = reference_fisher(&observed);

            // Act
            let p_value = fisher_exact_two_sided(&observed);

            // Assert
            prop_assert!((p_value - expected).abs() < 1e-9, "{p_value} vs {expected}");
        }

        #[test]
        fn benjamini_hochberg_when_given_p_values_is_monotone_bounded_and_ordered(
            p_values in proptest::collection::vec(0.0_f64..=1.0, 0..40),
        ) {
            // Arrange
            let count = p_values.len();

            // Act
            let adjusted = benjamini_hochberg(&p_values);

            // Assert
            prop_assert_eq!(adjusted.len(), count);
            for (raw, value) in p_values.iter().zip(&adjusted) {
                prop_assert!(*value >= *raw - 1e-15);
                prop_assert!(*value <= 1.0);
            }
            for left in 0..count {
                for right in 0..count {
                    if p_values[left] <= p_values[right] {
                        prop_assert!(adjusted[left] <= adjusted[right] + 1e-15);
                    }
                }
            }
        }
    }
}
