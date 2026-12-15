//! Lossless-as-possible conversions from counts to `f64` without `as` casts.

/// Converts a count to the nearest `f64`. Exact up to 2^53.
pub(super) fn count_to_f64(count: impl Into<u128>) -> f64 {
    count
        .into()
        .to_be_bytes()
        .iter()
        .fold(0.0, |total, byte| total.mul_add(256.0, f64::from(*byte)))
}

/// Converts a `usize` length to `u64`, saturating on platforms where it does not fit.
pub(super) fn length_to_u64(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{count_to_f64, length_to_u64};

    #[test]
    fn count_to_f64_when_given_exact_values_returns_them() {
        // Arrange
        let cases: [(u128, f64); 4] = [
            (0, 0.0),
            (1, 1.0),
            (9_007_199_254_740_992, 9_007_199_254_740_992.0),
            (u128::from(u64::MAX), 18_446_744_073_709_551_615.0),
        ];

        for (count, expected) in cases {
            // Act
            let converted = count_to_f64(count);

            // Assert
            assert!((converted - expected).abs() <= expected * f64::EPSILON);
        }
    }

    #[test]
    fn length_to_u64_when_given_length_returns_same_value() {
        // Arrange
        let length = 42_usize;

        // Act
        let converted = length_to_u64(length);

        // Assert
        assert_eq!(converted, 42);
    }
}
