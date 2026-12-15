//! Fixtures, builders and fake adapters (dev-dependency only).
#![forbid(unsafe_code)]

pub mod attempt_facts;
pub mod contracts;
pub mod fakes;
pub mod fixed_clock;
pub mod sequential_id_source;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_test_support::crate_name(), "luigi-test-support");
/// ```
#[must_use]
pub const fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    use super::crate_name;

    #[test]
    fn crate_name_when_called_returns_package_name() {
        // Arrange
        let expected = "luigi-test-support";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
