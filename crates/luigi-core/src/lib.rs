//! Domain types, policies and orchestrator logic (no I/O, no async runtime).
#![forbid(unsafe_code)]

pub mod actions;
pub mod ai_probe;
pub mod attempt;
pub mod attempt_coordinates;
pub mod attempt_matrix;
pub mod content_hash;
pub mod evidence;
pub mod execution_mode;
pub mod finding;
pub mod ids;
pub mod outcome;
pub mod plan;
pub mod run;
pub mod safety;
pub mod scenario;
pub mod severity;
pub mod shuffle;
pub mod standards;
pub mod time;
pub mod verdict;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_core::crate_name(), "luigi-core");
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
        let expected = "luigi-core";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
