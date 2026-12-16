//! Domain types, policies and orchestrator logic (no I/O, no async runtime).
#![forbid(unsafe_code)]

pub mod execution;
pub mod live;
pub mod plans;
pub mod ports;
pub mod primitives;
pub mod results;
pub mod scenarios;
pub mod stats;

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
