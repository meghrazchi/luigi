//! Sandbox adapters (Firecracker, gVisor and live in Phase 2b) and host preflight checks.
#![forbid(unsafe_code)]

pub mod preflight;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_sandbox::crate_name(), "luigi-sandbox");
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
        let expected = "luigi-sandbox";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
