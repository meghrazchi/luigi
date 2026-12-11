//! `RepositoryPort`, `PostgreSQL` adapter, migrations and the per-attempt event log.
#![forbid(unsafe_code)]

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_store::crate_name(), "luigi-store");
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
        let expected = "luigi-store";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
