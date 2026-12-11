//! Markdown plan parser and scenario manifest loader and validator.
#![forbid(unsafe_code)]

pub mod catalog_loader;
pub mod controls_table;
pub mod manifest_loader;
pub mod manifest_schema;
pub mod manifest_validation;
pub mod plan_catalog;
pub mod plan_document;
pub mod plan_parser;
pub mod standards_line;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_catalog::crate_name(), "luigi-catalog");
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
        let expected = "luigi-catalog";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
