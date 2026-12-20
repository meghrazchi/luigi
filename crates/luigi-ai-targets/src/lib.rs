//! Deterministic mock LLM, fixture apps with defense switches and target lifecycle for sandbox AI tests.
#![forbid(unsafe_code)]

pub mod canary;
pub mod chat;
pub mod fixture_runtime;
pub mod fixtures;
pub mod guest;
pub mod lifecycle;
pub mod loopback_target;
pub mod mock_llm;
pub mod net;

#[cfg(test)]
mod test_harness;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_ai_targets::crate_name(), "luigi-ai-targets");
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
        let expected = "luigi-ai-targets";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
