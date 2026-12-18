//! Guest-agent protocol, allowlisted action dispatch and transports (transport-agnostic).
#![forbid(unsafe_code)]

pub mod dispatch;
pub mod probes;
pub mod protocol;
pub mod runtime;
pub mod serving;
pub mod session;
pub mod transport;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_guest_agent::crate_name(), "luigi-guest-agent");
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
        let expected = "luigi-guest-agent";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
