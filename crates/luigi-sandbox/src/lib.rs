//! Sandbox adapters (Firecracker with jailer and vsock, and rootless gVisor, on Linux), the
//! backend-neutral guest session, guest image pins, host configuration, host preflight checks
//! (ADR-0054, ADR-0070) and the Lima VM that runs sandboxes on macOS (ADR-0080).
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod firecracker;
#[cfg(unix)]
pub mod guest_session;
#[cfg(target_os = "linux")]
pub mod gvisor;
pub mod host;
pub mod images;
pub mod lima;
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
