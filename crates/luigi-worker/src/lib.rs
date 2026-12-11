//! Sandbox worker library for KVM hosts (mTLS to the server).
#![forbid(unsafe_code)]

/// Runs the binary logic and returns the process exit code (0 means success).
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_worker::execute(), 0);
/// ```
#[must_use]
pub const fn execute() -> u8 {
    0
}

#[cfg(test)]
mod tests {
    use super::execute;

    #[test]
    fn execute_when_called_returns_success_code() {
        // Arrange
        let expected = 0;

        // Act
        let actual = execute();

        // Assert
        assert_eq!(actual, expected);
    }
}
