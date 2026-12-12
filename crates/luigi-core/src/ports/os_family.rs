//! The operating-system family of an execution target (ADR-0005, ADR-0028).

use std::fmt;

use serde::{Deserialize, Serialize};

/// The operating-system family a target runs.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::os_family::OsFamily;
///
/// assert_eq!(OsFamily::Linux.to_string(), "linux");
/// assert!(OsFamily::Linux.is_supported_in_mvp());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OsFamily {
    /// A Linux guest.
    Linux,
    /// A Windows guest (deferred, ADR-0028).
    Windows,
}

impl OsFamily {
    /// Returns whether the MVP supports this family; only Linux does (ADR-0028).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::os_family::OsFamily;
    ///
    /// assert!(!OsFamily::Windows.is_supported_in_mvp());
    /// ```
    #[must_use]
    pub const fn is_supported_in_mvp(self) -> bool {
        matches!(self, Self::Linux)
    }
}

impl fmt::Display for OsFamily {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::OsFamily;

    #[test]
    fn is_supported_in_mvp_when_family_given_only_linux_is_supported() {
        // Arrange
        let linux = OsFamily::Linux;
        let windows = OsFamily::Windows;

        // Act
        let results = (linux.is_supported_in_mvp(), windows.is_supported_in_mvp());

        // Assert
        assert_eq!(results, (true, false));
    }

    #[test]
    fn display_when_family_given_returns_lowercase_name() {
        // Arrange
        let families = [OsFamily::Linux, OsFamily::Windows];

        // Act
        let names = families.map(|family| family.to_string());

        // Assert
        assert_eq!(names, ["linux", "windows"]);
    }

    #[test]
    fn serde_when_round_tripped_keeps_kebab_case_value() {
        // Arrange
        let family = OsFamily::Windows;

        // Act
        let json = serde_json::to_string(&family).unwrap();
        let back: OsFamily = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(json, "\"windows\"");
        assert_eq!(back, family);
    }
}
