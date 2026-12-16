//! Splitting of the `Standards` header value of a plan into entries.

/// Separator that divides groups of standards entries.
const GROUP_SEPARATOR: &str = " \u{b7} ";

/// Separator that divides single standards entries.
const ENTRY_SEPARATOR: &str = " / ";

/// Splits the value of a plan's `Standards` line into trimmed, non-empty entries.
///
/// The value is split on `" · "` and then each part on `" / "`, both with the
/// surrounding spaces, so `C/C++` stays intact.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::standards_line::split_standards_value;
///
/// let entries = split_standards_value("CWE-79 / CAPEC-63 \u{b7} OWASP A03");
/// assert_eq!(entries, ["CWE-79", "CAPEC-63", "OWASP A03"]);
/// assert_eq!(split_standards_value("C/C++ rules"), ["C/C++ rules"]);
/// ```
#[must_use]
pub fn split_standards_value(value: &str) -> Vec<String> {
    value
        .split(GROUP_SEPARATOR)
        .flat_map(|group| group.split(ENTRY_SEPARATOR))
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::split_standards_value;

    #[test]
    fn split_standards_value_with_slash_separator_returns_each_entry() {
        // Arrange
        let value = "CWE-79 / CAPEC-63 / ATT&CK T1059";

        // Act
        let entries = split_standards_value(value);

        // Assert
        assert_eq!(entries, ["CWE-79", "CAPEC-63", "ATT&CK T1059"]);
    }

    #[test]
    fn split_standards_value_with_dot_separator_returns_each_entry() {
        // Arrange
        let value = "CWE-79 \u{b7} CAPEC-63";

        // Act
        let entries = split_standards_value(value);

        // Assert
        assert_eq!(entries, ["CWE-79", "CAPEC-63"]);
    }

    #[test]
    fn split_standards_value_with_both_separators_returns_all_entries() {
        // Arrange
        let value = "CWE-1 / CWE-2 \u{b7} OWASP A01";

        // Act
        let entries = split_standards_value(value);

        // Assert
        assert_eq!(entries, ["CWE-1", "CWE-2", "OWASP A01"]);
    }

    #[test]
    fn split_standards_value_without_separator_returns_single_entry() {
        // Arrange
        let value = "MITRE ATT&CK T1203";

        // Act
        let entries = split_standards_value(value);

        // Assert
        assert_eq!(entries, ["MITRE ATT&CK T1203"]);
    }

    #[test]
    fn split_standards_value_with_c_slash_cpp_keeps_entry_intact() {
        // Arrange
        let value = "C/C++ secure coding / CWE-787";

        // Act
        let entries = split_standards_value(value);

        // Assert
        assert_eq!(entries, ["C/C++ secure coding", "CWE-787"]);
    }

    #[test]
    fn split_standards_value_with_empty_entries_drops_them() {
        // Arrange
        let value = "  /  / CWE-1 /   ";

        // Act
        let entries = split_standards_value(value);

        // Assert
        assert_eq!(entries, ["CWE-1"]);
    }

    #[test]
    fn split_standards_value_with_empty_input_returns_nothing() {
        // Arrange
        let value = "";

        // Act
        let entries = split_standards_value(value);

        // Assert
        assert_eq!(entries, Vec::<String>::new());
    }

    proptest! {
        #[test]
        fn split_standards_value_with_arbitrary_text_never_panics_and_trims(value in ".*") {
            // Arrange
            let text = value;

            // Act
            let entries = split_standards_value(&text);

            // Assert
            prop_assert!(entries.iter().all(|entry| !entry.is_empty() && entry.trim() == entry));
        }
    }
}
