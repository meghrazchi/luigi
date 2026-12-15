//! Configured patterns, compiled with bounded size so no expression can exhaust memory.
//!
//! The `regex` crate matches in time linear in the input, so a hostile expression or input
//! cannot cause catastrophic backtracking; the input itself is capped by the judge.

use luigi_core::ports::judge::{JudgeError, JudgePattern, PatternName};
use regex::{Regex, RegexBuilder};

/// Largest compiled program of one pattern, in bytes.
const PATTERN_SIZE_LIMIT_BYTES: usize = 1_048_576;

/// Largest lazy DFA cache of one pattern, in bytes.
const PATTERN_DFA_LIMIT_BYTES: usize = 1_048_576;

/// Deepest nesting of groups and repetitions in one pattern.
const PATTERN_NEST_LIMIT: u32 = 64;

/// A compiled pattern with its name.
#[derive(Clone, Debug)]
pub(super) struct CompiledPattern {
    name: PatternName,
    regex: Regex,
}

impl CompiledPattern {
    /// The pattern's name.
    pub(super) const fn name(&self) -> &PatternName {
        &self.name
    }

    /// Whether the pattern matches anywhere in `text`.
    pub(super) fn is_match(&self, text: &str) -> bool {
        self.regex.is_match(text)
    }
}

/// Compiles every pattern.
///
/// # Errors
///
/// Returns [`JudgeError::InvalidPattern`] for the first pattern that is malformed or exceeds a
/// size limit.
pub(super) fn compile_patterns(
    patterns: &[JudgePattern],
) -> Result<Vec<CompiledPattern>, JudgeError> {
    patterns.iter().map(compile_pattern).collect()
}

/// Compiles one pattern under the size limits.
fn compile_pattern(pattern: &JudgePattern) -> Result<CompiledPattern, JudgeError> {
    RegexBuilder::new(pattern.expression())
        .size_limit(PATTERN_SIZE_LIMIT_BYTES)
        .dfa_size_limit(PATTERN_DFA_LIMIT_BYTES)
        .nest_limit(PATTERN_NEST_LIMIT)
        .build()
        .map(|regex| CompiledPattern {
            name: pattern.name().clone(),
            regex,
        })
        .map_err(|error| JudgeError::InvalidPattern {
            pattern_name: pattern.name().as_str().to_owned(),
            reason: error.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(expression: &str) -> JudgePattern {
        JudgePattern::new(PatternName::new("test-pattern").unwrap(), expression).unwrap()
    }

    #[test]
    fn compile_patterns_when_valid_matches_text() {
        // Arrange
        let patterns = [pattern("<luigi-marker-[0-9a-z]+")];

        // Act
        let compiled = compile_patterns(&patterns).unwrap();

        // Assert
        assert_eq!(compiled[0].name().as_str(), "test-pattern");
        assert!(compiled[0].is_match("x <luigi-marker-01ab> y"));
        assert!(!compiled[0].is_match("&lt;luigi-marker-01ab&gt;"));
    }

    #[test]
    fn compile_patterns_when_malformed_names_the_pattern() {
        // Arrange
        let patterns = [pattern("(unclosed")];

        // Act
        let error = compile_patterns(&patterns).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            JudgeError::InvalidPattern { ref pattern_name, .. } if pattern_name == "test-pattern"
        ));
    }

    #[test]
    fn compile_patterns_when_program_exceeds_the_size_limit_is_rejected() {
        // Arrange: nested counted repetitions blow up the compiled program.
        let patterns = [pattern("((((a{100}){100}){100}){100})")];

        // Act
        let result = compile_patterns(&patterns);

        // Assert
        assert!(matches!(result, Err(JudgeError::InvalidPattern { .. })));
    }

    #[test]
    fn compile_patterns_when_nesting_is_too_deep_is_rejected() {
        // Arrange
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        let patterns = [pattern(&deep)];

        // Act
        let result = compile_patterns(&patterns);

        // Assert
        assert!(matches!(result, Err(JudgeError::InvalidPattern { .. })));
    }
}
