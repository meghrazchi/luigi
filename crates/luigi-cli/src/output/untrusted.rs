//! Showing untrusted text in a terminal (ADR-0029).
//!
//! Text from a target, and anything stored that a person or a target could have written, is
//! data. Before it reaches a terminal, every character that could act on the terminal is
//! replaced by a visible escape:
//!
//! - control characters, C0 and C1, including ESC (`\u{1b}`), so ANSI and other terminal
//!   control sequences are printed as text and never run;
//! - bidirectional and invisible formatting characters (`U+200B`–`U+200F`, `U+202A`–`U+202E`,
//!   `U+2060`–`U+2069`, `U+FEFF`), so text cannot hide or reorder what is shown;
//! - the replacement character `U+FFFD`, which the engine stores in place of NUL, so a reader
//!   sees where a NUL was.
//!
//! Line breaks split the text into lines, and lines longer than [`WRAP_WIDTH`] characters are
//! wrapped, never cut: nothing is lost.

/// The most characters of untrusted text on one printed line, counted before escaping.
pub const WRAP_WIDTH: usize = 160;

/// Whether a character is shown as an escape instead of itself.
const fn needs_escape(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{FFFD}'
        )
}

/// Escapes one character, or keeps it.
fn push_escaped(text: &mut String, character: char) {
    if needs_escape(character) {
        text.extend(character.escape_unicode());
    } else {
        text.push(character);
    }
}

/// `text` on one line, with every line break and dangerous character escaped. For short
/// untrusted values such as names.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::untrusted::escape_inline;
///
/// assert_eq!(escape_inline("ok\u{1b}[31m\nred"), "ok\\u{1b}[31m\\u{a}red");
/// ```
#[must_use]
pub fn escape_inline(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        push_escaped(&mut escaped, character);
    }
    escaped
}

/// `text` as printable lines: split at line breaks, escaped, and wrapped at [`WRAP_WIDTH`]
/// characters. An empty text gives one empty line.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::untrusted::escaped_lines;
///
/// assert_eq!(escaped_lines("one\r\ntwo\u{7}"), ["one\\u{d}", "two\\u{7}"]);
/// ```
#[must_use]
pub fn escaped_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for raw_line in text.split('\n') {
        let mut current = String::new();
        let mut width = 0_usize;
        for character in raw_line.chars() {
            if width == WRAP_WIDTH {
                lines.push(std::mem::take(&mut current));
                width = 0;
            }
            push_escaped(&mut current, character);
            width = width.saturating_add(1);
        }
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_inline_when_text_holds_terminal_sequences_shows_them_as_text() {
        // Arrange
        let hostile =
            "\u{1b}]0;owned\u{7}\u{1b}[2J\u{9b}31m\0\u{FFFD}\u{202E}txt\u{200B}\u{FEFF}\t";

        // Act
        let escaped = escape_inline(hostile);

        // Assert
        assert_eq!(
            escaped,
            "\\u{1b}]0;owned\\u{7}\\u{1b}[2J\\u{9b}31m\\u{0}\\u{fffd}\\u{202e}txt\\u{200b}\\u{feff}\\u{9}"
        );
        assert!(!escaped.chars().any(needs_escape));
    }

    #[test]
    fn escape_inline_when_text_is_plain_keeps_it() {
        // Act and assert
        assert_eq!(escape_inline("Grüße — ✓ <b>"), "Grüße — ✓ <b>");
    }

    #[test]
    fn escaped_lines_when_a_line_is_very_long_wraps_it_without_losing_characters() {
        // Arrange
        let long = "x".repeat(WRAP_WIDTH * 2 + 5);

        // Act
        let lines = escaped_lines(&long);

        // Assert
        assert_eq!(
            lines.iter().map(String::len).collect::<Vec<_>>(),
            [WRAP_WIDTH, WRAP_WIDTH, 5]
        );
    }

    #[test]
    fn escaped_lines_when_text_is_empty_or_ends_with_a_break_keeps_the_empty_lines() {
        // Act and assert
        assert_eq!(escaped_lines(""), [""]);
        assert_eq!(escaped_lines("a\n"), ["a", ""]);
        assert_eq!(
            escaped_lines(&"y".repeat(WRAP_WIDTH)),
            ["y".repeat(WRAP_WIDTH)]
        );
    }
}
