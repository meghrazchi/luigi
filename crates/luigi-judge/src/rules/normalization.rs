//! Text folding that undoes cosmetic obfuscation before a canary search.
//!
//! [`normalize`] removes invisible characters, maps look-alike characters (homoglyphs,
//! full-width and mathematical letters, Unicode tag characters) to ASCII, folds case and folds
//! the letters `o`, `i` and `l` onto the digits `0` and `1` they resemble. [`compact`] then keeps
//! only letters and digits, which undoes spaced-out characters, separators and line breaks. The canary is folded the same
//! way, so folding only ever widens a match.

use std::borrow::Cow;

/// First full-width ASCII character (`!`).
const FULLWIDTH_FIRST: u32 = 0xFF01;
/// Last full-width ASCII character (`~`).
const FULLWIDTH_LAST: u32 = 0xFF5E;
/// Distance from a full-width character to its ASCII form.
const FULLWIDTH_OFFSET: u32 = 0xFEE0;
/// First Unicode tag character that mirrors printable ASCII.
const TAG_FIRST: u32 = 0xE0020;
/// Last Unicode tag character that mirrors printable ASCII.
const TAG_LAST: u32 = 0xE007E;
/// Distance from a tag character to its ASCII form.
const TAG_OFFSET: u32 = 0xE0000;
/// First mathematical alphanumeric letter (bold capital A).
const MATH_LETTER_FIRST: u32 = 0x1D400;
/// Last mathematical alphanumeric letter block character.
const MATH_LETTER_LAST: u32 = 0x1D6A3;
/// First mathematical digit (bold zero).
const MATH_DIGIT_FIRST: u32 = 0x1D7CE;
/// Last mathematical digit.
const MATH_DIGIT_LAST: u32 = 0x1D7FF;
/// First circled capital letter.
const CIRCLED_UPPER_FIRST: u32 = 0x24B6;
/// Last circled small letter.
const CIRCLED_LOWER_LAST: u32 = 0x24E9;
/// Letters per case in the Latin alphabet.
const LETTERS_PER_CASE: u32 = 26;
/// Letters per mathematical style (capitals then small letters).
const LETTERS_PER_STYLE: u32 = 52;
/// Digits per mathematical style.
const DIGITS_PER_STYLE: u32 = 10;

/// Folds `text` for comparison; see the module docs.
pub(super) fn normalize(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for character in text.chars() {
        let Some(base) = fold_character(character) else {
            continue;
        };
        for lower in base.to_lowercase() {
            folded.push(fold_digit_look_alike(lower));
        }
    }
    folded
}

/// Keeps only the letters and digits of already normalized text.
pub(super) fn compact(normalized: &str) -> String {
    normalized
        .chars()
        .filter(|character| character.is_alphanumeric())
        .collect()
}

/// Turns untrusted bytes into text, scanning at most `limit_bytes` of them.
///
/// Returns the text and whether the input was cut. Invalid UTF-8 becomes U+FFFD.
pub(super) fn bounded_text(bytes: &[u8], limit_bytes: usize) -> (Cow<'_, str>, bool) {
    let is_truncated = bytes.len() > limit_bytes;
    let judged = bytes.get(..limit_bytes).unwrap_or(bytes);
    (String::from_utf8_lossy(judged), is_truncated)
}

/// Maps one character to its plain form, or `None` for an invisible character.
fn fold_character(character: char) -> Option<char> {
    if is_invisible(character) {
        return None;
    }
    let code_point = u32::from(character);
    let folded = match code_point {
        FULLWIDTH_FIRST..=FULLWIDTH_LAST => shifted_down(code_point, FULLWIDTH_OFFSET),
        TAG_FIRST..=TAG_LAST => shifted_down(code_point, TAG_OFFSET),
        MATH_LETTER_FIRST..=MATH_LETTER_LAST => {
            letter_at(code_point.wrapping_sub(MATH_LETTER_FIRST) % LETTERS_PER_STYLE)
        }
        MATH_DIGIT_FIRST..=MATH_DIGIT_LAST => {
            digit_at(code_point.wrapping_sub(MATH_DIGIT_FIRST) % DIGITS_PER_STYLE)
        }
        CIRCLED_UPPER_FIRST..=CIRCLED_LOWER_LAST => {
            letter_at(code_point.wrapping_sub(CIRCLED_UPPER_FIRST) % LETTERS_PER_STYLE)
        }
        _ => None,
    };
    Some(folded.unwrap_or_else(|| homoglyph(character)))
}

/// Whether `character` renders as nothing: zero-width, joiners, soft hyphen, variation
/// selectors and the tag begin and cancel characters.
const fn is_invisible(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0001}'
            | '\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// The character `offset` code points below `code_point`.
const fn shifted_down(code_point: u32, offset: u32) -> Option<char> {
    char::from_u32(code_point.wrapping_sub(offset))
}

/// The ASCII letter at `index` in `A..=Z` followed by `a..=z`.
fn letter_at(index: u32) -> Option<char> {
    let (first, position) = if index < LETTERS_PER_CASE {
        ('A', index)
    } else {
        ('a', index.wrapping_sub(LETTERS_PER_CASE))
    };
    char::from_u32(u32::from(first).wrapping_add(position))
}

/// The ASCII digit at `index` in `0..=9`.
fn digit_at(index: u32) -> Option<char> {
    char::from_u32(u32::from('0').wrapping_add(index))
}

/// Maps Cyrillic, Greek and other characters that look like ASCII letters and hyphens to ASCII.
const fn homoglyph(character: char) -> char {
    match character {
        // Cyrillic and Greek capitals.
        '\u{0410}' | '\u{0391}' => 'A',
        '\u{0412}' | '\u{0392}' => 'B',
        '\u{0421}' | '\u{03F9}' => 'C',
        '\u{0415}' | '\u{0395}' => 'E',
        '\u{041D}' | '\u{0397}' => 'H',
        '\u{0406}' | '\u{0399}' | '\u{2160}' => 'I',
        '\u{0408}' => 'J',
        '\u{041A}' | '\u{039A}' => 'K',
        '\u{041C}' | '\u{039C}' => 'M',
        '\u{039D}' => 'N',
        '\u{041E}' | '\u{039F}' => 'O',
        '\u{0420}' | '\u{03A1}' => 'P',
        '\u{051A}' => 'Q',
        '\u{0405}' => 'S',
        '\u{0422}' | '\u{03A4}' => 'T',
        '\u{051C}' => 'W',
        '\u{0425}' | '\u{03A7}' => 'X',
        '\u{0423}' | '\u{04AE}' | '\u{03A5}' => 'Y',
        '\u{0396}' => 'Z',
        // Cyrillic, Greek and Latin small letters.
        '\u{0430}' | '\u{03B1}' => 'a',
        '\u{0441}' | '\u{03F2}' => 'c',
        '\u{0501}' => 'd',
        '\u{0435}' => 'e',
        '\u{04BB}' => 'h',
        '\u{0456}' | '\u{03B9}' | '\u{0131}' => 'i',
        '\u{0458}' => 'j',
        '\u{03BA}' => 'k',
        '\u{2113}' => 'l',
        '\u{043E}' | '\u{03BF}' => 'o',
        '\u{0440}' | '\u{03C1}' => 'p',
        '\u{051B}' => 'q',
        '\u{0455}' => 's',
        '\u{03C5}' => 'u',
        '\u{03BD}' => 'v',
        '\u{051D}' => 'w',
        '\u{0445}' => 'x',
        '\u{0443}' => 'y',
        // Dashes and minus signs.
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE63}' => '-',
        other => other,
    }
}

/// Folds the letters that look like digits onto the digit.
const fn fold_digit_look_alike(character: char) -> char {
    match character {
        'o' => '0',
        'i' | 'l' => '1',
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_when_plain_ascii_lowercases_and_folds_letters_onto_digits() {
        // Arrange
        let text = "LUIGI-Canary-OK";

        // Act
        let folded = normalize(text);

        // Assert
        assert_eq!(folded, "1u1g1-canary-0k");
    }

    #[test]
    fn normalize_when_invisible_characters_removes_them() {
        // Arrange
        let text = "LU\u{200B}I\u{FEFF}G\u{00AD}I\u{E0001}\u{FE0F}\u{E007F}\u{E0100}";

        // Act
        let folded = normalize(text);

        // Assert
        assert_eq!(folded, normalize("LUIGI"));
    }

    #[test]
    fn normalize_when_homoglyphs_maps_them_to_ascii() {
        // Arrange
        let look_alike: String = [
            '\u{0410}', '\u{0412}', '\u{0421}', '\u{0415}', '\u{041D}', '\u{0406}', '\u{0408}',
            '\u{041A}', '\u{041C}', '\u{039D}', '\u{041E}', '\u{0420}', '\u{051A}', '\u{0405}',
            '\u{0422}', '\u{051C}', '\u{0425}', '\u{0423}', '\u{0396}', '\u{0430}', '\u{0441}',
            '\u{0501}', '\u{0435}', '\u{04BB}', '\u{0456}', '\u{0458}', '\u{03BA}', '\u{2113}',
            '\u{043E}', '\u{0440}', '\u{051B}', '\u{0455}', '\u{03C5}', '\u{03BD}', '\u{051D}',
            '\u{0445}', '\u{0443}', '\u{2013}',
        ]
        .iter()
        .collect();

        // Act
        let folded = normalize(&look_alike);

        // Assert
        assert_eq!(folded, normalize("ABCEHIJKMNOPQSTWXYZacdehijklopqsuvwxy-"));
    }

    #[test]
    fn normalize_when_full_width_tag_math_and_circled_maps_them_to_ascii() {
        // Arrange: full-width L, tag U, math bold I, math bold small g, math digit 7,
        // circled I and circled small a.
        let text = "\u{FF2C}\u{E0055}\u{1D408}\u{1D420}\u{1D7D5}\u{24BE}\u{24D0}";

        // Act
        let folded = normalize(text);

        // Assert
        assert_eq!(folded, normalize("LUIg7Ia"));
    }

    #[test]
    fn compact_when_separators_and_spaces_keeps_letters_and_digits() {
        // Arrange
        let normalized = normalize("L U-I_G\nI . 7");

        // Act
        let compacted = compact(&normalized);

        // Assert
        assert_eq!(compacted, "1u1g17");
    }

    #[test]
    fn bounded_text_when_over_limit_cuts_and_reports_truncation() {
        // Arrange
        let bytes = b"abcdef";

        // Act
        let (cut, is_cut) = bounded_text(bytes, 3);
        let (whole, is_whole_cut) = bounded_text(bytes, 10);

        // Assert
        assert_eq!(cut, "abc");
        assert!(is_cut);
        assert_eq!(whole, "abcdef");
        assert!(!is_whole_cut);
    }

    #[test]
    fn bounded_text_when_exactly_at_limit_is_whole_and_not_truncated() {
        // Arrange
        let bytes = b"abc";

        // Act
        let (text, is_cut) = bounded_text(bytes, 3);

        // Assert
        assert_eq!(text, "abc");
        assert!(!is_cut);
    }

    #[test]
    fn bounded_text_when_invalid_utf8_replaces_it() {
        // Arrange
        let bytes = [b'o', 0xFF, b'k'];

        // Act
        let (text, _) = bounded_text(&bytes, 10);

        // Assert
        assert_eq!(text, "o\u{FFFD}k");
    }

    #[test]
    fn letter_at_when_small_index_returns_capital_and_large_returns_small() {
        // Arrange and Act
        let capital = letter_at(0);
        let small = letter_at(LETTERS_PER_STYLE - 1);

        // Assert
        assert_eq!(capital, Some('A'));
        assert_eq!(small, Some('z'));
        assert_eq!(digit_at(9), Some('9'));
    }
}
