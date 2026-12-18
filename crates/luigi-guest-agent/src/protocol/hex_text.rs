//! Lowercase hex text for opaque bytes: evidence and model bodies in frames, and the request
//! body of `serve_model_completion` (ADR-0068 d).
//!
//! Hex keeps any bytes inside a JSON string at exactly twice their length, so a size cap on the
//! bytes is a size cap on the text.

/// Writes `bytes` as lowercase hex text.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::hex_text::encode_hex;
///
/// assert_eq!(encode_hex(&[0x00, 0xab, 0x7f]), "00ab7f");
/// ```
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [hex_digit(byte >> 4), hex_digit(byte & 0x0f)])
        .collect()
}

/// Reads hex text back into bytes, or `None` when it is not even-length hex. Upper and lower
/// case digits are both accepted.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::hex_text::decode_hex;
///
/// assert_eq!(decode_hex("00AB7f"), Some(vec![0x00, 0xab, 0x7f]));
/// assert_eq!(decode_hex("abc"), None);
/// assert_eq!(decode_hex("zz"), None);
/// ```
#[must_use]
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let valid = text.len().is_multiple_of(2) && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !valid {
        return None;
    }
    Some(
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .filter_map(|pair| {
                std::str::from_utf8(pair.as_slice())
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
            })
            .collect(),
    )
}

fn hex_digit(value: u8) -> char {
    char::from_digit(u32::from(value), 16).unwrap_or('0')
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn decode_hex_of_empty_text_is_empty_bytes() {
        assert_eq!(decode_hex(""), Some(Vec::new()));
        assert_eq!(encode_hex(&[]), "");
    }

    proptest! {
        #[test]
        fn decode_hex_of_encode_hex_returns_the_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let text = encode_hex(&bytes);
            prop_assert_eq!(text.len(), bytes.len().saturating_mul(2));
            prop_assert_eq!(decode_hex(&text), Some(bytes));
        }
    }
}
