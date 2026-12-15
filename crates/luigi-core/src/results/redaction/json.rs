//! Redaction of JSON documents: every string leaf is redacted, keys and structure are kept.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::results::redaction::redactor::{RedactionError, RedactionMark, Redactor};

/// One redaction inside a JSON document.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::redactor::Redactor;
///
/// let redacted = Redactor::builtin()?.redact_json(serde_json::json!({"to": ["jane@example.org"]}))?;
/// let redaction = &redacted.redactions()[0];
/// assert_eq!(redaction.json_pointer(), "/to/0");
/// assert_eq!(redaction.mark().rule_id().as_str(), "email");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRedaction {
    json_pointer: String,
    mark: RedactionMark,
}

impl JsonRedaction {
    /// The RFC 6901 JSON pointer of the string leaf that holds the marker.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_json(serde_json::json!("jane@example.org"))?;
    /// assert_eq!(redacted.redactions()[0].json_pointer(), "");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn json_pointer(&self) -> &str {
        &self.json_pointer
    }

    /// The mark inside that string leaf.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_json(serde_json::json!({"a": "jane@example.org"}))?;
    /// assert_eq!(redacted.redactions()[0].mark().byte_range_in_output(), 0..16);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn mark(&self) -> &RedactionMark {
        &self.mark
    }
}

/// A JSON document after redaction plus where its markers are.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::redactor::Redactor;
///
/// let redacted = Redactor::builtin()?.redact_json(serde_json::json!({"count": 3}))?;
/// assert_eq!(redacted.value(), &serde_json::json!({"count": 3}));
/// assert!(redacted.redactions().is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedJson {
    value: Value,
    redactions: Vec<JsonRedaction>,
}

impl RedactedJson {
    /// The redacted document.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_json(serde_json::json!(null))?;
    /// assert!(redacted.value().is_null());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn value(&self) -> &Value {
        &self.value
    }

    /// The redactions, in document order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_json(serde_json::json!([true, 1]))?;
    /// assert!(redacted.redactions().is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn redactions(&self) -> &[JsonRedaction] {
        &self.redactions
    }

    /// Splits into the document and the redactions.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let (value, redactions) = Redactor::builtin()?.redact_json(serde_json::json!("x"))?.into_parts();
    /// assert_eq!((value, redactions.len()), (serde_json::json!("x"), 0));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_parts(self) -> (Value, Vec<JsonRedaction>) {
        (self.value, self.redactions)
    }
}

impl Redactor {
    /// Redacts every string leaf of `value`. Object keys, numbers, booleans and nulls are kept.
    ///
    /// The walk uses an explicit stack, so deeply nested documents cannot overflow the call
    /// stack. Each string leaf is limited like [`Redactor::redact_text`].
    ///
    /// # Errors
    ///
    /// Returns [`RedactionError::InputTooLarge`] when a string leaf is over the limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_json(serde_json::json!({
    ///     "headers": {"authorization": "Bearer abcdef0123456789abcdef"},
    ///     "status": 200
    /// }))?;
    /// assert_eq!(
    ///     redacted.value(),
    ///     &serde_json::json!({
    ///         "headers": {"authorization": "Bearer [REDACTED:bearer-token]"},
    ///         "status": 200
    ///     })
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn redact_json(&self, value: Value) -> Result<RedactedJson, RedactionError> {
        let mut value = value;
        let mut redactions = Vec::new();
        {
            let mut pending: Vec<(&mut Value, String)> = vec![(&mut value, String::new())];
            while let Some((node, json_pointer)) = pending.pop() {
                match node {
                    Value::String(text) => {
                        let (redacted_text, marks) = self.redact_text(text)?.into_parts();
                        *text = redacted_text;
                        redactions.extend(marks.into_iter().map(|mark| JsonRedaction {
                            json_pointer: json_pointer.clone(),
                            mark,
                        }));
                    }
                    Value::Array(items) => {
                        for (index, item) in items.iter_mut().enumerate().rev() {
                            pending.push((item, format!("{json_pointer}/{index}")));
                        }
                    }
                    Value::Object(fields) => {
                        for (key, item) in fields.iter_mut().rev() {
                            pending.push((
                                item,
                                format!("{json_pointer}/{}", escape_pointer_token(key)),
                            ));
                        }
                    }
                    Value::Null | Value::Bool(_) | Value::Number(_) => {}
                }
            }
        }
        Ok(RedactedJson { value, redactions })
    }
}

/// Escapes one JSON pointer reference token (RFC 6901): `~` to `~0`, `/` to `~1`.
fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::results::redaction::redactor::MAX_REDACTION_INPUT_BYTES;

    fn builtin() -> Redactor {
        Redactor::builtin().unwrap()
    }

    #[test]
    fn redact_json_when_nested_strings_hold_secrets_redacts_leaves_in_document_order() {
        // Arrange
        let document = json!({
            "a/b": ["ok", "jane@example.org", {"x~y": "AKIAIOSFODNN7EXAMPLE"}],
            "count": 2,
            "flag": true,
            "none": null,
            "z": "john@example.org"
        });

        // Act
        let redacted = builtin().redact_json(document).unwrap();

        // Assert
        assert_eq!(
            redacted.value(),
            &json!({
                "a/b": ["ok", "[REDACTED:email]", {"x~y": "[REDACTED:aws-access-key-id]"}],
                "count": 2,
                "flag": true,
                "none": null,
                "z": "[REDACTED:email]"
            })
        );
        let pointers: Vec<(&str, &str)> = redacted
            .redactions()
            .iter()
            .map(|redaction| {
                (
                    redaction.json_pointer(),
                    redaction.mark().rule_id().as_str(),
                )
            })
            .collect();
        assert_eq!(
            pointers,
            vec![
                ("/a~1b/1", "email"),
                ("/a~1b/2/x~0y", "aws-access-key-id"),
                ("/z", "email"),
            ]
        );
    }

    #[test]
    fn redact_json_when_keys_look_like_secrets_keeps_keys() {
        // Arrange
        let document = json!({"jane@example.org": 1});

        // Act
        let redacted = builtin().redact_json(document.clone()).unwrap();

        // Assert
        assert_eq!(redacted.value(), &document);
    }

    #[test]
    fn redact_json_when_a_leaf_is_too_large_is_rejected() {
        // Arrange
        let document = json!({"big": "a".repeat(MAX_REDACTION_INPUT_BYTES + 1)});

        // Act
        let result = builtin().redact_json(document);

        // Assert
        assert!(matches!(result, Err(RedactionError::InputTooLarge { .. })));
    }

    #[test]
    fn redact_json_when_deeply_nested_does_not_overflow() {
        // Arrange
        let mut document = json!("jane@example.org");
        for _ in 0..20_000 {
            document = Value::Array(vec![document]);
        }

        // Act
        let redacted = builtin().redact_json(document).unwrap();

        // Assert
        assert_eq!(redacted.redactions().len(), 1);
        std::mem::forget(redacted);
    }

    #[test]
    fn redacted_json_when_serialized_round_trips_and_splits() {
        // Arrange
        let redacted = builtin().redact_json(json!(["jane@example.org"])).unwrap();

        // Act
        let back: RedactedJson =
            serde_json::from_str(&serde_json::to_string(&redacted).unwrap()).unwrap();
        let (value, redactions) = back.into_parts();

        // Assert
        assert_eq!(value, json!(["[REDACTED:email]"]));
        assert_eq!(redactions.len(), 1);
    }
}
