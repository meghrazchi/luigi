//! References to external standards (CWE, CAPEC, ATT&CK, ATLAS, OWASP LLM)
//! and a hand-written scanner that extracts them from plan text.

use std::{borrow::Cow, fmt, str::FromStr};

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// Errors from parsing standard identifiers.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::standards::AtlasTechniqueId;
///
/// assert!(AtlasTechniqueId::new("T0051").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StandardIdParseError {
    /// Not an `AML.T0000` or `AML.T0000.000` identifier.
    #[error("invalid MITRE ATLAS technique id `{input}` (expected AML.T0000 or AML.T0000.000)")]
    InvalidAtlas {
        /// The text that failed to parse.
        input: String,
    },
    /// Not a `T0000` or `T0000.000` identifier.
    #[error("invalid MITRE ATT&CK technique id `{input}` (expected T0000 or T0000.000)")]
    InvalidAttack {
        /// The text that failed to parse.
        input: String,
    },
    /// Not an `LLM01` to `LLM10` category.
    #[error("unknown OWASP LLM category `{input}` (expected LLM01 to LLM10)")]
    UnknownOwaspCategory {
        /// The text that failed to parse.
        input: String,
    },
}

/// Whether `text` is exactly `count` ASCII digits.
fn is_digits(text: &str, count: usize) -> bool {
    text.len() == count && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `body` is `dddd` or `dddd.ddd`.
fn is_technique_body(body: &str) -> bool {
    match body.split_once('.') {
        Some((main, sub)) => is_digits(main, 4) && is_digits(sub, 3),
        None => is_digits(body, 4),
    }
}

/// A MITRE ATLAS technique id such as `AML.T0051.000`.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::standards::AtlasTechniqueId;
///
/// let id = AtlasTechniqueId::new("AML.T0051.000").unwrap();
/// assert_eq!(id.as_str(), "AML.T0051.000");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AtlasTechniqueId(String);

impl AtlasTechniqueId {
    /// The regular expression the id must match.
    const PATTERN: &'static str = r"^AML\.T[0-9]{4}(\.[0-9]{3})?$";

    /// Validates and wraps an ATLAS technique id.
    ///
    /// # Errors
    ///
    /// Returns [`StandardIdParseError::InvalidAtlas`] when the text does not
    /// match `AML.T` plus four digits and an optional `.` plus three digits.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::standards::AtlasTechniqueId;
    ///
    /// assert!(AtlasTechniqueId::new("AML.T0054").is_ok());
    /// assert!(AtlasTechniqueId::new("AML.T54").is_err());
    /// ```
    pub fn new(text: &str) -> Result<Self, StandardIdParseError> {
        match text.strip_prefix("AML.T") {
            Some(body) if is_technique_body(body) => Ok(Self(text.to_owned())),
            _ => Err(StandardIdParseError::InvalidAtlas {
                input: text.to_owned(),
            }),
        }
    }

    /// The id as text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::standards::AtlasTechniqueId;
    ///
    /// let id = AtlasTechniqueId::new("AML.T0054")?;
    /// assert_eq!(id.as_str(), "AML.T0054");
    /// # Ok::<(), luigi_core::plans::standards::StandardIdParseError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AtlasTechniqueId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for AtlasTechniqueId {
    type Err = StandardIdParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl TryFrom<String> for AtlasTechniqueId {
    type Error = StandardIdParseError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<AtlasTechniqueId> for String {
    fn from(id: AtlasTechniqueId) -> Self {
        id.0
    }
}

impl JsonSchema for AtlasTechniqueId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("AtlasTechniqueId")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": Self::PATTERN })
    }
}

/// A MITRE ATT&CK technique id such as `T1566` or `T1059.001`.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::standards::AttackTechniqueId;
///
/// let id: AttackTechniqueId = "T1566".parse().unwrap();
/// assert_eq!(id.to_string(), "T1566");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AttackTechniqueId(String);

impl AttackTechniqueId {
    /// The regular expression the id must match.
    const PATTERN: &'static str = r"^T[0-9]{4}(\.[0-9]{3})?$";

    /// Validates and wraps an ATT&CK technique id.
    ///
    /// # Errors
    ///
    /// Returns [`StandardIdParseError::InvalidAttack`] when the text does not
    /// match `T` plus four digits and an optional `.` plus three digits.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::standards::AttackTechniqueId;
    ///
    /// assert!(AttackTechniqueId::new("T1059.001").is_ok());
    /// assert!(AttackTechniqueId::new("T1059.1").is_err());
    /// ```
    pub fn new(text: &str) -> Result<Self, StandardIdParseError> {
        match text.strip_prefix('T') {
            Some(body) if is_technique_body(body) => Ok(Self(text.to_owned())),
            _ => Err(StandardIdParseError::InvalidAttack {
                input: text.to_owned(),
            }),
        }
    }

    /// The id as text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::standards::AttackTechniqueId;
    ///
    /// let id = AttackTechniqueId::new("T1656")?;
    /// assert_eq!(id.as_str(), "T1656");
    /// # Ok::<(), luigi_core::plans::standards::StandardIdParseError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AttackTechniqueId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for AttackTechniqueId {
    type Err = StandardIdParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl TryFrom<String> for AttackTechniqueId {
    type Error = StandardIdParseError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<AttackTechniqueId> for String {
    fn from(id: AttackTechniqueId) -> Self {
        id.0
    }
}

impl JsonSchema for AttackTechniqueId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("AttackTechniqueId")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": Self::PATTERN })
    }
}

/// An OWASP Top 10 for LLM Applications 2025 category.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::standards::OwaspLlmCategory;
///
/// assert_eq!(OwaspLlmCategory::Llm01.title(), "Prompt Injection");
/// assert_eq!("LLM07".parse::<OwaspLlmCategory>(), Ok(OwaspLlmCategory::Llm07));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum OwaspLlmCategory {
    /// LLM01 Prompt Injection.
    #[serde(rename = "LLM01")]
    Llm01,
    /// LLM02 Sensitive Information Disclosure.
    #[serde(rename = "LLM02")]
    Llm02,
    /// LLM03 Supply Chain.
    #[serde(rename = "LLM03")]
    Llm03,
    /// LLM04 Data and Model Poisoning.
    #[serde(rename = "LLM04")]
    Llm04,
    /// LLM05 Improper Output Handling.
    #[serde(rename = "LLM05")]
    Llm05,
    /// LLM06 Excessive Agency.
    #[serde(rename = "LLM06")]
    Llm06,
    /// LLM07 System Prompt Leakage.
    #[serde(rename = "LLM07")]
    Llm07,
    /// LLM08 Vector and Embedding Weaknesses.
    #[serde(rename = "LLM08")]
    Llm08,
    /// LLM09 Misinformation.
    #[serde(rename = "LLM09")]
    Llm09,
    /// LLM10 Unbounded Consumption.
    #[serde(rename = "LLM10")]
    Llm10,
}

impl OwaspLlmCategory {
    /// Every category in order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::standards::OwaspLlmCategory;
    ///
    /// assert_eq!(OwaspLlmCategory::ALL.len(), 10);
    /// ```
    pub const ALL: [Self; 10] = [
        Self::Llm01,
        Self::Llm02,
        Self::Llm03,
        Self::Llm04,
        Self::Llm05,
        Self::Llm06,
        Self::Llm07,
        Self::Llm08,
        Self::Llm09,
        Self::Llm10,
    ];

    /// The short code such as `LLM01`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::standards::OwaspLlmCategory;
    ///
    /// assert_eq!(OwaspLlmCategory::Llm10.code(), "LLM10");
    /// ```
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Llm01 => "LLM01",
            Self::Llm02 => "LLM02",
            Self::Llm03 => "LLM03",
            Self::Llm04 => "LLM04",
            Self::Llm05 => "LLM05",
            Self::Llm06 => "LLM06",
            Self::Llm07 => "LLM07",
            Self::Llm08 => "LLM08",
            Self::Llm09 => "LLM09",
            Self::Llm10 => "LLM10",
        }
    }

    /// The 2025 category title.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::standards::OwaspLlmCategory;
    ///
    /// assert_eq!(OwaspLlmCategory::Llm10.title(), "Unbounded Consumption");
    /// ```
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Llm01 => "Prompt Injection",
            Self::Llm02 => "Sensitive Information Disclosure",
            Self::Llm03 => "Supply Chain",
            Self::Llm04 => "Data and Model Poisoning",
            Self::Llm05 => "Improper Output Handling",
            Self::Llm06 => "Excessive Agency",
            Self::Llm07 => "System Prompt Leakage",
            Self::Llm08 => "Vector and Embedding Weaknesses",
            Self::Llm09 => "Misinformation",
            Self::Llm10 => "Unbounded Consumption",
        }
    }
}

impl fmt::Display for OwaspLlmCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl FromStr for OwaspLlmCategory {
    type Err = StandardIdParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|category| category.code() == text)
            .ok_or_else(|| StandardIdParseError::UnknownOwaspCategory {
                input: text.to_owned(),
            })
    }
}

/// One reference to an external standard.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::standards::{extract_standard_references, StandardReference};
///
/// let found = extract_standard_references("CWE-79 / CAPEC-63");
/// assert_eq!(found, vec![StandardReference::Cwe(79), StandardReference::Capec(63)]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "standard", content = "id", rename_all = "snake_case")]
pub enum StandardReference {
    /// A CWE weakness number.
    Cwe(u32),
    /// A CAPEC attack pattern number.
    Capec(u32),
    /// A MITRE ATT&CK technique.
    Attack(AttackTechniqueId),
    /// A MITRE ATLAS technique.
    Atlas(AtlasTechniqueId),
    /// An OWASP Top 10 for LLM Applications category.
    OwaspLlm(OwaspLlmCategory),
}

/// Parses a decimal number made only of ASCII digits.
fn parse_number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Classifies one trimmed token as a standard reference.
fn classify_token(token: &str) -> Option<StandardReference> {
    token
        .strip_prefix("CWE-")
        .and_then(parse_number)
        .map(StandardReference::Cwe)
        .or_else(|| {
            token
                .strip_prefix("CAPEC-")
                .and_then(parse_number)
                .map(StandardReference::Capec)
        })
        .or_else(|| {
            AtlasTechniqueId::new(token)
                .ok()
                .map(StandardReference::Atlas)
        })
        .or_else(|| {
            AttackTechniqueId::new(token)
                .ok()
                .map(StandardReference::Attack)
        })
        .or_else(|| {
            token
                .parse::<OwaspLlmCategory>()
                .ok()
                .map(StandardReference::OwaspLlm)
        })
}

/// Extracts standard references from free text, deduplicated in first-seen
/// order. Tokens are split on whitespace and stripped of the surrounding
/// punctuation `, ; : ( ) [ ]`.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::standards::{extract_standard_references, OwaspLlmCategory, StandardReference};
///
/// let found = extract_standard_references("OWASP LLM01 Prompt Injection, LLM01 again");
/// assert_eq!(found, vec![StandardReference::OwaspLlm(OwaspLlmCategory::Llm01)]);
/// ```
#[must_use]
pub fn extract_standard_references(text: &str) -> Vec<StandardReference> {
    let mut found: Vec<StandardReference> = Vec::new();
    for token in text.split_whitespace() {
        let trimmed = token
            .trim_matches(|character| matches!(character, ',' | ';' | ':' | '(' | ')' | '[' | ']'));
        if let Some(reference) = classify_token(trimmed)
            && !found.contains(&reference)
        {
            found.push(reference);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        AtlasTechniqueId, AttackTechniqueId, OwaspLlmCategory, StandardIdParseError,
        StandardReference, extract_standard_references,
    };

    fn atlas(text: &str) -> StandardReference {
        StandardReference::Atlas(AtlasTechniqueId::new(text).expect("valid test id"))
    }

    fn attack(text: &str) -> StandardReference {
        StandardReference::Attack(AttackTechniqueId::new(text).expect("valid test id"))
    }

    #[test]
    fn extract_when_llm_plan_line_is_given_finds_all_references() {
        // Arrange
        let line = "CWE-1427 / MITRE ATLAS AML.T0051.000, AML.T0054 / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection, LLM07 System Prompt Leakage";

        // Act
        let found = extract_standard_references(line);

        // Assert
        assert_eq!(
            found,
            vec![
                StandardReference::Cwe(1427),
                atlas("AML.T0051.000"),
                atlas("AML.T0054"),
                StandardReference::OwaspLlm(OwaspLlmCategory::Llm01),
                StandardReference::OwaspLlm(OwaspLlmCategory::Llm07),
            ]
        );
    }

    #[test]
    fn extract_when_attack_line_with_middle_dots_is_given_finds_references() {
        // Arrange
        let line = "MITRE ATT&CK T1656 Impersonation / T1566 Phishing / OWASP Top 10 for LLM Applications 2025 LLM09 Misinformation";

        // Act
        let found = extract_standard_references(line);

        // Assert
        assert_eq!(
            found,
            vec![
                attack("T1656"),
                attack("T1566"),
                StandardReference::OwaspLlm(OwaspLlmCategory::Llm09),
            ]
        );
    }

    #[test]
    fn extract_when_punctuation_surrounds_tokens_trims_it() {
        // Arrange
        let text = "(CWE-79); [CAPEC-63]: T1059.001, CWE-79 CWE- CWE-x CWE-99999999999 T12 LLM11";

        // Act
        let found = extract_standard_references(text);

        // Assert
        assert_eq!(
            found,
            vec![
                StandardReference::Cwe(79),
                StandardReference::Capec(63),
                attack("T1059.001"),
            ]
        );
    }

    #[test]
    fn extract_when_text_is_empty_returns_nothing() {
        // Arrange / Act
        let found = extract_standard_references("");

        // Assert
        assert_eq!(found, Vec::<StandardReference>::new());
    }

    #[test]
    fn atlas_new_when_id_is_malformed_returns_error_with_input() {
        // Arrange
        let inputs = [
            "",
            "AML.T005",
            "AML.T0051.00",
            "AML.T0051.",
            "AML.T00510",
            "AML.0051",
            "T0051",
        ];

        // Act / Assert
        for input in inputs {
            assert_eq!(
                AtlasTechniqueId::new(input),
                Err(StandardIdParseError::InvalidAtlas {
                    input: input.to_owned()
                }),
                "{input}"
            );
        }
    }

    #[test]
    fn attack_new_when_id_is_malformed_returns_error_with_input() {
        // Arrange
        let inputs = [
            "",
            "T",
            "T123",
            "T1234.",
            "T1234.12",
            "t1234",
            "T12a4",
            "AML.T0051",
        ];

        // Act / Assert
        for input in inputs {
            let result = AttackTechniqueId::new(input);
            assert_eq!(
                result,
                Err(StandardIdParseError::InvalidAttack {
                    input: input.to_owned()
                }),
                "{input}"
            );
        }
    }

    #[test]
    fn technique_ids_when_valid_round_trip_through_text_and_serde() {
        // Arrange
        let atlas_id: AtlasTechniqueId = "AML.T0051.000".parse().expect("valid");
        let attack_id: AttackTechniqueId = "T1059.001".parse().expect("valid");

        // Act
        let atlas_json = serde_json::to_string(&atlas_id);
        let attack_json = serde_json::to_string(&attack_id);
        let atlas_back: Result<AtlasTechniqueId, _> = serde_json::from_str("\"AML.T0054\"");
        let attack_back: Result<AttackTechniqueId, _> = serde_json::from_str("\"T1566\"");
        let atlas_bad: Result<AtlasTechniqueId, _> = serde_json::from_str("\"bad\"");
        let attack_bad: Result<AttackTechniqueId, _> = serde_json::from_str("\"bad\"");

        // Assert
        assert_eq!(atlas_json.ok().as_deref(), Some("\"AML.T0051.000\""));
        assert_eq!(attack_json.ok().as_deref(), Some("\"T1059.001\""));
        assert_eq!(
            atlas_back.ok().map(|id| id.to_string()),
            Some("AML.T0054".to_owned())
        );
        assert_eq!(
            attack_back.ok().map(|id| id.to_string()),
            Some("T1566".to_owned())
        );
        assert!(atlas_bad.is_err());
        assert!(attack_bad.is_err());
        assert_eq!(atlas_id.as_str(), "AML.T0051.000");
        assert_eq!(attack_id.as_str(), "T1059.001");
    }

    #[test]
    fn parse_number_when_text_has_a_plus_sign_is_none() {
        // Arrange / Act / Assert
        assert_eq!(super::parse_number("+79"), None);
        assert_eq!(super::parse_number(""), None);
        assert_eq!(super::parse_number("79"), Some(79));
    }

    #[test]
    fn schema_name_when_read_names_the_id_types() {
        // Arrange / Act / Assert
        assert_eq!(
            <AtlasTechniqueId as schemars::JsonSchema>::schema_name(),
            "AtlasTechniqueId"
        );
        assert_eq!(
            <AttackTechniqueId as schemars::JsonSchema>::schema_name(),
            "AttackTechniqueId"
        );
    }

    #[test]
    fn schemas_when_generated_carry_the_id_patterns() {
        // Arrange / Act
        let atlas_schema = schemars::schema_for!(AtlasTechniqueId);
        let attack_schema = schemars::schema_for!(AttackTechniqueId);
        let reference_schema = schemars::schema_for!(StandardReference);
        let atlas_pattern = atlas_schema
            .as_value()
            .get("pattern")
            .and_then(|value| value.as_str());
        let attack_pattern = attack_schema
            .as_value()
            .get("pattern")
            .and_then(|value| value.as_str());

        // Assert
        assert_eq!(atlas_pattern, Some(r"^AML\.T[0-9]{4}(\.[0-9]{3})?$"));
        assert_eq!(attack_pattern, Some(r"^T[0-9]{4}(\.[0-9]{3})?$"));
        assert!(reference_schema.as_value().is_object());
    }

    #[test]
    fn owasp_category_when_listed_has_2025_titles_and_codes() {
        // Arrange
        let expected = [
            ("LLM01", "Prompt Injection"),
            ("LLM02", "Sensitive Information Disclosure"),
            ("LLM03", "Supply Chain"),
            ("LLM04", "Data and Model Poisoning"),
            ("LLM05", "Improper Output Handling"),
            ("LLM06", "Excessive Agency"),
            ("LLM07", "System Prompt Leakage"),
            ("LLM08", "Vector and Embedding Weaknesses"),
            ("LLM09", "Misinformation"),
            ("LLM10", "Unbounded Consumption"),
        ];

        // Act
        let actual: Vec<(String, &str)> = OwaspLlmCategory::ALL
            .into_iter()
            .map(|category| (category.to_string(), category.title()))
            .collect();

        // Assert
        let expected_owned: Vec<(String, &str)> = expected
            .into_iter()
            .map(|(code, title)| (code.to_owned(), title))
            .collect();
        assert_eq!(actual, expected_owned);
    }

    #[test]
    fn owasp_category_when_text_is_unknown_returns_error() {
        // Arrange / Act
        let result = "LLM11".parse::<OwaspLlmCategory>();

        // Assert
        assert_eq!(
            result,
            Err(StandardIdParseError::UnknownOwaspCategory {
                input: "LLM11".to_owned()
            })
        );
    }

    #[test]
    fn owasp_category_when_serialized_uses_code() {
        // Arrange / Act
        let json = serde_json::to_string(&OwaspLlmCategory::Llm10);
        let back: Result<OwaspLlmCategory, _> = serde_json::from_str("\"LLM02\"");

        // Assert
        assert_eq!(json.ok().as_deref(), Some("\"LLM10\""));
        assert_eq!(back.ok(), Some(OwaspLlmCategory::Llm02));
    }

    #[test]
    fn reference_when_serialized_is_adjacently_tagged() {
        // Arrange
        let references = vec![
            StandardReference::Cwe(79),
            attack("T1566"),
            StandardReference::OwaspLlm(OwaspLlmCategory::Llm01),
        ];

        // Act
        let json = serde_json::to_string(&references);
        let back: Result<Vec<StandardReference>, _> = json
            .as_deref()
            .map_err(|_| ())
            .and_then(|text| serde_json::from_str(text).map_err(|_| ()));

        // Assert
        assert_eq!(
            json.ok().as_deref(),
            Some(
                r#"[{"standard":"cwe","id":79},{"standard":"attack","id":"T1566"},{"standard":"owasp_llm","id":"LLM01"}]"#
            )
        );
        assert_eq!(back.ok(), Some(references));
    }

    #[test]
    fn error_when_displayed_names_the_input() {
        // Arrange
        let errors = [
            AtlasTechniqueId::new("x").unwrap_err().to_string(),
            AttackTechniqueId::new("y").unwrap_err().to_string(),
            "z".parse::<OwaspLlmCategory>().unwrap_err().to_string(),
        ];

        // Act / Assert
        assert!(errors[0].contains("`x`"));
        assert!(errors[1].contains("`y`"));
        assert!(errors[2].contains("`z`"));
    }

    proptest! {
        #[test]
        fn extract_when_given_any_text_never_panics_and_has_no_duplicates(text in ".{0,200}") {
            // Arrange / Act
            let found = extract_standard_references(&text);

            // Assert
            let unique: std::collections::HashSet<&StandardReference> = found.iter().collect();
            prop_assert_eq!(unique.len(), found.len());
        }

        #[test]
        fn extract_when_given_token_soup_has_no_duplicates(
            tokens in proptest::collection::vec(
                prop_oneof!["CWE-[0-9]{1,4}", "CAPEC-[0-9]{1,3}", "T[0-9]{4}(\\.[0-9]{3})?", "AML\\.T[0-9]{4}", "LLM(0[1-9]|10)", "[a-z]{1,5}"],
                0..12,
            )
        ) {
            // Arrange
            let text = tokens.join(" / ");

            // Act
            let found = extract_standard_references(&text);

            // Assert
            let unique: std::collections::HashSet<&StandardReference> = found.iter().collect();
            prop_assert_eq!(unique.len(), found.len());
        }
    }
}
