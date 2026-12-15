//! Redaction rules: each rule has an id, a description and a linear-time pattern.
//!
//! The built-in rules follow common secret-scanner categories (cloud keys, API tokens, bearer
//! tokens, JWTs, private keys, passwords in URLs) plus personal data (emails, and IP addresses
//! when configured). Patterns use the `regex` crate, which matches in linear time, so target
//! content cannot cause catastrophic backtracking.

use std::{
    collections::BTreeSet,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    ops::Range,
};

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Longest rule id in bytes.
pub const MAX_RULE_ID_BYTES: usize = 64;

/// Name of the optional capture group that holds the part of a match to redact.
///
/// A rule such as `password=(?P<secret>...)` keeps the key name visible and redacts only the
/// value. Without this group the whole match is redacted.
pub const SECRET_GROUP_NAME: &str = "secret";

/// Pattern of an existing redaction marker, so markers are never redacted again.
const MARKER_PATTERN: &str = r"\[REDACTED:[a-z0-9]+(?:-[a-z0-9]+)*\]";

/// Errors from building redaction rules and rule sets.
///
/// Errors carry rule ids and pattern text only, never matched content.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::rules::{RedactionRuleError, RedactionRuleId};
///
/// let error = RedactionRuleId::new("Bad Id").unwrap_err();
/// assert!(matches!(error, RedactionRuleError::InvalidRuleId { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedactionRuleError {
    /// The rule id is not lowercase words joined by hyphens.
    #[error(
        "invalid redaction rule id {input:?}: use 1 to 64 characters of [a-z0-9] in words joined \
         by single hyphens, for example `aws-access-key-id`"
    )]
    InvalidRuleId {
        /// The rejected rule id.
        input: String,
    },
    /// The pattern does not compile.
    #[error(
        "redaction rule `{rule_id}` has an invalid pattern: {reason}; fix the regular expression \
         (`regex` crate syntax: no look-around and no back-references)"
    )]
    InvalidPattern {
        /// The rule whose pattern failed.
        rule_id: RedactionRuleId,
        /// Why the pattern failed to compile.
        reason: String,
    },
    /// Two rules share one id.
    #[error("redaction rule `{rule_id}` is defined twice; give every rule a unique id")]
    DuplicateRuleId {
        /// The repeated rule id.
        rule_id: RedactionRuleId,
    },
}

/// The id of a redaction rule, shown in the marker `[REDACTED:<rule_id>]`.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::rules::RedactionRuleId;
///
/// let rule_id = RedactionRuleId::new("aws-access-key-id")?;
/// assert_eq!(rule_id.as_str(), "aws-access-key-id");
/// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RedactionRuleId(String);

impl RedactionRuleId {
    /// Creates a rule id.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionRuleError::InvalidRuleId`] unless the text is 1 to
    /// [`MAX_RULE_ID_BYTES`] bytes of `[a-z0-9]` words joined by single hyphens.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::RedactionRuleId;
    ///
    /// assert!(RedactionRuleId::new("email").is_ok());
    /// assert!(RedactionRuleId::new("-email").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, RedactionRuleError> {
        let value = value.into();
        let is_valid = value.len() <= MAX_RULE_ID_BYTES
            && value.split('-').all(|word| {
                !word.is_empty()
                    && word
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            });
        if is_valid {
            Ok(Self(value))
        } else {
            Err(RedactionRuleError::InvalidRuleId { input: value })
        }
    }

    /// The id text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::RedactionRuleId;
    ///
    /// assert_eq!(RedactionRuleId::new("jwt")?.as_str(), "jwt");
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The marker that replaces a redacted value: `[REDACTED:<rule_id>]`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::RedactionRuleId;
    ///
    /// assert_eq!(RedactionRuleId::new("jwt")?.marker(), "[REDACTED:jwt]");
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    #[must_use]
    pub fn marker(&self) -> String {
        format!("[REDACTED:{}]", self.0)
    }
}

impl fmt::Display for RedactionRuleId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl TryFrom<String> for RedactionRuleId {
    type Error = RedactionRuleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<RedactionRuleId> for String {
    fn from(value: RedactionRuleId) -> Self {
        value.0
    }
}

/// An extra check a candidate must pass, for patterns a regular expression cannot pin down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatchCheck {
    /// Every match counts.
    AnyMatch,
    /// The match must parse as an IPv4 address.
    Ipv4Address,
    /// The match must parse as an IPv6 address.
    Ipv6Address,
}

impl MatchCheck {
    /// Whether `candidate` passes the check.
    fn accepts(self, candidate: &str) -> bool {
        match self {
            Self::AnyMatch => true,
            Self::Ipv4Address => candidate.parse::<Ipv4Addr>().is_ok(),
            Self::Ipv6Address => candidate.parse::<Ipv6Addr>().is_ok(),
        }
    }
}

/// One redaction rule: an id, a description and a pattern.
///
/// When the pattern has a capture group named [`SECRET_GROUP_NAME`], only that group is
/// redacted. Otherwise the whole match is.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::rules::{RedactionRule, RedactionRuleId};
///
/// let rule = RedactionRule::new(
///     RedactionRuleId::new("employee-id")?,
///     "Internal employee numbers",
///     r"\bEMP-[0-9]{6}\b",
/// )?;
/// assert_eq!(rule.rule_id().as_str(), "employee-id");
/// assert_eq!(rule.pattern(), r"\bEMP-[0-9]{6}\b");
/// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
/// ```
#[derive(Clone, Debug)]
pub struct RedactionRule {
    rule_id: RedactionRuleId,
    description: String,
    pattern: Regex,
    match_check: MatchCheck,
}

impl RedactionRule {
    /// Compiles a rule.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionRuleError::InvalidPattern`] when the pattern does not compile.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{RedactionRule, RedactionRuleId};
    ///
    /// let broken = RedactionRule::new(RedactionRuleId::new("broken")?, "Broken", "(unclosed");
    /// assert!(broken.is_err());
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    pub fn new(
        rule_id: RedactionRuleId,
        description: impl Into<String>,
        pattern: &str,
    ) -> Result<Self, RedactionRuleError> {
        match Regex::new(pattern) {
            Ok(compiled) => Ok(Self {
                rule_id,
                description: description.into(),
                pattern: compiled,
                match_check: MatchCheck::AnyMatch,
            }),
            Err(failure) => Err(RedactionRuleError::InvalidPattern {
                rule_id,
                reason: failure.to_string(),
            }),
        }
    }

    /// The rule id.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{RedactionRule, RedactionRuleId};
    ///
    /// let rule = RedactionRule::new(RedactionRuleId::new("pin")?, "PIN codes", r"PIN [0-9]{4}")?;
    /// assert_eq!(rule.rule_id().to_string(), "pin");
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    #[must_use]
    pub const fn rule_id(&self) -> &RedactionRuleId {
        &self.rule_id
    }

    /// What the rule finds, for people reading the rule list.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{RedactionRule, RedactionRuleId};
    ///
    /// let rule = RedactionRule::new(RedactionRuleId::new("pin")?, "PIN codes", r"PIN [0-9]{4}")?;
    /// assert_eq!(rule.description(), "PIN codes");
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The pattern source text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{RedactionRule, RedactionRuleId};
    ///
    /// let rule = RedactionRule::new(RedactionRuleId::new("pin")?, "PIN codes", r"PIN [0-9]{4}")?;
    /// assert_eq!(rule.pattern(), r"PIN [0-9]{4}");
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    #[must_use]
    pub fn pattern(&self) -> &str {
        self.pattern.as_str()
    }

    /// Byte ranges of `text` this rule redacts: the secret group when present, else the match.
    ///
    /// Empty matches and candidates that fail the rule's extra check are skipped.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{RedactionRule, RedactionRuleId};
    ///
    /// let rule = RedactionRule::new(
    ///     RedactionRuleId::new("pin")?,
    ///     "PIN codes",
    ///     r"PIN (?P<secret>[0-9]{4})",
    /// )?;
    /// assert_eq!(rule.matched_ranges("my PIN 1234").collect::<Vec<_>>(), vec![7..11]);
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    pub fn matched_ranges<'text>(
        &'text self,
        text: &'text str,
    ) -> impl Iterator<Item = Range<usize>> + 'text {
        self.pattern.captures_iter(text).filter_map(|captures| {
            let found = captures
                .name(SECRET_GROUP_NAME)
                .unwrap_or_else(|| captures.get_match());
            (!found.is_empty() && self.match_check.accepts(found.as_str())).then(|| found.range())
        })
    }
}

/// Which personal-data rules to add to the built-in secret rules.
///
/// Email addresses are always redacted. IP addresses are redacted only when configured,
/// because sandbox fixtures and logs use them heavily and they are rarely personal there.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::rules::PersonalDataOptions;
///
/// assert!(!PersonalDataOptions::default().should_redact_ip_addresses);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PersonalDataOptions {
    /// Whether IPv4 and IPv6 addresses are redacted.
    pub should_redact_ip_addresses: bool,
}

/// A built-in rule before compilation.
struct BuiltinRule {
    rule_id: &'static str,
    description: &'static str,
    pattern: &'static str,
    match_check: MatchCheck,
    is_ip_address: bool,
}

impl BuiltinRule {
    /// A secret rule whose matches are always redacted.
    const fn secret(
        rule_id: &'static str,
        description: &'static str,
        pattern: &'static str,
    ) -> Self {
        Self {
            rule_id,
            description,
            pattern,
            match_check: MatchCheck::AnyMatch,
            is_ip_address: false,
        }
    }

    /// Compiles the rule.
    fn compile(&self) -> Result<RedactionRule, RedactionRuleError> {
        RedactionRuleId::new(self.rule_id)
            .and_then(|rule_id| RedactionRule::new(rule_id, self.description, self.pattern))
            .map(|rule| RedactionRule {
                match_check: self.match_check,
                ..rule
            })
    }
}

/// The built-in rules, in priority order: when two rules match from the same byte, the
/// earlier rule names the marker.
const BUILTIN_RULES: &[BuiltinRule] = &[
    BuiltinRule::secret(
        "private-key",
        "PEM private key blocks, also when the end line is missing",
        r"(?s)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----(?:.*?-----END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----|.*)",
    ),
    BuiltinRule::secret(
        "aws-access-key-id",
        "AWS access key ids",
        r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b",
    ),
    BuiltinRule::secret(
        "jwt",
        "JSON Web Tokens",
        r"\beyJ[A-Za-z0-9_-]{2,}\.eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*",
    ),
    BuiltinRule::secret(
        "github-token",
        "GitHub personal access, OAuth, app and refresh tokens",
        r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
    ),
    BuiltinRule::secret(
        "gitlab-token",
        "GitLab personal access tokens",
        r"\bglpat-[A-Za-z0-9_-]{20,}",
    ),
    BuiltinRule::secret(
        "slack-token",
        "Slack bot, user and app tokens",
        r"\bxox[abposr]-[A-Za-z0-9-]{10,}",
    ),
    BuiltinRule::secret(
        "slack-webhook",
        "Slack incoming webhook URLs",
        r"https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9+/_-]{20,}",
    ),
    BuiltinRule::secret(
        "stripe-key",
        "Stripe secret and restricted keys",
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,99}\b",
    ),
    BuiltinRule::secret(
        "basic-auth",
        "HTTP basic authorization credentials",
        r#"(?i)authorization["']?\s*[:=]\s*["']?basic\s+(?P<secret>[A-Za-z0-9+/]{4,}={0,2})"#,
    ),
    BuiltinRule::secret(
        "bearer-token",
        "Bearer tokens",
        r"(?i)\bbearer\s+(?P<secret>[A-Za-z0-9._~+/-]{16,}=*)",
    ),
    BuiltinRule::secret(
        "url-password",
        "Passwords in URLs (scheme://user:password@host)",
        r"(?i)\b[a-z][a-z0-9+.-]{1,30}://[^\s:/@\[\]]{1,256}:(?P<secret>[^\s/@]{1,256})@",
    ),
    BuiltinRule::secret(
        "generic-secret",
        "Values assigned to keys named like api_key, token, secret or password",
        r#"(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?token|token|secret|password|passwd|pwd)["']?\s*[:=]\s*["']?(?P<secret>[^\s"'`,;\[\]{}()<>]{6,})"#,
    ),
    BuiltinRule::secret(
        "email",
        "Email addresses (personal data)",
        r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}\b",
    ),
    BuiltinRule {
        rule_id: "ipv4-address",
        description: "IPv4 addresses (personal data, only when configured)",
        pattern: r"(?:^|[^0-9.])(?P<secret>[0-9]{1,3}(?:\.[0-9]{1,3}){3})",
        match_check: MatchCheck::Ipv4Address,
        is_ip_address: true,
    },
    BuiltinRule {
        rule_id: "ipv6-address",
        description: "IPv6 addresses (personal data, only when configured)",
        pattern: r"(?i)(?:^|[^0-9a-z:.])(?P<secret>[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\.[0-9]{1,3}){0,3})",
        match_check: MatchCheck::Ipv6Address,
        is_ip_address: true,
    },
];

/// An ordered set of rules with unique ids.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::rules::{PersonalDataOptions, RedactionRuleSet};
///
/// let rules = RedactionRuleSet::builtin(PersonalDataOptions::default())?;
/// assert!(rules.rules().iter().any(|rule| rule.rule_id().as_str() == "aws-access-key-id"));
/// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
/// ```
#[derive(Clone, Debug)]
pub struct RedactionRuleSet {
    rules: Vec<RedactionRule>,
    marker_rule: RedactionRule,
}

impl RedactionRuleSet {
    /// Builds a set from rules, in priority order.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionRuleError::DuplicateRuleId`] when two rules share an id.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{RedactionRule, RedactionRuleId, RedactionRuleSet};
    ///
    /// let rule = RedactionRule::new(RedactionRuleId::new("pin")?, "PIN codes", r"PIN [0-9]{4}")?;
    /// let rules = RedactionRuleSet::from_rules(vec![rule.clone()])?;
    /// assert_eq!(rules.rules().len(), 1);
    /// assert!(RedactionRuleSet::from_rules(vec![rule.clone(), rule]).is_err());
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    pub fn from_rules(rules: Vec<RedactionRule>) -> Result<Self, RedactionRuleError> {
        let mut seen = BTreeSet::new();
        if let Some(repeated) = rules.iter().find(|rule| !seen.insert(rule.rule_id())) {
            return Err(RedactionRuleError::DuplicateRuleId {
                rule_id: repeated.rule_id().clone(),
            });
        }
        RedactionRule::new(
            RedactionRuleId(String::from("redaction-marker")),
            "Existing redaction markers",
            MARKER_PATTERN,
        )
        .map(|marker_rule| Self { rules, marker_rule })
    }

    /// The built-in secret rules plus the personal-data rules chosen in `options`.
    ///
    /// # Errors
    ///
    /// Returns a [`RedactionRuleError`] only if a built-in rule fails to compile, which the
    /// unit tests rule out.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{PersonalDataOptions, RedactionRuleSet};
    ///
    /// let with_ip = RedactionRuleSet::builtin(PersonalDataOptions { should_redact_ip_addresses: true })?;
    /// assert!(with_ip.rules().iter().any(|rule| rule.rule_id().as_str() == "ipv4-address"));
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    pub fn builtin(options: PersonalDataOptions) -> Result<Self, RedactionRuleError> {
        let rules = BUILTIN_RULES
            .iter()
            .filter(|builtin| options.should_redact_ip_addresses || !builtin.is_ip_address)
            .map(BuiltinRule::compile)
            .collect::<Result<Vec<_>, _>>();
        rules.and_then(Self::from_rules)
    }

    /// Returns this set with `rule` appended at the lowest priority.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionRuleError::DuplicateRuleId`] when the set already has the rule id.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::{
    ///     PersonalDataOptions, RedactionRule, RedactionRuleId, RedactionRuleSet,
    /// };
    ///
    /// let rule = RedactionRule::new(RedactionRuleId::new("pin")?, "PIN codes", r"PIN [0-9]{4}")?;
    /// let rules = RedactionRuleSet::builtin(PersonalDataOptions::default())?.with_rule(rule)?;
    /// assert_eq!(rules.rules().last().map(|rule| rule.rule_id().as_str()), Some("pin"));
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    pub fn with_rule(self, rule: RedactionRule) -> Result<Self, RedactionRuleError> {
        let mut rules = self.rules;
        rules.push(rule);
        Self::from_rules(rules)
    }

    /// The rules in priority order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::RedactionRuleSet;
    ///
    /// assert!(RedactionRuleSet::from_rules(Vec::new())?.rules().is_empty());
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    #[must_use]
    pub fn rules(&self) -> &[RedactionRule] {
        &self.rules
    }

    /// Byte ranges of existing `[REDACTED:<rule_id>]` markers in `text`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::rules::RedactionRuleSet;
    ///
    /// let rules = RedactionRuleSet::from_rules(Vec::new())?;
    /// assert_eq!(rules.marker_ranges("a [REDACTED:jwt] b").collect::<Vec<_>>(), vec![2..16]);
    /// # Ok::<(), luigi_core::results::redaction::rules::RedactionRuleError>(())
    /// ```
    pub fn marker_ranges<'text>(
        &'text self,
        text: &'text str,
    ) -> impl Iterator<Item = Range<usize>> + 'text {
        self.marker_rule
            .pattern
            .find_iter(text)
            .map(|found| found.range())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin_with_ip() -> RedactionRuleSet {
        RedactionRuleSet::builtin(PersonalDataOptions {
            should_redact_ip_addresses: true,
        })
        .unwrap()
    }

    fn rule_named<'set>(rules: &'set RedactionRuleSet, rule_id: &str) -> &'set RedactionRule {
        rules
            .rules()
            .iter()
            .find(|rule| rule.rule_id().as_str() == rule_id)
            .unwrap()
    }

    fn matched_texts<'text>(rule: &RedactionRule, text: &'text str) -> Vec<&'text str> {
        rule.matched_ranges(text)
            .map(|range| &text[range])
            .collect()
    }

    #[test]
    fn rule_id_when_valid_keeps_text_displays_and_converts() {
        // Arrange and Act
        let rule_id = RedactionRuleId::new("aws-access-key-id").unwrap();

        // Assert
        assert_eq!(rule_id.as_str(), "aws-access-key-id");
        assert_eq!(rule_id.to_string(), "aws-access-key-id");
        assert_eq!(rule_id.marker(), "[REDACTED:aws-access-key-id]");
        assert_eq!(String::from(rule_id), "aws-access-key-id");
    }

    #[test]
    fn rule_id_when_malformed_is_rejected() {
        // Arrange
        let too_long = "a".repeat(MAX_RULE_ID_BYTES + 1);
        let inputs = ["", "-a", "a-", "a--b", "A", "a b", "a_b", too_long.as_str()];

        // Act and Assert
        for input in inputs {
            let error = RedactionRuleId::new(input).unwrap_err();
            assert_eq!(
                error,
                RedactionRuleError::InvalidRuleId {
                    input: input.to_owned()
                }
            );
            assert!(error.to_string().contains("aws-access-key-id"));
        }
    }

    #[test]
    fn rule_id_when_deserialized_validates_the_text() {
        // Arrange and Act
        let good: Result<RedactionRuleId, _> = serde_json::from_str("\"email\"");
        let bad: Result<RedactionRuleId, _> = serde_json::from_str("\"E mail\"");

        // Assert
        assert_eq!(good.unwrap().as_str(), "email");
        assert!(bad.is_err());
    }

    #[test]
    fn rule_new_when_pattern_is_invalid_names_rule_and_hint() {
        // Arrange
        let rule_id = RedactionRuleId::new("broken").unwrap();

        // Act
        let error = RedactionRule::new(rule_id.clone(), "Broken", "(unclosed").unwrap_err();

        // Assert
        assert!(matches!(
            &error,
            RedactionRuleError::InvalidPattern { rule_id: failed, .. } if *failed == rule_id
        ));
        assert!(error.to_string().contains("no look-around"));
    }

    #[test]
    fn rule_when_built_exposes_id_description_and_pattern() {
        // Arrange and Act
        let rule =
            RedactionRule::new(RedactionRuleId::new("pin").unwrap(), "PIN codes", "PIN").unwrap();

        // Assert
        assert_eq!(rule.rule_id().as_str(), "pin");
        assert_eq!(rule.description(), "PIN codes");
        assert_eq!(rule.pattern(), "PIN");
    }

    #[test]
    fn matched_ranges_when_pattern_can_match_empty_skips_empty_matches() {
        // Arrange
        let rule = RedactionRule::new(RedactionRuleId::new("digits").unwrap(), "Digits", "[0-9]*")
            .unwrap();

        // Act
        let ranges: Vec<_> = rule.matched_ranges("ab12c").collect();

        // Assert
        assert_eq!(ranges, vec![2..4]);
    }

    #[test]
    fn rule_set_from_rules_when_ids_repeat_is_rejected() {
        // Arrange
        let rule = RedactionRule::new(RedactionRuleId::new("pin").unwrap(), "PIN", "PIN").unwrap();

        // Act
        let error = RedactionRuleSet::from_rules(vec![rule.clone(), rule]).unwrap_err();

        // Assert
        assert_eq!(
            error,
            RedactionRuleError::DuplicateRuleId {
                rule_id: RedactionRuleId::new("pin").unwrap()
            }
        );
        assert!(error.to_string().contains("unique"));
    }

    #[test]
    fn rule_set_with_rule_when_id_is_new_appends_it() {
        // Arrange
        let rule = RedactionRule::new(RedactionRuleId::new("pin").unwrap(), "PIN", "PIN").unwrap();
        let rules = RedactionRuleSet::from_rules(Vec::new()).unwrap();

        // Act
        let extended = rules.with_rule(rule).unwrap();

        // Assert
        assert_eq!(extended.rules().len(), 1);
    }

    #[test]
    fn builtin_rule_secret_when_built_matches_every_candidate() {
        // Arrange and Act
        let builtin = BuiltinRule::secret("pin", "PIN codes", "PIN");

        // Assert
        assert_eq!(builtin.match_check, MatchCheck::AnyMatch);
        assert!(!builtin.is_ip_address);
        assert_eq!(builtin.compile().unwrap().rule_id().as_str(), "pin");
    }

    #[test]
    fn builtin_when_ip_addresses_not_configured_leaves_out_ip_rules() {
        // Arrange and Act
        let rules = RedactionRuleSet::builtin(PersonalDataOptions::default()).unwrap();

        // Assert
        let rule_ids: Vec<&str> = rules
            .rules()
            .iter()
            .map(|rule| rule.rule_id().as_str())
            .collect();
        assert!(!rule_ids.contains(&"ipv4-address"));
        assert!(!rule_ids.contains(&"ipv6-address"));
        assert!(rule_ids.contains(&"email"));
        assert_eq!(rule_ids.len(), BUILTIN_RULES.len() - 2);
    }

    #[test]
    fn builtin_when_ip_addresses_configured_compiles_every_rule_with_a_description() {
        // Arrange and Act
        let rules = builtin_with_ip();

        // Assert
        assert_eq!(rules.rules().len(), BUILTIN_RULES.len());
        assert!(
            rules
                .rules()
                .iter()
                .all(|rule| !rule.description().is_empty())
        );
    }

    #[test]
    fn builtin_rules_when_given_typical_secrets_match_them() {
        // Arrange
        let rules = builtin_with_ip();
        // Sample secrets are split with `concat!` so secret scanners do not flag this file.
        let cases = [
            (
                "aws-access-key-id",
                "key ",
                concat!("AKIA", "IOSFODNN7EXAMPLE"),
                " end",
            ),
            (
                "jwt",
                "t=",
                concat!(
                    "eyJhbGciOiJIUzI1NiJ9",
                    ".",
                    "eyJzdWIiOiIxMjM0In0",
                    ".c2lnbmF0dXJl"
                ),
                " ok",
            ),
            (
                "github-token",
                "",
                concat!("ghp", "_abcdefghijklmnopqrstuvwxyz0123456789"),
                " x",
            ),
            (
                "github-token",
                "",
                concat!("github", "_pat_11ABCDEFG0123456789abcdef_xyz"),
                "",
            ),
            (
                "gitlab-token",
                "",
                concat!("glpat", "-abcdefghij0123456789"),
                " x",
            ),
            (
                "slack-token",
                "",
                concat!("xoxb", "-1234567890-abcdef"),
                " x",
            ),
            (
                "slack-webhook",
                "",
                concat!(
                    "https://hooks.slack.com",
                    "/services/T000/B000/XXXXXXXXXXXXXXXX"
                ),
                "",
            ),
            (
                "stripe-key",
                "",
                concat!("sk_", "live_abcdefghij012345"),
                " x",
            ),
            ("basic-auth", "Authorization: Basic ", "dXNlcjpwYXNz", ""),
            (
                "bearer-token",
                "Authorization: Bearer ",
                "abcdef0123456789abcdef",
                "",
            ),
            ("url-password", "postgres://app:", "hunter22", "@db.local/x"),
            (
                "generic-secret",
                r#"{"api_key": ""#,
                concat!("abc123", "def456"),
                r#""}"#,
            ),
            ("generic-secret", "DB_PASSWORD=", "correcthorse", ""),
            ("email", "mail ", "jane.doe@example.org", " now"),
            ("ipv4-address", "from ", "192.168.10.20", ":80"),
            ("ipv6-address", "from ", "fe80::1ff:fe23:4567:890a", " ok"),
            ("ipv6-address", "mapped ", "::ffff:10.0.0.1", " ok"),
        ];

        // Act and Assert
        for (rule_id, prefix, expected, suffix) in cases {
            let rule = rule_named(&rules, rule_id);
            let text = format!("{prefix}{expected}{suffix}");
            assert_eq!(matched_texts(rule, &text), vec![expected], "rule {rule_id}");
        }
    }

    #[test]
    fn private_key_rule_when_end_line_is_missing_matches_to_the_end() {
        // Arrange
        let rules = builtin_with_ip();
        let rule = rule_named(&rules, "private-key");
        let begin = concat!("-----BEGIN RSA PRIVATE", " KEY-----");
        let end = concat!("-----END RSA PRIVATE", " KEY-----");
        let block = format!("{begin}\nMIIB\n{end}");
        let complete = format!("a\n{block}\nb");
        let truncated_block = concat!("-----BEGIN PRIVATE", " KEY-----\nMIIB");
        let truncated = format!("a\n{truncated_block}");

        // Act
        let complete_matches = matched_texts(rule, &complete);
        let truncated_matches = matched_texts(rule, &truncated);

        // Assert
        assert_eq!(complete_matches, vec![block.as_str()]);
        assert_eq!(truncated_matches, vec![truncated_block]);
    }

    #[test]
    fn ip_rules_when_candidate_is_not_an_address_skip_it() {
        // Arrange
        let rules = builtin_with_ip();
        let ipv4 = rule_named(&rules, "ipv4-address");
        let ipv6 = rule_named(&rules, "ipv6-address");

        // Act and Assert
        assert_eq!(matched_texts(ipv4, "version 999.1.2.3"), Vec::<&str>::new());
        assert_eq!(
            matched_texts(ipv6, "at 10:30:00 use std::fmt"),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn builtin_rules_when_given_plain_prose_match_nothing() {
        // Arrange
        let rules = RedactionRuleSet::builtin(PersonalDataOptions::default()).unwrap();
        let prose = "The token bucket refills at 10:30. Use std::fmt and a password manager.";

        // Act
        let matched = rules
            .rules()
            .iter()
            .any(|rule| rule.matched_ranges(prose).next().is_some());

        // Assert
        assert!(!matched);
    }

    #[test]
    fn marker_ranges_when_text_has_markers_finds_only_well_formed_ones() {
        // Arrange
        let rules = RedactionRuleSet::from_rules(Vec::new()).unwrap();
        let text = "[REDACTED:jwt] [REDACTED:] [REDACTED:Bad] [REDACTED:email]";

        // Act
        let ranges: Vec<_> = rules.marker_ranges(text).collect();

        // Assert
        assert_eq!(ranges, vec![0..14, 42..58]);
    }
}
