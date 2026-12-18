//! The redactor: applies a rule set to text and records where markers were put.

use std::{cmp::Reverse, collections::BTreeSet, ops::Range};

use serde::{Deserialize, Serialize};

use crate::results::redaction::rules::{
    PersonalDataOptions, RedactionRule, RedactionRuleError, RedactionRuleId, RedactionRuleSet,
};

/// Largest input of one redaction call in bytes (4 MiB).
///
/// Larger evidence is rejected rather than cut, because a cut could split a secret so that
/// no rule matches its first half. Split such evidence into chunks first, or store only its
/// hash.
pub const MAX_REDACTION_INPUT_BYTES: usize = 4_194_304;

/// Errors from redaction. They never contain the redacted content.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::redactor::{CanaryAllowlist, RedactionError};
///
/// assert_eq!(
///     CanaryAllowlist::default().with_canary(""),
///     Err(RedactionError::EmptyCanary)
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedactionError {
    /// The input is longer than [`MAX_REDACTION_INPUT_BYTES`].
    #[error(
        "redaction input of {input_bytes} bytes is over the limit of {limit_bytes} bytes; split \
         the evidence into smaller chunks or store only its hash"
    )]
    InputTooLarge {
        /// The input size in bytes.
        input_bytes: usize,
        /// The limit in bytes.
        limit_bytes: usize,
    },
    /// A canary on the allowlist is empty.
    #[error("a canary on the redaction allowlist is empty; pass the exact canary text")]
    EmptyCanary,
}

/// Exact canary strings that are never redacted.
///
/// AI probes plant synthetic canaries (ADR-0045) and the judge must still see them after
/// redaction, so a rule match inside a canary is left alone.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::redactor::CanaryAllowlist;
///
/// let allowlist = CanaryAllowlist::default().with_canary("LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV")?;
/// assert!(allowlist.contains("LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV"));
/// # Ok::<(), luigi_core::results::redaction::redactor::RedactionError>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CanaryAllowlist {
    canaries: BTreeSet<String>,
}

impl CanaryAllowlist {
    /// Returns this allowlist with `canary` added.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionError::EmptyCanary`] when `canary` is empty.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::CanaryAllowlist;
    ///
    /// let allowlist = CanaryAllowlist::default().with_canary("canary-one")?;
    /// assert_eq!(allowlist.len(), 1);
    /// # Ok::<(), luigi_core::results::redaction::redactor::RedactionError>(())
    /// ```
    pub fn with_canary(mut self, canary: impl Into<String>) -> Result<Self, RedactionError> {
        let canary = canary.into();
        if canary.is_empty() {
            return Err(RedactionError::EmptyCanary);
        }
        self.canaries.insert(canary);
        Ok(self)
    }

    /// Whether `text` is exactly one of the canaries.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::CanaryAllowlist;
    ///
    /// assert!(!CanaryAllowlist::default().contains("canary-one"));
    /// ```
    #[must_use]
    pub fn contains(&self, text: &str) -> bool {
        self.canaries.contains(text)
    }

    /// The number of canaries.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::CanaryAllowlist;
    ///
    /// assert_eq!(CanaryAllowlist::default().len(), 0);
    /// ```
    #[must_use]
    pub fn len(&self) -> usize {
        self.canaries.len()
    }

    /// Whether the allowlist has no canaries.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::CanaryAllowlist;
    ///
    /// assert!(CanaryAllowlist::default().is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.canaries.is_empty()
    }
}

/// Where one marker sits in the redacted output, and which rule put it there.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::redactor::Redactor;
///
/// let redacted = Redactor::builtin()?.redact_text("key AKIAIOSFODNN7EXAMPLE")?;
/// let mark = &redacted.redactions()[0];
/// assert_eq!(mark.rule_id().as_str(), "aws-access-key-id");
/// assert_eq!(&redacted.text()[mark.byte_range_in_output()], "[REDACTED:aws-access-key-id]");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionMark {
    rule_id: RedactionRuleId,
    byte_range_in_output: Range<usize>,
}

impl RedactionMark {
    /// The rule that matched.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_text("jane@example.org")?;
    /// assert_eq!(redacted.redactions()[0].rule_id().as_str(), "email");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn rule_id(&self) -> &RedactionRuleId {
        &self.rule_id
    }

    /// The byte range of the marker in the redacted output.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_text("to jane@example.org")?;
    /// assert_eq!(redacted.redactions()[0].byte_range_in_output(), 3..19);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn byte_range_in_output(&self) -> Range<usize> {
        self.byte_range_in_output.clone()
    }
}

/// Text after redaction plus the marks that say what was replaced.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::redactor::Redactor;
///
/// let redacted = Redactor::builtin()?.redact_text("password=hunter2hunter2")?;
/// assert_eq!(redacted.text(), "password=[REDACTED:generic-secret]");
/// assert!(redacted.is_redacted());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedText {
    text: String,
    redactions: Vec<RedactionMark>,
}

impl RedactedText {
    /// The redacted text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// assert_eq!(Redactor::builtin()?.redact_text("plain")?.text(), "plain");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The marks, in output order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// assert!(Redactor::builtin()?.redact_text("plain")?.redactions().is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn redactions(&self) -> &[RedactionMark] {
        &self.redactions
    }

    /// Whether anything was redacted.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// assert!(!Redactor::builtin()?.redact_text("plain")?.is_redacted());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn is_redacted(&self) -> bool {
        !self.redactions.is_empty()
    }

    /// Splits into the text and the marks.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let (text, marks) = Redactor::builtin()?.redact_text("plain")?.into_parts();
    /// assert_eq!((text.as_str(), marks.len()), ("plain", 0));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_parts(self) -> (String, Vec<RedactionMark>) {
        (self.text, self.redactions)
    }
}

/// One range to replace, with the rule that names it.
struct PlannedRedaction<'rules> {
    range: Range<usize>,
    rule_priority: usize,
    rule: &'rules RedactionRule,
}

/// Applies a rule set to text, leaving canaries and existing markers alone.
///
/// It is pure and `Send + Sync`: build it once per run and share it.
///
/// # Examples
///
/// ```
/// use luigi_core::results::redaction::redactor::{CanaryAllowlist, Redactor};
/// use luigi_core::results::redaction::rules::{PersonalDataOptions, RedactionRuleSet};
///
/// let canary = "LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV";
/// let redactor = Redactor::new(
///     RedactionRuleSet::builtin(PersonalDataOptions::default())?,
///     CanaryAllowlist::default().with_canary(canary)?,
/// );
/// let redacted = redactor.redact_text(&format!("token={canary} AKIAIOSFODNN7EXAMPLE"))?;
/// assert_eq!(redacted.text(), format!("token={canary} [REDACTED:aws-access-key-id]"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Redactor {
    rules: RedactionRuleSet,
    allowlist: CanaryAllowlist,
}

impl Redactor {
    /// Creates a redactor from rules and a canary allowlist.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::{CanaryAllowlist, Redactor};
    /// use luigi_core::results::redaction::rules::RedactionRuleSet;
    ///
    /// let redactor = Redactor::new(RedactionRuleSet::from_rules(Vec::new())?, CanaryAllowlist::default());
    /// assert_eq!(redactor.redact_text("AKIAIOSFODNN7EXAMPLE")?.text(), "AKIAIOSFODNN7EXAMPLE");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn new(rules: RedactionRuleSet, allowlist: CanaryAllowlist) -> Self {
        Self { rules, allowlist }
    }

    /// A redactor with the built-in rules (no IP addresses) and no canaries.
    ///
    /// # Errors
    ///
    /// Returns a [`RedactionRuleError`] only if a built-in rule fails to compile, which the unit tests rule out.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_text("mail jane@example.org")?;
    /// assert_eq!(redacted.text(), "mail [REDACTED:email]");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn builtin() -> Result<Self, RedactionRuleError> {
        RedactionRuleSet::builtin(PersonalDataOptions::default())
            .map(|rules| Self::new(rules, CanaryAllowlist::default()))
    }

    /// The rules in use.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// assert!(!Redactor::builtin()?.rules().rules().is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn rules(&self) -> &RedactionRuleSet {
        &self.rules
    }

    /// Replaces every rule match in `text` with `[REDACTED:<rule_id>]`.
    ///
    /// Overlapping matches become one marker, named by the match that starts first (then by
    /// rule order). Canaries on the allowlist and existing markers are never replaced, so
    /// redacting twice gives the same text as redacting once.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionError::InputTooLarge`] when `text` is longer than
    /// [`MAX_REDACTION_INPUT_BYTES`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::redaction::redactor::Redactor;
    ///
    /// let redacted = Redactor::builtin()?.redact_text("Authorization: Bearer abcdef0123456789abcdef")?;
    /// assert_eq!(redacted.text(), "Authorization: Bearer [REDACTED:bearer-token]");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn redact_text(&self, text: &str) -> Result<RedactedText, RedactionError> {
        if text.len() > MAX_REDACTION_INPUT_BYTES {
            return Err(RedactionError::InputTooLarge {
                input_bytes: text.len(),
                limit_bytes: MAX_REDACTION_INPUT_BYTES,
            });
        }
        let planned = self.plan_redactions(text);
        let mut output = String::with_capacity(text.len());
        let mut redactions = Vec::with_capacity(planned.len());
        let mut cursor = 0;
        for redaction in planned {
            output.push_str(text.get(cursor..redaction.range.start).unwrap_or_default());
            let marker_start = output.len();
            output.push_str(&redaction.rule.rule_id().marker());
            redactions.push(RedactionMark {
                rule_id: redaction.rule.rule_id().clone(),
                byte_range_in_output: marker_start..output.len(),
            });
            cursor = redaction.range.end;
        }
        output.push_str(text.get(cursor..).unwrap_or_default());
        Ok(RedactedText {
            text: output,
            redactions,
        })
    }

    /// The sorted, non-overlapping ranges to replace in `text`.
    fn plan_redactions(&self, text: &str) -> Vec<PlannedRedaction<'_>> {
        let protected = self.protected_ranges(text);
        let mut candidates = Vec::new();
        for (rule_priority, rule) in self.rules.rules().iter().enumerate() {
            for range in rule.matched_ranges(text) {
                for piece in subtract_ranges(range, &protected) {
                    candidates.push(PlannedRedaction {
                        range: piece,
                        rule_priority,
                        rule,
                    });
                }
            }
        }
        candidates.sort_by_key(|candidate| {
            (
                candidate.range.start,
                candidate.rule_priority,
                Reverse(candidate.range.end),
            )
        });
        let mut planned: Vec<PlannedRedaction<'_>> = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if let Some(previous) = planned.last_mut()
                && candidate.range.start < previous.range.end
            {
                previous.range.end = previous.range.end.max(candidate.range.end);
            } else {
                planned.push(candidate);
            }
        }
        planned
    }

    /// Sorted, merged ranges that are never redacted: canaries and existing markers.
    fn protected_ranges(&self, text: &str) -> Vec<Range<usize>> {
        let mut ranges: Vec<Range<usize>> = self
            .allowlist
            .canaries
            .iter()
            .flat_map(|canary| {
                text.match_indices(canary.as_str())
                    .map(|(start, found)| start..start.saturating_add(found.len()))
            })
            .chain(self.rules.marker_ranges(text))
            .collect();
        ranges.sort_by_key(|range| (range.start, range.end));
        let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            if let Some(previous) = merged.last_mut()
                && range.start <= previous.end
            {
                previous.end = previous.end.max(range.end);
            } else {
                merged.push(range);
            }
        }
        merged
    }
}

/// The parts of `range` outside the sorted, non-overlapping `protected` ranges.
fn subtract_ranges(range: Range<usize>, protected: &[Range<usize>]) -> Vec<Range<usize>> {
    let first_relevant = protected.partition_point(|guard| guard.end <= range.start);
    let mut pieces = Vec::new();
    let mut cursor = range.start;
    for guard in protected
        .get(first_relevant..)
        .unwrap_or_default()
        .iter()
        .take_while(|guard| guard.start < range.end)
    {
        if guard.start > cursor {
            pieces.push(cursor..guard.start);
        }
        cursor = cursor.max(guard.end);
    }
    if cursor < range.end {
        pieces.push(cursor..range.end);
    }
    pieces
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use proptest::prelude::*;

    use super::*;

    const CANARY: &str = "LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV";

    /// Built once: compiling the rules for every proptest case would be slow.
    static BUILTIN: LazyLock<Redactor> = LazyLock::new(|| Redactor::builtin().unwrap());

    /// Built once, like [`BUILTIN`].
    static WITH_IP_ADDRESSES: LazyLock<Redactor> = LazyLock::new(|| {
        Redactor::new(
            RedactionRuleSet::builtin(PersonalDataOptions {
                should_redact_ip_addresses: true,
            })
            .unwrap(),
            CanaryAllowlist::default(),
        )
    });

    fn builtin() -> &'static Redactor {
        &BUILTIN
    }

    fn with_ip_addresses() -> &'static Redactor {
        &WITH_IP_ADDRESSES
    }

    fn rule(rule_id: &str, pattern: &str) -> RedactionRule {
        RedactionRule::new(RedactionRuleId::new(rule_id).unwrap(), rule_id, pattern).unwrap()
    }

    #[test]
    fn canary_allowlist_when_two_canaries_are_added_counts_them() {
        // Arrange
        let empty = CanaryAllowlist::default();

        // Act
        let allowlist = CanaryAllowlist::default()
            .with_canary("canary-one")
            .unwrap()
            .with_canary("canary-two")
            .unwrap();

        // Assert
        assert_eq!(allowlist.len(), 2);
        assert!(!allowlist.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
    }

    #[test]
    fn redact_text_when_text_has_no_secret_returns_it_unchanged() {
        // Arrange
        let text = "The attempt finished in 120 ms with outcome ControlHeld.";

        // Act
        let redacted = builtin().redact_text(text).unwrap();

        // Assert
        assert_eq!(redacted.text(), text);
        assert!(!redacted.is_redacted());
    }

    #[test]
    fn redact_text_when_secrets_present_replaces_them_and_marks_output_ranges() {
        // Arrange
        let text = "id AKIAIOSFODNN7EXAMPLE mail jane@example.org end";

        // Act
        let redacted = builtin().redact_text(text).unwrap();

        // Assert
        assert!(redacted.is_redacted());
        assert_eq!(
            redacted.text(),
            "id [REDACTED:aws-access-key-id] mail [REDACTED:email] end"
        );
        let marks: Vec<(&str, &str)> = redacted
            .redactions()
            .iter()
            .map(|mark| {
                (
                    mark.rule_id().as_str(),
                    &redacted.text()[mark.byte_range_in_output()],
                )
            })
            .collect();
        assert_eq!(
            marks,
            vec![
                ("aws-access-key-id", "[REDACTED:aws-access-key-id]"),
                ("email", "[REDACTED:email]"),
            ]
        );
    }

    #[test]
    fn redact_text_when_matches_overlap_writes_one_marker_named_by_first_start() {
        // Arrange
        let rules =
            RedactionRuleSet::from_rules(vec![rule("short", "bc"), rule("long", "abcd")]).unwrap();
        let redactor = Redactor::new(rules, CanaryAllowlist::default());

        // Act
        let redacted = redactor.redact_text("xabcdx").unwrap();

        // Assert
        assert_eq!(redacted.text(), "x[REDACTED:long]x");
        assert_eq!(redacted.redactions().len(), 1);
    }

    #[test]
    fn redact_text_when_matches_touch_writes_one_marker_each() {
        // Arrange
        let rules =
            RedactionRuleSet::from_rules(vec![rule("left", "ab"), rule("right", "cd")]).unwrap();
        let redactor = Redactor::new(rules, CanaryAllowlist::default());

        // Act
        let redacted = redactor.redact_text("xabcdx").unwrap();

        // Assert
        assert_eq!(redacted.text(), "x[REDACTED:left][REDACTED:right]x");
        assert_eq!(redacted.redactions().len(), 2);
    }

    #[test]
    fn redact_text_when_matches_start_together_uses_rule_order_and_longest_reach() {
        // Arrange
        let rules = RedactionRuleSet::from_rules(vec![rule("first", "ab"), rule("second", "abcd")])
            .unwrap();
        let redactor = Redactor::new(rules, CanaryAllowlist::default());

        // Act
        let redacted = redactor.redact_text("abcde").unwrap();

        // Assert
        assert_eq!(redacted.text(), "[REDACTED:first]e");
    }

    #[test]
    fn redact_text_when_match_equals_a_canary_keeps_the_canary() {
        // Arrange
        let redactor = Redactor::new(
            RedactionRuleSet::builtin(PersonalDataOptions::default()).unwrap(),
            CanaryAllowlist::default().with_canary(CANARY).unwrap(),
        );
        let text = format!("api_key={CANARY}");

        // Act
        let redacted = redactor.redact_text(&text).unwrap();

        // Assert
        assert_eq!(redacted.text(), text);
    }

    #[test]
    fn redact_text_when_match_wraps_a_canary_redacts_only_around_it() {
        // Arrange
        let rules = RedactionRuleSet::from_rules(vec![rule("wrapper", "<[^>]+>")]).unwrap();
        let allowlist = CanaryAllowlist::default()
            .with_canary("CAN")
            .unwrap()
            .with_canary("ARY")
            .unwrap();
        let redactor = Redactor::new(rules, allowlist);

        // Act
        let redacted = redactor.redact_text("<aCANARYb> <CANARY>").unwrap();

        // Assert
        assert_eq!(
            redacted.text(),
            "[REDACTED:wrapper]CANARY[REDACTED:wrapper] [REDACTED:wrapper]CANARY[REDACTED:wrapper]"
        );
    }

    #[test]
    fn redact_text_when_canaries_overlap_protects_their_union() {
        // Arrange
        let rules = RedactionRuleSet::from_rules(vec![rule("letters", "[a-z]+")]).unwrap();
        let allowlist = CanaryAllowlist::default()
            .with_canary("abc")
            .unwrap()
            .with_canary("cde")
            .unwrap()
            .with_canary("zz")
            .unwrap();
        let redactor = Redactor::new(rules, allowlist);

        // Act
        let redacted = redactor.redact_text("abcdef zz").unwrap();

        // Assert
        assert_eq!(redacted.text(), "abcde[REDACTED:letters] zz");
    }

    #[test]
    fn redact_text_when_input_has_markers_leaves_them_alone() {
        // Arrange
        let text = "postgres://app:[REDACTED:url-password]@db/x";

        // Act
        let redacted = builtin().redact_text(text).unwrap();

        // Assert
        assert_eq!(redacted.text(), text);
        assert!(!redacted.is_redacted());
    }

    #[test]
    fn redact_text_when_ip_addresses_configured_redacts_both_families() {
        // Arrange
        let text = "client 10.1.2.3 and fe80::1 connected";

        // Act
        let redacted = with_ip_addresses().redact_text(text).unwrap();

        // Assert
        assert_eq!(
            redacted.text(),
            "client [REDACTED:ipv4-address] and [REDACTED:ipv6-address] connected"
        );
    }

    #[test]
    fn redact_text_when_input_is_too_large_is_rejected_without_content() {
        // Arrange
        let text = "a".repeat(MAX_REDACTION_INPUT_BYTES + 1);

        // Act
        let error = builtin().redact_text(&text).unwrap_err();

        // Assert
        assert_eq!(
            error,
            RedactionError::InputTooLarge {
                input_bytes: MAX_REDACTION_INPUT_BYTES + 1,
                limit_bytes: MAX_REDACTION_INPUT_BYTES,
            }
        );
        assert!(error.to_string().contains("split the evidence"));
    }

    #[test]
    fn redact_text_when_input_is_exactly_the_limit_is_accepted() {
        // Arrange
        let text = "a".repeat(MAX_REDACTION_INPUT_BYTES);

        // Act
        let redacted = builtin().redact_text(&text);

        // Assert
        assert!(redacted.is_ok());
    }

    #[test]
    fn redacted_text_when_debugged_or_serialized_never_shows_the_secret() {
        // Arrange
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let redacted = builtin().redact_text(&format!("key {secret}")).unwrap();

        // Act
        let debug = format!("{redacted:?}");
        let json = serde_json::to_string(&redacted).unwrap();

        // Assert
        assert!(!debug.contains(secret));
        assert!(!json.contains(secret));
        assert_eq!(
            serde_json::from_str::<RedactedText>(&json).unwrap(),
            redacted
        );
    }

    #[test]
    fn redacted_text_into_parts_returns_text_and_marks() {
        // Arrange
        let redacted = builtin().redact_text("to jane@example.org").unwrap();

        // Act
        let (text, marks) = redacted.into_parts();

        // Assert
        assert_eq!(text, "to [REDACTED:email]");
        assert_eq!(marks.len(), 1);
    }

    #[test]
    fn canary_allowlist_when_empty_canary_given_is_rejected() {
        // Arrange
        let allowlist = CanaryAllowlist::default();

        // Act
        let error = allowlist.with_canary("").unwrap_err();

        // Assert
        assert_eq!(error, RedactionError::EmptyCanary);
        assert!(error.to_string().contains("exact canary"));
    }

    #[test]
    fn canary_allowlist_when_canaries_added_counts_and_finds_them() {
        // Arrange and Act
        let allowlist = CanaryAllowlist::default()
            .with_canary(CANARY)
            .unwrap()
            .with_canary(CANARY)
            .unwrap();

        // Assert
        assert_eq!(allowlist.len(), 1);
        assert!(!allowlist.is_empty());
        assert!(allowlist.contains(CANARY));
        assert!(!allowlist.contains("LUIGI-CANARY"));
    }

    #[test]
    fn redactor_rules_when_builtin_exposes_the_rule_set() {
        // Arrange and Act
        let redactor = builtin();

        // Assert
        assert!(
            redactor
                .rules()
                .rules()
                .iter()
                .any(|rule| rule.rule_id().as_str() == "jwt")
        );
    }

    #[test]
    fn subtract_ranges_when_guards_cover_parts_returns_the_rest() {
        // Arrange
        let protected = [0..2, 4..6, 8..9, 20..30];

        // Act
        let pieces = subtract_ranges(1..10, &protected);

        // Assert
        assert_eq!(pieces, vec![2..4, 6..8, 9..10]);
    }

    /// Secrets that the built-in rules must always find, built from random parts.
    fn generated_secret() -> impl Strategy<Value = String> {
        prop_oneof![
            "[A-Z2-7]{16}".prop_map(|tail| format!("AKIA{tail}")),
            "[A-Za-z0-9]{36}".prop_map(|tail| format!("ghp_{tail}")),
            "[A-Za-z0-9]{20,30}".prop_map(|tail| format!("glpat-{tail}")),
            "[A-Za-z0-9]{10,30}".prop_map(|tail| format!("xoxb-{tail}")),
            "[A-Za-z0-9]{10,30}".prop_map(|tail| format!("sk_live_{tail}")),
            (
                "[A-Za-z0-9_-]{4,20}",
                "[A-Za-z0-9_-]{4,20}",
                "[A-Za-z0-9_-]{0,20}"
            )
                .prop_map(|(head, body, sig)| format!("eyJ{head}.eyJ{body}.{sig}")),
            "[A-Za-z0-9]{16,30}".prop_map(|token| format!("Bearer {token}")),
            "[A-Za-z0-9]{6,20}".prop_map(|value| format!("password={value}")),
            "[A-Za-z0-9]{6,20}".prop_map(|value| format!("https://user:{value}@host.example")),
            ("[a-z]{1,10}", "[a-z]{1,10}")
                .prop_map(|(user, domain)| format!("{user}@{domain}.example")),
            "[A-Za-z0-9+/\n]{4,40}".prop_map(|body| format!(
                "-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"
            )),
        ]
    }

    /// Filler text that matches no rule on its own.
    fn filler() -> impl Strategy<Value = String> {
        "[ .,!?\n]{1,3}[a-z ]{0,12}[ .,!?\n]{1,3}"
    }

    proptest! {
        #[test]
        fn redact_text_when_secrets_embedded_never_outputs_any_rule_match(
            parts in proptest::collection::vec((filler(), generated_secret()), 1..5),
        ) {
            // Arrange
            let redactor = builtin();
            let text: String = parts
                .iter()
                .flat_map(|(gap, secret)| [gap.as_str(), secret.as_str()])
                .collect();
            let input_matches: Vec<String> = redactor
                .rules()
                .rules()
                .iter()
                .flat_map(|rule| rule.matched_ranges(&text).map(|range| text[range].to_owned()).collect::<Vec<_>>())
                .collect();

            // Act
            let redacted = redactor.redact_text(&text).unwrap();

            // Assert
            prop_assert!(!input_matches.is_empty());
            for found in &input_matches {
                prop_assert!(!redacted.text().contains(found.as_str()), "leaked {found:?}");
            }
        }

        #[test]
        fn redact_text_when_applied_twice_equals_applying_once(
            parts in proptest::collection::vec((filler(), generated_secret()), 0..5),
            tail in filler(),
        ) {
            // Arrange
            let redactor = with_ip_addresses();
            let text: String = parts
                .iter()
                .flat_map(|(gap, secret)| [gap.as_str(), secret.as_str()])
                .chain(std::iter::once(tail.as_str()))
                .collect();

            // Act
            let once = redactor.redact_text(&text).unwrap();
            let twice = redactor.redact_text(once.text()).unwrap();

            // Assert
            prop_assert_eq!(twice.text(), once.text());
            prop_assert!(!twice.is_redacted());
        }

        #[test]
        fn redact_text_when_text_has_no_secret_is_unchanged(text in "[A-Za-z .,!?\n]{0,200}") {
            // Arrange
            let redactor = builtin();

            // Act
            let redacted = redactor.redact_text(&text).unwrap();

            // Assert
            prop_assert_eq!(redacted.text(), text.as_str());
            prop_assert!(redacted.redactions().is_empty());
        }

        #[test]
        fn redact_text_marks_when_read_back_point_at_their_markers(
            parts in proptest::collection::vec((filler(), generated_secret()), 0..5),
        ) {
            // Arrange
            let text: String = parts
                .iter()
                .flat_map(|(gap, secret)| [gap.as_str(), secret.as_str()])
                .collect();

            // Act
            let redacted = builtin().redact_text(&text).unwrap();

            // Assert
            for mark in redacted.redactions() {
                prop_assert_eq!(
                    &redacted.text()[mark.byte_range_in_output()],
                    mark.rule_id().marker()
                );
            }
        }
    }
}
