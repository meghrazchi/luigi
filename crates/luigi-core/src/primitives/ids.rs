//! ULID and slug newtype identifiers plus the `IdSourcePort`.
//!
//! Identifiers are newtypes so that a run ID can never be passed where an
//! attempt ID is expected. ULIDs come only through [`IdSourcePort`], which keeps
//! the domain core free of randomness and of the system clock (ADR-0010).

use std::{borrow::Cow, fmt, str::FromStr};

use schemars::{JsonSchema, Schema, SchemaGenerator};

/// Pattern shared by every slug identifier.
const SLUG_PATTERN: &str = "^[a-z0-9](?:[a-z0-9.-]{0,94}[a-z0-9])?$";
/// Pattern of a ULID in Crockford base32.
const ULID_PATTERN: &str = "^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{26}$";
/// Pattern of a category identifier.
const CATEGORY_PATTERN: &str = "^[0-9]{2}-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$";
/// Pattern of a plan identifier.
const PLAN_PATTERN: &str =
    "^[0-9]{2}-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?/[0-9]{2}-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$";
/// Longest slug in bytes.
const SLUG_MAX_BYTES: usize = 96;

/// Source of fresh ULIDs.
///
/// The domain core never reads the clock or a random generator itself. The fake
/// lives in `luigi-test-support`; a real adapter arrives in a later phase.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::IdSourcePort;
///
/// struct Fixed;
/// impl IdSourcePort for Fixed {
///     fn next_ulid(&self) -> ulid::Ulid {
///         ulid::Ulid::from_parts(1, 2)
///     }
/// }
/// assert_eq!(Fixed.next_ulid(), ulid::Ulid::from_parts(1, 2));
/// ```
pub trait IdSourcePort: Send + Sync {
    /// Returns the next ULID.
    fn next_ulid(&self) -> ulid::Ulid;
}

/// Error returned when an identifier string is malformed.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::{IdParseError, ScenarioId};
///
/// let error = ScenarioId::new("Not A Slug").unwrap_err();
/// assert!(matches!(error, IdParseError::InvalidSlug { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdParseError {
    /// The text is not a valid ULID.
    #[error("invalid {kind} {input:?}: not a ULID ({reason})")]
    InvalidUlid {
        /// Name of the identifier type.
        kind: &'static str,
        /// The rejected input.
        input: String,
        /// Why the ULID decoder rejected it.
        reason: String,
    },
    /// The text is not a valid slug.
    #[error(
        "invalid {kind} {input:?}: expected 1 to 96 chars of [a-z0-9.-] starting and ending with [a-z0-9]"
    )]
    InvalidSlug {
        /// Name of the identifier type.
        kind: &'static str,
        /// The rejected input.
        input: String,
    },
    /// The text is not a valid category identifier.
    #[error("invalid {kind} {input:?}: expected NN-slug")]
    InvalidCategoryId {
        /// Name of the identifier type.
        kind: &'static str,
        /// The rejected input.
        input: String,
    },
    /// The text is not a valid plan identifier.
    #[error("invalid {kind} {input:?}: expected NN-category/NN-plan")]
    InvalidPlanId {
        /// Name of the identifier type.
        kind: &'static str,
        /// The rejected input.
        input: String,
    },
}

/// Builds a string-typed JSON Schema with an optional pattern.
fn string_schema(pattern: &str) -> Schema {
    schemars::json_schema!({ "type": "string", "pattern": pattern })
}

macro_rules! ulid_id {
    ($name:ident, $what:literal) => {
        #[doc = concat!(
            "Identifier of a ", $what, ", a ULID shown as 26 Crockford base32 characters.\n\n",
            "# Examples\n\n```\nuse luigi_core::primitives::ids::", stringify!($name), ";\n\n",
            "let id: ", stringify!($name), " = \"01ARZ3NDEKTSV4RRFFQ69G5FAV\".parse()?;\n",
            "assert_eq!(id.to_string(), \"01ARZ3NDEKTSV4RRFFQ69G5FAV\");\n",
            "# Ok::<(), luigi_core::primitives::ids::IdParseError>(())\n```"
        )]
        #[derive(
            Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
        )]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(ulid::Ulid);

        impl $name {
            #[doc = concat!(
                "Wraps an existing ULID.\n\n# Examples\n\n```\n",
                "use luigi_core::primitives::ids::", stringify!($name), ";\n\n",
                "let id = ", stringify!($name), "::from_ulid(ulid::Ulid::from_parts(1, 2));\n",
                "assert_eq!(id.as_ulid(), ulid::Ulid::from_parts(1, 2));\n```"
            )]
            #[must_use]
            pub const fn from_ulid(ulid: ulid::Ulid) -> Self {
                Self(ulid)
            }

            #[doc = concat!(
                "Returns the wrapped ULID.\n\n# Examples\n\n```\n",
                "use luigi_core::primitives::ids::", stringify!($name), ";\n\n",
                "let id = ", stringify!($name), "::from_ulid(ulid::Ulid::from_parts(3, 4));\n",
                "assert_eq!(id.as_ulid(), ulid::Ulid::from_parts(3, 4));\n```"
            )]
            #[must_use]
            pub const fn as_ulid(self) -> ulid::Ulid {
                self.0
            }

            #[doc = concat!(
                "Generates a fresh identifier from an ID source.\n\n# Examples\n\n```\n",
                "use luigi_core::primitives::ids::{IdSourcePort, ", stringify!($name), "};\n\n",
                "struct Fixed;\n",
                "impl IdSourcePort for Fixed {\n",
                "    fn next_ulid(&self) -> ulid::Ulid {\n",
                "        ulid::Ulid::from_parts(5, 6)\n",
                "    }\n}\n",
                "let id = ", stringify!($name), "::generate(&Fixed);\n",
                "assert_eq!(id.as_ulid(), ulid::Ulid::from_parts(5, 6));\n```"
            )]
            #[must_use]
            pub fn generate(source: &dyn IdSourcePort) -> Self {
                Self(source.next_ulid())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}", self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                ulid::Ulid::from_string(text).map(Self).map_err(|decode| {
                    IdParseError::InvalidUlid {
                        kind: stringify!($name),
                        input: text.to_owned(),
                        reason: decode.to_string(),
                    }
                })
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdParseError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                value.parse()
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.to_string()
            }
        }

        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                Cow::Borrowed(stringify!($name))
            }

            fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
                string_schema(ULID_PATTERN)
            }
        }
    };
}

ulid_id!(RunId, "run");
ulid_id!(AttemptId, "scenario attempt");
ulid_id!(EvidenceId, "piece of evidence");
ulid_id!(VerdictId, "verdict");
ulid_id!(FindingId, "finding");
ulid_id!(TargetInstanceId, "running target instance");
ulid_id!(EventId, "run event");
ulid_id!(AuditId, "audit log entry");

/// Returns true for the characters allowed at either end of a slug.
const fn is_slug_edge(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

/// Returns true when `text` follows the slug rule.
fn is_valid_slug(text: &str) -> bool {
    let bytes = text.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    bytes.len() <= SLUG_MAX_BYTES
        && is_slug_edge(*first)
        && is_slug_edge(*last)
        && bytes
            .iter()
            .all(|byte| is_slug_edge(*byte) || *byte == b'.' || *byte == b'-')
}

macro_rules! slug_id {
    ($name:ident, $what:literal) => {
        #[doc = concat!(
            "Identifier of a ", $what, ", a slug of 1 to 96 characters from `[a-z0-9.-]`, ",
            "starting and ending with `[a-z0-9]`.\n\n",
            "# Examples\n\n```\nuse luigi_core::primitives::ids::", stringify!($name), ";\n\n",
            "let id = ", stringify!($name), "::new(\"example-1\")?;\n",
            "assert_eq!(id.as_str(), \"example-1\");\n",
            "# Ok::<(), luigi_core::primitives::ids::IdParseError>(())\n```"
        )]
        #[derive(
            Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
        )]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            #[doc = concat!(
                "Creates an identifier from a slug.\n\n# Errors\n\n",
                "Returns [`IdParseError::InvalidSlug`] when the value breaks the slug rule.\n\n",
                "# Examples\n\n```\nuse luigi_core::primitives::ids::", stringify!($name), ";\n\n",
                "assert!(", stringify!($name), "::new(\"ok-1\").is_ok());\n",
                "assert!(", stringify!($name), "::new(\"-bad\").is_err());\n```"
            )]
            pub fn new(value: impl Into<String>) -> Result<Self, IdParseError> {
                let value = value.into();
                if is_valid_slug(&value) {
                    Ok(Self(value))
                } else {
                    Err(IdParseError::InvalidSlug {
                        kind: stringify!($name),
                        input: value,
                    })
                }
            }

            #[doc = concat!(
                "Returns the slug text.\n\n# Examples\n\n```\n",
                "use luigi_core::primitives::ids::", stringify!($name), ";\n\n",
                "assert_eq!(", stringify!($name), "::new(\"abc\")?.as_str(), \"abc\");\n",
                "# Ok::<(), luigi_core::primitives::ids::IdParseError>(())\n```"
            )]
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                Self::new(text)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdParseError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                Cow::Borrowed(stringify!($name))
            }

            fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
                string_schema(SLUG_PATTERN)
            }
        }
    };
}

slug_id!(ScenarioId, "scenario");
slug_id!(ControlId, "control");
slug_id!(ProbeId, "probe");
slug_id!(VariantId, "probe variant");
slug_id!(TechniqueId, "attack technique");
slug_id!(TargetId, "target");
slug_id!(DefenseSettingId, "defense setting");
slug_id!(DefenseSwitchName, "defense switch");
slug_id!(SandboxProfileName, "sandbox profile");

impl DefenseSettingId {
    /// The reserved setting that means "the target as deployed".
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::DefenseSettingId;
    ///
    /// assert_eq!(DefenseSettingId::as_deployed().as_str(), "as-deployed");
    /// ```
    #[must_use]
    pub fn as_deployed() -> Self {
        Self("as-deployed".to_owned())
    }
}

impl VariantId {
    /// The reserved variant used when a probe has no variants.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::VariantId;
    ///
    /// assert_eq!(VariantId::default_variant().as_str(), "default");
    /// ```
    #[must_use]
    pub fn default_variant() -> Self {
        Self("default".to_owned())
    }
}

impl ProbeId {
    /// The reserved probe that stands for a scenario without separate probes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::ProbeId;
    ///
    /// assert_eq!(ProbeId::whole_scenario().as_str(), "scenario");
    /// ```
    #[must_use]
    pub fn whole_scenario() -> Self {
        Self("scenario".to_owned())
    }
}

impl TargetId {
    /// The reserved target of the per-run model guest (ADR-0068 d), which routes to the model
    /// image.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// assert_eq!(TargetId::model_server().as_str(), "model-server");
    /// ```
    #[must_use]
    pub fn model_server() -> Self {
        Self(crate::execution::guest_routing::MODEL_SERVER_TARGET_ID.to_owned())
    }
}

impl SandboxProfileName {
    /// The reserved limits profile of the per-run model guest (ADR-0068 d).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::SandboxProfileName;
    ///
    /// assert_eq!(SandboxProfileName::model_server().as_str(), "model-server");
    /// ```
    #[must_use]
    pub fn model_server() -> Self {
        Self(crate::execution::guest_routing::MODEL_SERVER_TARGET_ID.to_owned())
    }
}

/// Returns true for `NN-slug` where the slug is `[a-z0-9-]+` and neither starts nor ends with `-`.
fn is_numbered_slug(text: &str) -> bool {
    let Some((digits, rest)) = text.as_bytes().split_at_checked(2) else {
        return false;
    };
    let Some((dash, slug)) = rest.split_first() else {
        return false;
    };
    digits.iter().all(u8::is_ascii_digit)
        && *dash == b'-'
        && slug.first().is_some_and(|byte| *byte != b'-')
        && slug.last().is_some_and(|byte| *byte != b'-')
        && slug.iter().all(|byte| is_slug_edge(*byte) || *byte == b'-')
}

/// Reads the two leading digits of an already validated `NN-slug` text.
fn leading_number(text: &str) -> u8 {
    text.bytes().take(2).fold(0_u8, |total, digit| {
        total
            .saturating_mul(10)
            .saturating_add(digit.saturating_sub(b'0'))
    })
}

/// Identifier of a plan category such as `21-ai-ml-llm`.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::CategoryId;
///
/// let id: CategoryId = "21-ai-ml-llm".parse()?;
/// assert_eq!(id.number(), 21);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct CategoryId(String);

impl CategoryId {
    /// Creates a category identifier.
    ///
    /// # Errors
    ///
    /// Returns [`IdParseError::InvalidCategoryId`] unless the value is `NN-slug`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::CategoryId;
    ///
    /// assert!(CategoryId::new("01-recon").is_ok());
    /// assert!(CategoryId::new("1-recon").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, IdParseError> {
        let value = value.into();
        if is_numbered_slug(&value) {
            Ok(Self(value))
        } else {
            Err(IdParseError::InvalidCategoryId {
                kind: "CategoryId",
                input: value,
            })
        }
    }

    /// Returns the identifier text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::CategoryId;
    ///
    /// assert_eq!(CategoryId::new("21-ai-ml-llm")?.as_str(), "21-ai-ml-llm");
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the category number, the two leading digits.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::CategoryId;
    ///
    /// assert_eq!(CategoryId::new("07-web")?.number(), 7);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn number(&self) -> u8 {
        leading_number(&self.0)
    }
}

impl fmt::Display for CategoryId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for CategoryId {
    type Err = IdParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl TryFrom<String> for CategoryId {
    type Error = IdParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<CategoryId> for String {
    fn from(value: CategoryId) -> Self {
        value.0
    }
}

impl JsonSchema for CategoryId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("CategoryId")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        string_schema(CATEGORY_PATTERN)
    }
}

/// Identifier of an attack plan such as `21-ai-ml-llm/01-direct-prompt-injection`.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::PlanId;
///
/// let id: PlanId = "21-ai-ml-llm/01-direct-prompt-injection".parse()?;
/// assert_eq!(id.plan_number(), 1);
/// assert_eq!(id.category_id().number(), 21);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct PlanId(String);

impl PlanId {
    /// Creates a plan identifier.
    ///
    /// # Errors
    ///
    /// Returns [`IdParseError::InvalidPlanId`] unless the value is `NN-category/NN-plan`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::PlanId;
    ///
    /// assert!(PlanId::new("01-recon/02-dns").is_ok());
    /// assert!(PlanId::new("01-recon").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, IdParseError> {
        let value = value.into();
        let valid = value
            .split_once('/')
            .is_some_and(|(category, plan)| is_numbered_slug(category) && is_numbered_slug(plan));
        if valid {
            Ok(Self(value))
        } else {
            Err(IdParseError::InvalidPlanId {
                kind: "PlanId",
                input: value,
            })
        }
    }

    /// Returns the identifier text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::PlanId;
    ///
    /// assert_eq!(PlanId::new("01-recon/02-dns")?.as_str(), "01-recon/02-dns");
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the category part as a [`CategoryId`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::PlanId;
    ///
    /// let id = PlanId::new("01-recon/02-dns")?;
    /// assert_eq!(id.category_id().as_str(), "01-recon");
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn category_id(&self) -> CategoryId {
        let category = self
            .0
            .split_once('/')
            .map_or(self.0.as_str(), |(category, _)| category);
        CategoryId(category.to_owned())
    }

    /// Returns the plan number within its category, the two leading digits of the plan part.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::PlanId;
    ///
    /// assert_eq!(PlanId::new("01-recon/02-dns")?.plan_number(), 2);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn plan_number(&self) -> u8 {
        leading_number(self.file_stem())
    }

    /// Returns the plan part, which is the file name without `.md`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::PlanId;
    ///
    /// assert_eq!(PlanId::new("01-recon/02-dns")?.file_stem(), "02-dns");
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn file_stem(&self) -> &str {
        self.0.split_once('/').map_or("", |(_, plan)| plan)
    }
}

impl fmt::Display for PlanId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for PlanId {
    type Err = IdParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl TryFrom<String> for PlanId {
    type Error = IdParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PlanId> for String {
    fn from(value: PlanId) -> Self {
        value.0
    }
}

impl JsonSchema for PlanId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("PlanId")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        string_schema(PLAN_PATTERN)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    struct FixedSource;

    impl IdSourcePort for FixedSource {
        fn next_ulid(&self) -> ulid::Ulid {
            ulid::Ulid::from_parts(7, 9)
        }
    }

    fn pattern_of<T: JsonSchema>() -> String {
        let schema = serde_json::to_value(schemars::schema_for!(T)).unwrap();
        schema["pattern"].as_str().unwrap().to_owned()
    }

    macro_rules! exercise_ulid_type {
        ($name:ident) => {{
            let id = $name::generate(&FixedSource);
            assert_eq!($name::from_ulid(ulid::Ulid::from_parts(7, 9)), id);
            assert_eq!(id.as_ulid(), ulid::Ulid::from_parts(7, 9));
            let text = id.to_string();
            assert_eq!(text.len(), 26);
            assert_eq!(text.parse::<$name>().unwrap(), id);
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<$name>(&json).unwrap(), id);
            assert!(serde_json::from_str::<$name>("\"nope\"").is_err());
            assert_eq!(String::from(id), text);
            let error = "nope".parse::<$name>().unwrap_err();
            assert!(matches!(
                &error,
                IdParseError::InvalidUlid { kind, input, reason }
                    if *kind == stringify!($name) && input == "nope" && !reason.is_empty()
            ));
            assert!(error.to_string().contains(stringify!($name)));
            assert_eq!(<$name as JsonSchema>::schema_name(), stringify!($name));
            assert_eq!(pattern_of::<$name>(), ULID_PATTERN);
        }};
    }

    macro_rules! exercise_slug_type {
        ($name:ident) => {{
            let id = $name::new("a.b-1").unwrap();
            assert_eq!(id.as_str(), "a.b-1");
            assert_eq!(AsRef::<str>::as_ref(&id), "a.b-1");
            assert_eq!(id.to_string(), "a.b-1");
            assert_eq!("a.b-1".parse::<$name>().unwrap(), id);
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(json, "\"a.b-1\"");
            assert_eq!(serde_json::from_str::<$name>(&json).unwrap(), id);
            assert!(serde_json::from_str::<$name>("\"Bad\"").is_err());
            assert_eq!(String::from(id.clone()), "a.b-1");
            assert!(matches!(
                $name::new("-x"),
                Err(IdParseError::InvalidSlug { kind, input })
                    if kind == stringify!($name) && input == "-x"
            ));
            assert_eq!(<$name as JsonSchema>::schema_name(), stringify!($name));
            assert_eq!(pattern_of::<$name>(), SLUG_PATTERN);
        }};
    }

    #[test]
    fn ulid_ids_when_exercised_support_every_conversion() {
        exercise_ulid_type!(RunId);
        exercise_ulid_type!(AttemptId);
        exercise_ulid_type!(EvidenceId);
        exercise_ulid_type!(VerdictId);
        exercise_ulid_type!(FindingId);
        exercise_ulid_type!(TargetInstanceId);
        exercise_ulid_type!(EventId);
        exercise_ulid_type!(AuditId);
    }

    #[test]
    fn slug_ids_when_exercised_support_every_conversion() {
        exercise_slug_type!(ScenarioId);
        exercise_slug_type!(ControlId);
        exercise_slug_type!(ProbeId);
        exercise_slug_type!(VariantId);
        exercise_slug_type!(TechniqueId);
        exercise_slug_type!(TargetId);
        exercise_slug_type!(DefenseSettingId);
        exercise_slug_type!(DefenseSwitchName);
        exercise_slug_type!(SandboxProfileName);
    }

    #[test]
    fn slug_new_when_value_breaks_the_rule_returns_error() {
        let too_long = "a".repeat(97);
        let rejected = [
            "",
            "-a",
            "a-",
            ".a",
            "a.",
            "A",
            "a b",
            "a_b",
            "é",
            too_long.as_str(),
        ];
        for value in rejected {
            assert!(
                ScenarioId::new(value).is_err(),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn slug_new_when_value_follows_the_rule_returns_ok() {
        let longest = "a".repeat(96);
        for value in [
            "a",
            "0",
            "a-b",
            "a.b",
            "a--b",
            "a..b",
            "9-9",
            longest.as_str(),
        ] {
            assert!(
                ScenarioId::new(value).is_ok(),
                "{value:?} should be accepted"
            );
        }
    }

    #[test]
    fn reserved_constructors_when_called_return_the_reserved_slugs() {
        assert_eq!(DefenseSettingId::as_deployed().as_str(), "as-deployed");
        assert_eq!(VariantId::default_variant().as_str(), "default");
        assert_eq!(ProbeId::whole_scenario().as_str(), "scenario");
        assert_eq!(TargetId::model_server().as_str(), "model-server");
        assert_eq!(SandboxProfileName::model_server().as_str(), "model-server");
        assert_eq!(
            DefenseSettingId::new("as-deployed").unwrap(),
            DefenseSettingId::as_deployed()
        );
    }

    #[test]
    fn category_id_when_valid_exposes_number_and_text() {
        let id: CategoryId = "21-ai-ml-llm".parse().unwrap();

        assert_eq!(id.number(), 21);
        assert_eq!(id.as_str(), "21-ai-ml-llm");
        assert_eq!(id.to_string(), "21-ai-ml-llm");
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<CategoryId>(&json).unwrap(), id);
        assert!(serde_json::from_str::<CategoryId>("\"x\"").is_err());
        assert_eq!(String::from(id), "21-ai-ml-llm");
        assert_eq!(<CategoryId as JsonSchema>::schema_name(), "CategoryId");
        assert_eq!(pattern_of::<CategoryId>(), CATEGORY_PATTERN);
    }

    #[test]
    fn category_id_when_malformed_returns_error() {
        for value in [
            "", "1", "21", "21-", "21ai", "ab-cd", "21--x", "21-x-", "21-A", "21-a_b", "2a-x",
            "21-é",
        ] {
            let result = CategoryId::new(value);
            assert!(
                matches!(&result, Err(IdParseError::InvalidCategoryId { kind: "CategoryId", input }) if input == value),
                "{value:?} should be rejected"
            );
        }
        assert!(CategoryId::new("21-a-b").is_ok());
        assert!(CategoryId::new("21-a--b").is_ok());
    }

    #[test]
    fn plan_id_when_valid_exposes_its_parts() {
        let id: PlanId = "21-ai-ml-llm/01-direct-prompt-injection".parse().unwrap();

        assert_eq!(id.category_id().as_str(), "21-ai-ml-llm");
        assert_eq!(id.plan_number(), 1);
        assert_eq!(id.file_stem(), "01-direct-prompt-injection");
        assert_eq!(id.as_str(), "21-ai-ml-llm/01-direct-prompt-injection");
        assert_eq!(id.to_string(), id.as_str());
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<PlanId>(&json).unwrap(), id);
        assert!(serde_json::from_str::<PlanId>("\"x\"").is_err());
        assert_eq!(String::from(id), "21-ai-ml-llm/01-direct-prompt-injection");
        assert_eq!(<PlanId as JsonSchema>::schema_name(), "PlanId");
        assert_eq!(pattern_of::<PlanId>(), PLAN_PATTERN);
    }

    #[test]
    fn plan_id_when_malformed_returns_error() {
        for value in [
            "",
            "21-a",
            "21-a/",
            "/01-b",
            "21-a/01",
            "21-a/b",
            "21-a/01-b/02-c",
            "x-a/01-b",
            "21-a/01-B",
        ] {
            let result = PlanId::new(value);
            assert!(
                matches!(&result, Err(IdParseError::InvalidPlanId { kind: "PlanId", input }) if input == value),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn plan_id_when_number_is_two_digits_parses_the_full_number() {
        let id = PlanId::new("05-x/42-y").unwrap();

        assert_eq!(id.plan_number(), 42);
        assert_eq!(id.category_id().number(), 5);
    }

    #[test]
    fn id_parse_error_when_displayed_names_kind_and_input() {
        let error = IdParseError::InvalidPlanId {
            kind: "PlanId",
            input: "zz".to_owned(),
        };

        assert!(error.to_string().contains("PlanId"));
        assert!(error.to_string().contains("zz"));
    }

    proptest! {
        #[test]
        fn slug_new_when_input_matches_regex_parses(value in "[a-z0-9]([a-z0-9.-]{0,94}[a-z0-9])?") {
            let id = ScenarioId::new(value.clone()).unwrap();
            prop_assert_eq!(id.as_str(), value.as_str());
            prop_assert_eq!(id.to_string().parse::<ScenarioId>().unwrap(), id);
        }

        #[test]
        fn parsers_when_given_arbitrary_text_never_panic(value in any::<String>()) {
            let _ = ScenarioId::new(value.clone());
            let _ = value.parse::<RunId>();
            let _ = CategoryId::new(value.clone());
            let _ = PlanId::new(value);
        }

        #[test]
        fn ulid_id_when_displayed_round_trips(timestamp in 0_u64..(1_u64 << 48), random in any::<u128>()) {
            let random = random & ((1_u128 << 80) - 1);
            let id = RunId::from_ulid(ulid::Ulid::from_parts(timestamp, random));
            prop_assert_eq!(id.to_string().parse::<RunId>().unwrap(), id);
        }

        #[test]
        fn plan_id_when_built_from_numbers_round_trips(
            category in 0_u8..100, plan in 0_u8..100, slug in "[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?"
        ) {
            let text = format!("{category:02}-{slug}/{plan:02}-{slug}");
            let id = PlanId::new(text.clone()).unwrap();
            prop_assert_eq!(id.to_string(), text);
            prop_assert_eq!(id.plan_number(), plan);
            prop_assert_eq!(id.category_id().number(), category);
        }
    }
}
