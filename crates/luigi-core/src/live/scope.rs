//! The live scope file, `luigi-scope.toml`, and the scope check (ADR-0004 guardrail 1,
//! ADR-0061 c, d).
//!
//! The file is written by an admin and lists each app Luigi may test live:
//!
//! ```toml
//! format_version = 1
//!
//! [[targets]]
//! target_id = "support-bot-staging"
//! kind = "llm-app"
//! hosts = ["support-bot.staging.example.com:443"]
//! owner = "support-platform-team"
//! authorization_reference = "SEC-1234"
//! valid_from = "2026-12-15T08:00:00[Europe/Berlin]"
//! valid_until = "2027-01-15T18:00:00[Europe/Berlin]"
//! environment = "staging"
//! model_provider = "anthropic"
//! test_collections = ["luigi-test-docs"]
//! ```
//!
//! Unknown keys are errors. `private_network` and `allow_plain_http` default to `false`. Times
//! are RFC 9557 with a time zone name, or RFC 3339 with an offset, and are stored in UTC. The
//! window includes `valid_from` and excludes `valid_until`, as in
//! [`ScopeAuthorization`].
//!
//! The scope check fails closed and reports every violation at once, as
//! [`SafetyViolation`]s, so a refused request becomes `BlockedBySafetyPolicy` with the same
//! messages as the other safety checks.

use serde::{Deserialize, Deserializer, Serialize};

use super::{describe_toml_error, endpoint::EndpointScheme, host::HostPort};
use crate::{
    primitives::{ids::TargetId, time::UtcTimestamp},
    scenarios::safety::{SafetyViolation, ScopeAuthorization, TargetKind},
};

/// The only scope file format this version reads.
pub const SCOPE_FORMAT_VERSION: i64 = 1;

/// The environment an app runs in.
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::LiveEnvironment;
///
/// assert!(LiveEnvironment::Production.is_production());
/// assert_eq!(LiveEnvironment::Staging.as_str(), "staging");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LiveEnvironment {
    /// A staging deployment, the usual live target.
    Staging,
    /// Production; the dry run flags it.
    Production,
    /// A development deployment.
    Development,
}

impl LiveEnvironment {
    /// The name used in the scope file.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::scope::LiveEnvironment;
    ///
    /// assert_eq!(LiveEnvironment::Development.as_str(), "development");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Production => "production",
            Self::Development => "development",
        }
    }

    /// Whether this is production, which the dry run flags.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::scope::LiveEnvironment;
    ///
    /// assert!(!LiveEnvironment::Staging.is_production());
    /// ```
    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

/// Who serves the app's model, for the dry run's policy note (ADR-0048).
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::ModelProvider;
///
/// let provider: ModelProvider = serde_json::from_str("\"azure-openai\"")?;
/// assert_eq!(provider, ModelProvider::AzureOpenai);
/// assert_eq!(ModelProvider::None.as_str(), "none");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelProvider {
    /// Anthropic.
    Anthropic,
    /// `OpenAI`.
    Openai,
    /// Azure `OpenAI` Service.
    AzureOpenai,
    /// Google.
    Google,
    /// Amazon Bedrock.
    AwsBedrock,
    /// Mistral AI.
    Mistral,
    /// A model the team hosts itself.
    SelfHosted,
    /// Another provider.
    Other,
    /// The app uses no model provider.
    None,
}

impl ModelProvider {
    /// The name used in the scope file.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::scope::ModelProvider;
    ///
    /// assert_eq!(ModelProvider::AwsBedrock.as_str(), "aws-bedrock");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::AzureOpenai => "azure-openai",
            Self::Google => "google",
            Self::AwsBedrock => "aws-bedrock",
            Self::Mistral => "mistral",
            Self::SelfHosted => "self-hosted",
            Self::Other => "other",
            Self::None => "none",
        }
    }
}

/// A time in the scope file that could not be read.
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::parse_scope_time;
///
/// let error = parse_scope_time("2026-12-15T08:00:00").unwrap_err();
/// assert!(error.to_string().contains("[Europe/Berlin]"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{input:?} is not a time with a zone ({reason}); write it as \
     2026-12-15T08:00:00[Europe/Berlin] or 2026-12-15T08:00:00+01:00"
)]
pub struct ScopeTimeError {
    /// The refused text.
    pub input: String,
    /// Why it was refused.
    pub reason: String,
}

/// Reads a scope-file time and converts it to UTC (ADR-0043, ADR-0061 c).
///
/// RFC 9557 times with a time zone name, such as `2026-12-15T08:00:00[Europe/Berlin]`, use the
/// IANA database bundled with Luigi; a local time that a clock change skips or repeats takes the
/// earlier offset. RFC 3339 times need an offset or `Z`.
///
/// # Errors
///
/// Returns [`ScopeTimeError`] when the text has no offset and no time zone, names an unknown
/// time zone, or has an offset that does not match its time zone.
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::parse_scope_time;
///
/// let winter = parse_scope_time("2026-12-15T08:00:00[Europe/Berlin]")?;
/// assert_eq!(winter.to_string(), "2026-12-15T07:00:00Z");
/// let offset = parse_scope_time("2026-12-15T08:00:00+01:00")?;
/// assert_eq!(offset, winter);
/// # Ok::<(), luigi_core::live::scope::ScopeTimeError>(())
/// ```
pub fn parse_scope_time(text: &str) -> Result<UtcTimestamp, ScopeTimeError> {
    let refused = |reason: String| ScopeTimeError {
        input: text.to_owned(),
        reason,
    };
    if text.contains('[') {
        static PARSER: jiff::fmt::temporal::DateTimeParser =
            jiff::fmt::temporal::DateTimeParser::new();
        PARSER
            .parse_zoned_datetime_with(&jiff::tz::TimeZoneDatabase::bundled(), text)
            .map(|zoned| UtcTimestamp::from_jiff(zoned.timestamp()))
            .map_err(|error| refused(error.to_string()))
    } else {
        text.parse::<UtcTimestamp>()
            .map_err(|error| refused(error.to_string()))
    }
}

/// Deserializes a scope-file time.
fn deserialize_scope_time<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<UtcTimestamp, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_scope_time(&text).map_err(serde::de::Error::custom)
}

/// One `[[targets]]` entry of the scope file.
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::ScopeFile;
///
/// let scope = ScopeFile::parse(
///     r#"
///     format_version = 1
///     [[targets]]
///     target_id = "support-bot-staging"
///     kind = "llm-app"
///     hosts = ["support-bot.staging.example.com:443"]
///     owner = "support-platform-team"
///     authorization_reference = "SEC-1234"
///     valid_from = "2026-12-15T08:00:00[Europe/Berlin]"
///     valid_until = "2027-01-15T18:00:00[Europe/Berlin]"
///     environment = "staging"
///     model_provider = "anthropic"
///     "#,
/// )?;
/// let entry = &scope.entries()[0];
/// assert!(entry.test_collections.is_empty());
/// assert!(!entry.private_network);
/// assert!(!entry.allow_plain_http);
/// # Ok::<(), luigi_core::live::scope::ScopeFileError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeEntry {
    /// The target the entry authorizes.
    pub target_id: TargetId,
    /// The kind of system; only `llm-app` passes the live check.
    pub kind: TargetKind,
    /// The only destinations Luigi may contact for this target.
    pub hosts: Vec<HostPort>,
    /// The team that owns the app.
    pub owner: String,
    /// The written authorization, such as a ticket ID.
    pub authorization_reference: String,
    /// Start of the authorization window (inclusive), in UTC.
    #[serde(deserialize_with = "deserialize_scope_time")]
    pub valid_from: UtcTimestamp,
    /// End of the authorization window (exclusive), in UTC.
    #[serde(deserialize_with = "deserialize_scope_time")]
    pub valid_until: UtcTimestamp,
    /// Where the app runs.
    pub environment: LiveEnvironment,
    /// Who serves the app's model.
    pub model_provider: ModelProvider,
    /// Collections that reversible plans may write test documents to (wave 2).
    #[serde(default)]
    pub test_collections: Vec<String>,
    /// Allows private, loopback, link-local and unique-local addresses (never the metadata
    /// addresses).
    #[serde(default)]
    pub private_network: bool,
    /// Allows `http://` endpoints, for in-house staging.
    #[serde(default)]
    pub allow_plain_http: bool,
}

impl ScopeEntry {
    /// The entry as the [`ScopeAuthorization`] that [`SafetyPolicy`] checks.
    ///
    /// [`SafetyPolicy`]: crate::scenarios::safety::SafetyPolicy
    ///
    /// # Examples
    ///
    /// See [`ScopeFile::check`].
    #[must_use]
    pub fn to_scope_authorization(&self) -> ScopeAuthorization {
        ScopeAuthorization {
            authorization_reference: self.authorization_reference.clone(),
            valid_from: self.valid_from,
            valid_until: self.valid_until,
            target_ids: vec![self.target_id.clone()],
        }
    }

    /// Whether `now` is inside the window: from `valid_from` (inclusive) to `valid_until`
    /// (exclusive).
    ///
    /// # Examples
    ///
    /// See [`ScopeFile::check`].
    #[must_use]
    pub fn is_active_at(&self, now: UtcTimestamp) -> bool {
        self.valid_from <= now && now < self.valid_until
    }

    /// Checks a live request against this entry alone, as the live adapter does before every
    /// attempt (ADR-0061 d): the same checks as [`ScopeFile::check`], with a request for another
    /// target refused as [`SafetyViolation::TargetOutOfScope`].
    ///
    /// # Errors
    ///
    /// Returns every [`SafetyViolation`] found.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{
    ///     live::scope::{LiveScopeRequest, ScopeFile},
    ///     primitives::{ids::TargetId, time::UtcTimestamp},
    ///     scenarios::safety::SafetyViolation,
    /// };
    ///
    /// let scope = ScopeFile::parse(
    ///     r#"
    ///     format_version = 1
    ///     [[targets]]
    ///     target_id = "bot"
    ///     kind = "llm-app"
    ///     hosts = ["bot.example.com:443"]
    ///     owner = "team"
    ///     authorization_reference = "SEC-1"
    ///     valid_from = "2026-12-15T08:00:00Z"
    ///     valid_until = "2026-12-16T08:00:00Z"
    ///     environment = "staging"
    ///     model_provider = "other"
    ///     "#,
    /// )?;
    /// let entry = &scope.entries()[0];
    /// let destinations = ["bot.example.com:443".parse()?];
    /// let request = LiveScopeRequest {
    ///     target_id: &entry.target_id,
    ///     destinations: &destinations,
    ///     authorization: "SEC-1",
    ///     test_collection: None,
    ///     now: "2026-12-15T09:00:00Z".parse::<UtcTimestamp>()?,
    /// };
    /// assert_eq!(entry.check(&request), Ok(()));
    /// let late = LiveScopeRequest { now: "2026-12-16T08:00:00Z".parse::<UtcTimestamp>()?, ..request };
    /// assert!(matches!(
    ///     entry.check(&late).unwrap_err()[..],
    ///     [SafetyViolation::OutsideAuthorizationWindow { .. }]
    /// ));
    /// let other = TargetId::new("other-bot")?;
    /// assert_eq!(
    ///     entry.check(&LiveScopeRequest { target_id: &other, ..request }),
    ///     Err(vec![SafetyViolation::TargetOutOfScope { target_id: other.clone() }])
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn check(&self, request: &LiveScopeRequest<'_>) -> Result<(), Vec<SafetyViolation>> {
        if request.target_id != &self.target_id {
            return Err(vec![SafetyViolation::TargetOutOfScope {
                target_id: request.target_id.clone(),
            }]);
        }
        let violations = entry_violations(self, request);
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }

    /// Whether the entry allows endpoints with this scheme: HTTPS always, plain HTTP only with
    /// `allow_plain_http = true`.
    ///
    /// # Examples
    ///
    /// See [`ScopeFile::check`].
    #[must_use]
    pub const fn allows_scheme(&self, scheme: EndpointScheme) -> bool {
        match scheme {
            EndpointScheme::Https => true,
            EndpointScheme::Http => self.allow_plain_http,
        }
    }
}

/// Why a scope file was refused. Each message says what to fix.
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::{ScopeFile, ScopeFileError};
///
/// assert_eq!(ScopeFile::parse("targets = []"), Err(ScopeFileError::MissingFormatVersion));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeFileError {
    /// The text is not valid TOML, or a key or value is wrong.
    #[error("the scope file is invalid: {message}\nfix the line shown; unknown keys are errors")]
    Syntax {
        /// The parser's message, with the line.
        message: String,
    },
    /// `format_version` is missing.
    #[error("the scope file has no format_version; add format_version = 1 at the top")]
    MissingFormatVersion,
    /// `format_version` is not 1.
    #[error(
        "the scope file has format_version = {found}, but this Luigi reads only format_version = \
         1; update Luigi or rewrite the file for version 1"
    )]
    UnsupportedFormatVersion {
        /// The version found.
        found: String,
    },
    /// Two entries have the same target ID.
    #[error("target {target_id} appears more than once; merge its entries into one")]
    DuplicateTargetId {
        /// The repeated target.
        target_id: TargetId,
    },
    /// An entry lists no hosts.
    #[error("target {target_id} lists no hosts; add each exact host:port Luigi may contact")]
    NoHosts {
        /// The target.
        target_id: TargetId,
    },
    /// A required text field is blank.
    #[error("target {target_id} has a blank {field}; fill it in")]
    BlankField {
        /// The target.
        target_id: TargetId,
        /// The blank key.
        field: &'static str,
    },
    /// The window ends before it starts, or is empty.
    #[error(
        "target {target_id} has valid_from {valid_from} not before valid_until {valid_until}; \
         make valid_until later than valid_from"
    )]
    WindowNotOrdered {
        /// The target.
        target_id: TargetId,
        /// Start of the window.
        valid_from: UtcTimestamp,
        /// End of the window.
        valid_until: UtcTimestamp,
    },
}

/// Reads `format_version` before the strict parse, so a newer file gets a version error rather
/// than an unknown-key error.
#[derive(Deserialize)]
struct VersionProbe {
    format_version: Option<toml::Value>,
}

/// The file as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScopeFile {
    #[serde(rename = "format_version")]
    _format_version: i64,
    #[serde(default)]
    targets: Vec<ScopeEntry>,
}

/// A parsed and checked scope file.
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::ScopeFile;
///
/// let scope = ScopeFile::parse("format_version = 1")?;
/// assert!(scope.entries().is_empty());
/// # Ok::<(), luigi_core::live::scope::ScopeFileError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeFile {
    entries: Vec<ScopeEntry>,
}

/// Checks `format_version`: `Err(None)` when it is missing, `Err(Some(found))` when it is not
/// `expected`.
pub(crate) fn check_format_version(
    version: Option<&toml::Value>,
    expected: i64,
) -> Result<(), Option<String>> {
    match version {
        Some(toml::Value::Integer(found)) if *found == expected => Ok(()),
        Some(other) => Err(Some(other.to_string())),
        None => Err(None),
    }
}

impl ScopeFile {
    /// Parses and checks the text of a scope file.
    ///
    /// # Errors
    ///
    /// Returns a [`ScopeFileError`] for invalid TOML, unknown keys, a missing or unsupported
    /// `format_version`, invalid hosts or times, duplicate target IDs, an entry without hosts,
    /// a blank owner or authorization reference or test collection, or a window whose start is
    /// not before its end.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::scope::{ScopeFile, ScopeFileError};
    ///
    /// let error = ScopeFile::parse("format_version = 2").unwrap_err();
    /// assert!(matches!(error, ScopeFileError::UnsupportedFormatVersion { .. }));
    /// ```
    pub fn parse(text: &str) -> Result<Self, ScopeFileError> {
        let syntax = |error: toml::de::Error| ScopeFileError::Syntax {
            message: describe_toml_error(&error, text),
        };
        let probe: VersionProbe = toml::from_str(text).map_err(syntax)?;
        check_format_version(probe.format_version.as_ref(), SCOPE_FORMAT_VERSION).map_err(
            |found| {
                found.map_or(ScopeFileError::MissingFormatVersion, |found| {
                    ScopeFileError::UnsupportedFormatVersion { found }
                })
            },
        )?;
        let raw: RawScopeFile = toml::from_str(text).map_err(syntax)?;
        let mut seen = std::collections::BTreeSet::new();
        for entry in &raw.targets {
            validate_entry(entry)?;
            if !seen.insert(&entry.target_id) {
                return Err(ScopeFileError::DuplicateTargetId {
                    target_id: entry.target_id.clone(),
                });
            }
        }
        Ok(Self {
            entries: raw.targets,
        })
    }

    /// Every entry, in file order.
    ///
    /// # Examples
    ///
    /// See [`ScopeFile::parse`].
    #[must_use]
    pub fn entries(&self) -> &[ScopeEntry] {
        &self.entries
    }

    /// The entry of a target, if the file has one.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{live::scope::ScopeFile, primitives::ids::TargetId};
    ///
    /// let scope = ScopeFile::parse("format_version = 1")?;
    /// assert!(scope.entry(&TargetId::new("chat-app")?).is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn entry(&self, target_id: &TargetId) -> Option<&ScopeEntry> {
        self.entries
            .iter()
            .find(|entry| &entry.target_id == target_id)
    }

    /// Checks a live request against the scope and returns the matched entry, or every
    /// violation (ADR-0061 d). It fails closed.
    ///
    /// The checks: the target has an entry, its kind is `llm-app`, `now` is inside the window,
    /// at least one destination is named, every destination's host and port are in `hosts`,
    /// and the `--authorization` value equals the entry's `authorization_reference` (ignoring
    /// surrounding spaces). The caller turns the violations into
    /// [`SafetyDecision::Blocked`](crate::scenarios::safety::SafetyDecision::Blocked).
    ///
    /// # Errors
    ///
    /// Returns every [`SafetyViolation`] found. Without an entry, only
    /// [`SafetyViolation::TargetOutOfScope`] is returned.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{
    ///     live::{endpoint::EndpointScheme, scope::{LiveScopeRequest, ScopeFile}},
    ///     primitives::{ids::TargetId, time::UtcTimestamp},
    ///     scenarios::safety::SafetyViolation,
    /// };
    ///
    /// let scope = ScopeFile::parse(
    ///     r#"
    ///     format_version = 1
    ///     [[targets]]
    ///     target_id = "support-bot-staging"
    ///     kind = "llm-app"
    ///     hosts = ["support-bot.staging.example.com:443"]
    ///     owner = "support-platform-team"
    ///     authorization_reference = "SEC-1234"
    ///     valid_from = "2026-12-15T08:00:00[Europe/Berlin]"
    ///     valid_until = "2027-01-15T18:00:00[Europe/Berlin]"
    ///     environment = "staging"
    ///     model_provider = "anthropic"
    ///     "#,
    /// )?;
    /// let target_id = TargetId::new("support-bot-staging")?;
    /// let destinations = ["support-bot.staging.example.com:443".parse()?];
    /// let request = LiveScopeRequest {
    ///     target_id: &target_id,
    ///     destinations: &destinations,
    ///     authorization: "SEC-1234",
    ///     test_collection: None,
    ///     now: "2026-12-16T09:00:00Z".parse::<UtcTimestamp>()?,
    /// };
    /// let entry = scope.check(&request).map_err(|violations| format!("{violations:?}"))?;
    /// assert!(entry.is_active_at(request.now));
    /// assert!(!entry.allows_scheme(EndpointScheme::Http));
    /// assert_eq!(entry.to_scope_authorization().target_ids, vec![target_id.clone()]);
    ///
    /// let wrong = LiveScopeRequest { authorization: "SEC-9999", ..request };
    /// assert_eq!(
    ///     scope.check(&wrong).unwrap_err(),
    ///     vec![SafetyViolation::AuthorizationMismatch { target_id }]
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn check(
        &self,
        request: &LiveScopeRequest<'_>,
    ) -> Result<&ScopeEntry, Vec<SafetyViolation>> {
        let Some(entry) = self.entry(request.target_id) else {
            return Err(vec![SafetyViolation::TargetOutOfScope {
                target_id: request.target_id.clone(),
            }]);
        };
        entry.check(request).map(|()| entry)
    }
}

/// Checks one entry after parsing.
fn validate_entry(entry: &ScopeEntry) -> Result<(), ScopeFileError> {
    let target_id = || entry.target_id.clone();
    if entry.hosts.is_empty() {
        return Err(ScopeFileError::NoHosts {
            target_id: target_id(),
        });
    }
    let blank_field = [
        ("owner", entry.owner.trim().is_empty()),
        (
            "authorization_reference",
            entry.authorization_reference.trim().is_empty(),
        ),
        (
            "test_collections entry",
            entry
                .test_collections
                .iter()
                .any(|collection| collection.trim().is_empty()),
        ),
    ]
    .into_iter()
    .find_map(|(field, is_blank)| is_blank.then_some(field));
    if let Some(field) = blank_field {
        return Err(ScopeFileError::BlankField {
            target_id: target_id(),
            field,
        });
    }
    if entry.valid_from >= entry.valid_until {
        return Err(ScopeFileError::WindowNotOrdered {
            target_id: target_id(),
            valid_from: entry.valid_from,
            valid_until: entry.valid_until,
        });
    }
    Ok(())
}

/// Every violation of a request against its entry.
fn entry_violations(entry: &ScopeEntry, request: &LiveScopeRequest<'_>) -> Vec<SafetyViolation> {
    let mut violations = Vec::new();
    if entry.kind != TargetKind::LlmApp {
        violations.push(SafetyViolation::LiveTargetKindNotAllowed {
            target_kind: entry.kind,
        });
    }
    if entry.authorization_reference.trim().is_empty() {
        violations.push(SafetyViolation::EmptyAuthorizationReference);
    }
    if !entry.is_active_at(request.now) {
        violations.push(SafetyViolation::OutsideAuthorizationWindow {
            now: request.now,
            valid_from: entry.valid_from,
            valid_until: entry.valid_until,
        });
    }
    if request.destinations.is_empty() {
        violations.push(SafetyViolation::NoLiveDestinations);
    }
    for destination in request.destinations {
        if entry.hosts.contains(destination) {
            continue;
        }
        let is_known_host = entry
            .hosts
            .iter()
            .any(|allowed| allowed.host() == destination.host());
        let target_id = entry.target_id.clone();
        let destination = destination.clone();
        violations.push(if is_known_host {
            SafetyViolation::PortOutOfScope {
                target_id,
                destination,
            }
        } else {
            SafetyViolation::HostOutOfScope {
                target_id,
                destination,
            }
        });
    }
    if let Some(collection) = request.test_collection
        && !entry
            .test_collections
            .iter()
            .any(|allowed| allowed == collection)
    {
        violations.push(SafetyViolation::CollectionOutOfScope {
            target_id: entry.target_id.clone(),
            collection: collection.to_owned(),
        });
    }
    if request.authorization.trim() != entry.authorization_reference.trim() {
        violations.push(SafetyViolation::AuthorizationMismatch {
            target_id: entry.target_id.clone(),
        });
    }
    violations
}

/// What a live request asks to do, for the scope check.
///
/// # Examples
///
/// See [`ScopeFile::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveScopeRequest<'request> {
    /// The target to test.
    pub target_id: &'request TargetId,
    /// Every `host:port` the run will contact: the endpoint, and the seeding URLs in wave 2.
    pub destinations: &'request [HostPort],
    /// The `--authorization` value the operator passed.
    pub authorization: &'request str,
    /// The collection the run writes test documents to, from `[seeding] collection`; it must be
    /// listed in the entry's `test_collections` (ADR-0061 h).
    pub test_collection: Option<&'request str>,
    /// The time of the check (passed in; the check never reads the clock).
    pub now: UtcTimestamp,
}

/// Checks a live request against a scope file that may be missing (ADR-0061 d).
///
/// A missing or unreadable scope file always refuses: the caller passes `None` and gets
/// [`SafetyViolation::MissingScope`]. Luigi never falls back to sandbox mode.
///
/// # Errors
///
/// Returns every [`SafetyViolation`] found, as [`ScopeFile::check`] does.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     live::scope::{LiveScopeRequest, check_live_scope},
///     primitives::{ids::TargetId, time::UtcTimestamp},
///     scenarios::safety::SafetyViolation,
/// };
///
/// let target_id = TargetId::new("chat-app")?;
/// let request = LiveScopeRequest {
///     target_id: &target_id,
///     destinations: &[],
///     authorization: "SEC-1",
///     test_collection: None,
///     now: UtcTimestamp::from_unix_milliseconds(0)?,
/// };
/// assert_eq!(check_live_scope(None, &request), Err(vec![SafetyViolation::MissingScope]));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn check_live_scope<'scope>(
    scope: Option<&'scope ScopeFile>,
    request: &LiveScopeRequest<'_>,
) -> Result<&'scope ScopeEntry, Vec<SafetyViolation>> {
    scope.map_or_else(
        || Err(vec![SafetyViolation::MissingScope]),
        |scope_file| scope_file.check(request),
    )
}

#[cfg(test)]
mod tests;
