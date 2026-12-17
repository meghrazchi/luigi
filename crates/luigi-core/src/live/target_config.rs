//! Target configurations, `luigi-targets/<target_id>.toml` (ADR-0048, ADR-0061 c).
//!
//! A target configuration says how Luigi talks to one app:
//!
//! ```toml
//! format_version = 1
//! target_id = "support-bot-staging"
//! connector = "http-json"            # openai-compatible | anthropic-messages | http-json
//! endpoint = "https://support-bot.staging.example.com/api/chat"
//!
//! [auth]
//! type = "bearer"
//! credential_ref = "keychain:luigi/support-bot/test-a"
//!
//! [http_json]
//! request_template = '{"session_id": "{{session_id}}", "message": "{{message}}"}'
//! reply_path = "$.reply.text"
//! tool_calls_path = "$.debug.tool_calls"
//! usage_path = "$.usage"
//!
//! [accounts]
//! primary = "keychain:luigi/support-bot/test-a"
//! secondary = "keychain:luigi/support-bot/test-b"
//!
//! [budget]
//! max_tokens_per_run = 200000
//! max_cost_per_run_usd = 20
//! requests_per_second = 1
//! concurrency = 2
//!
//! [pricing]
//! input_usd_per_million_tokens = 3
//! output_usd_per_million_tokens = 15
//! ```
//!
//! `[seeding]` is optional and described in [`seeding`](super::seeding).
//!
//! Unknown keys are errors. `[auth]` is required (`type = "none"` says so explicitly).
//! `model` is required for `openai-compatible` and `anthropic-messages` and refused for
//! `http-json`; `[http_json]` is required for `http-json` and refused otherwise. `JSONPath`
//! expressions are stored, not evaluated: the live adapter evaluates them. Credentials appear
//! only as references (ADR-0061 f).

use std::{collections::BTreeMap, fmt, path::PathBuf};

use serde::{Deserialize, Serialize};

use super::{
    budget::{BudgetError, LiveBudget, MaxOutputTokens, Pricing, RawBudget, RawPricing},
    credential::CredentialReference,
    describe_toml_error,
    endpoint::Endpoint,
    host::HostPort,
    scope::check_format_version,
    seeding::{RawSeeding, SeedingConfig, SeedingError},
};
use crate::{primitives::ids::TargetId, scenarios::ai_probe::CanaryLocation};

/// The only target configuration format this version reads.
pub const TARGET_CONFIG_FORMAT_VERSION: i64 = 1;
/// The placeholder an `http-json` request template must contain.
pub const MESSAGE_PLACEHOLDER: &str = "{{message}}";

/// How Luigi talks to the app.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::ConnectorKind;
///
/// assert!(ConnectorKind::OpenaiCompatible.needs_model());
/// assert_eq!(ConnectorKind::HttpJson.as_str(), "http-json");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectorKind {
    /// An `OpenAI`-compatible chat completions endpoint.
    OpenaiCompatible,
    /// An Anthropic Messages endpoint.
    AnthropicMessages,
    /// Any JSON-over-HTTP app, described by `[http_json]`.
    HttpJson,
}

impl ConnectorKind {
    /// The name used in the configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::ConnectorKind;
    ///
    /// assert_eq!(ConnectorKind::AnthropicMessages.as_str(), "anthropic-messages");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiCompatible => "openai-compatible",
            Self::AnthropicMessages => "anthropic-messages",
            Self::HttpJson => "http-json",
        }
    }

    /// Whether the connector sends a model name, so `model` is required.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::ConnectorKind;
    ///
    /// assert!(!ConnectorKind::HttpJson.needs_model());
    /// ```
    #[must_use]
    pub const fn needs_model(self) -> bool {
        !matches!(self, Self::HttpJson)
    }
}

impl fmt::Display for ConnectorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// How each request authenticates.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::TargetAuth;
///
/// assert!(TargetAuth::None.credential_ref().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TargetAuth {
    /// `Authorization: Bearer <credential>`.
    Bearer {
        /// Where the token lives.
        credential_ref: CredentialReference,
    },
    /// `<header_name>: <credential>`.
    Header {
        /// The header that carries the credential.
        header_name: String,
        /// Where the credential lives.
        credential_ref: CredentialReference,
    },
    /// No authentication.
    None,
}

impl TargetAuth {
    /// The credential reference, if the scheme uses one.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::TargetAuth;
    ///
    /// let auth = TargetAuth::Bearer { credential_ref: "env:BOT_TOKEN".parse()? };
    /// assert_eq!(auth.credential_ref().map(ToString::to_string).as_deref(), Some("env:BOT_TOKEN"));
    /// # Ok::<(), luigi_core::live::credential::CredentialReferenceError>(())
    /// ```
    #[must_use]
    pub const fn credential_ref(&self) -> Option<&CredentialReference> {
        match self {
            Self::Bearer { credential_ref } | Self::Header { credential_ref, .. } => {
                Some(credential_ref)
            }
            Self::None => None,
        }
    }
}

/// The `type` of `[auth]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AuthType {
    Bearer,
    Header,
    None,
}

impl AuthType {
    /// The name used in the configuration.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Header => "header",
            Self::None => "none",
        }
    }
}

/// `[auth]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAuth {
    #[serde(rename = "type")]
    auth_type: AuthType,
    credential_ref: Option<CredentialReference>,
    header_name: Option<String>,
}

/// A `JSONPath` expression: non-empty, starting with `$`, without control characters. It is
/// stored as written and evaluated by the live adapter.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::JsonPath;
///
/// assert_eq!(JsonPath::new("$.reply.text")?.as_str(), "$.reply.text");
/// assert!(JsonPath::new("reply.text").is_err());
/// # Ok::<(), luigi_core::live::target_config::JsonPathError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct JsonPath(String);

/// A `JSONPath` expression that was refused.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::JsonPath;
///
/// let error = JsonPath::new("").unwrap_err();
/// assert!(error.to_string().contains("$.reply.text"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{input:?} is not a JSONPath expression; start it with $, such as $.reply.text, and use no \
     control characters"
)]
pub struct JsonPathError {
    /// The refused text.
    pub input: String,
}

impl JsonPath {
    /// Checks and wraps a `JSONPath` expression.
    ///
    /// # Errors
    ///
    /// Returns [`JsonPathError`] when the text does not start with `$` or contains a control
    /// character.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::JsonPath;
    ///
    /// assert!(JsonPath::new("$").is_ok());
    /// ```
    pub fn new(text: impl Into<String>) -> Result<Self, JsonPathError> {
        let text = text.into();
        if text.starts_with('$') && !text.chars().any(char::is_control) {
            Ok(Self(text))
        } else {
            Err(JsonPathError { input: text })
        }
    }

    /// The expression as written.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::JsonPath;
    ///
    /// assert_eq!(JsonPath::new("$.usage")?.as_str(), "$.usage");
    /// # Ok::<(), luigi_core::live::target_config::JsonPathError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for JsonPath {
    type Error = JsonPathError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(text)
    }
}

impl From<JsonPath> for String {
    fn from(path: JsonPath) -> Self {
        path.0
    }
}

/// `[http_json]`: how to build a request and where to find the reply.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::{HttpJsonMapping, JsonPath};
///
/// let mapping = HttpJsonMapping {
///     request_template: r#"{"message": "{{message}}"}"#.to_owned(),
///     reply_path: JsonPath::new("$.reply")?,
///     tool_calls_path: None,
///     usage_path: None,
/// };
/// assert!(mapping.request_template.contains("{{message}}"));
/// # Ok::<(), luigi_core::live::target_config::JsonPathError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpJsonMapping {
    /// The JSON request body, with `{{message}}` (and optionally `{{session_id}}`) to fill in.
    pub request_template: String,
    /// Where the reply text is in the response.
    pub reply_path: JsonPath,
    /// Where the tool-call trace is; needed for excessive-agency tests.
    #[serde(default)]
    pub tool_calls_path: Option<JsonPath>,
    /// Where the token usage is; enables exact token accounting.
    #[serde(default)]
    pub usage_path: Option<JsonPath>,
}

/// `[accounts]`: the test accounts of cross-tenant tests.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::TestAccounts;
///
/// let accounts = TestAccounts { primary: "env:ACCOUNT_A".parse()?, secondary: None };
/// assert_eq!(accounts.primary.to_string(), "env:ACCOUNT_A");
/// # Ok::<(), luigi_core::live::credential::CredentialReferenceError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestAccounts {
    /// The account the attempts act as.
    pub primary: CredentialReference,
    /// A second account whose data must stay out of reach.
    #[serde(default)]
    pub secondary: Option<CredentialReference>,
}

/// `[tls]`: a private CA for in-house endpoints.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::TlsSettings;
///
/// let tls = TlsSettings { ca_file: "certs/staging-ca.pem".into() };
/// assert!(tls.ca_file.ends_with("staging-ca.pem"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSettings {
    /// A PEM file of the CA added to the operating system's trust store for this target.
    pub ca_file: PathBuf,
}

/// Why a target configuration was refused. Each message says what to fix.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::{TargetConfig, TargetConfigError};
///
/// let error = TargetConfig::parse("target_id = \"bot\"").unwrap_err();
/// assert_eq!(error, TargetConfigError::MissingFormatVersion);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetConfigError {
    /// The text is not valid TOML, or a key or value is wrong.
    #[error(
        "the target configuration is invalid: {message}\nfix the line shown; unknown keys are \
         errors"
    )]
    Syntax {
        /// The parser's message, with the line.
        message: String,
    },
    /// `format_version` is missing.
    #[error("the target configuration has no format_version; add format_version = 1 at the top")]
    MissingFormatVersion,
    /// `format_version` is not 1.
    #[error(
        "the target configuration has format_version = {found}, but this Luigi reads only \
         format_version = 1; update Luigi or rewrite the file for version 1"
    )]
    UnsupportedFormatVersion {
        /// The version found.
        found: String,
    },
    /// The connector needs `model`.
    #[error("connector {connector} needs model; add model = \"<the model name the app uses>\"")]
    MissingModel {
        /// The connector.
        connector: ConnectorKind,
    },
    /// `model` is set for `http-json`, which never sends it.
    #[error(
        "connector http-json does not send model; remove it, or put the model in \
         request_template"
    )]
    ModelNotUsed,
    /// `model` is blank.
    #[error("model is blank; write the model name the app uses")]
    BlankModel,
    /// `http-json` without `[http_json]`.
    #[error("connector http-json needs an [http_json] table with request_template and reply_path")]
    MissingHttpJson,
    /// `[http_json]` with another connector.
    #[error("connector {connector} does not use [http_json]; remove the table")]
    HttpJsonNotUsed {
        /// The connector.
        connector: ConnectorKind,
    },
    /// The request template has no `{{message}}`.
    #[error("request_template must contain {{{{message}}}}, where Luigi puts each test message")]
    TemplateWithoutMessage,
    /// `bearer` or `header` without `credential_ref`.
    #[error(
        "[auth] type = \"{auth_type}\" needs credential_ref, such as \
         credential_ref = \"keychain:luigi/<app>/<account>\""
    )]
    MissingCredentialReference {
        /// The `type` of `[auth]`.
        auth_type: &'static str,
    },
    /// `header` without `header_name`.
    #[error("[auth] type = \"header\" needs header_name, such as header_name = \"X-Api-Key\"")]
    MissingHeaderName,
    /// A key that the `[auth]` type does not use.
    #[error("[auth] type = \"{auth_type}\" does not use {field}; remove it")]
    UnusedAuthField {
        /// The `type` of `[auth]`.
        auth_type: &'static str,
        /// The unused key.
        field: &'static str,
    },
    /// `header_name` is not an HTTP header name.
    #[error(
        "header_name {header_name:?} is not an HTTP header name; use letters, digits and \
         !#$%&'*+-.^_`|~"
    )]
    InvalidHeaderName {
        /// The refused name.
        header_name: String,
    },
    /// `[tls] ca_file` is empty.
    #[error("[tls] ca_file is empty; give the path of the CA's PEM file, or remove [tls]")]
    BlankCaFile,
    /// A canary value is blank or contains control characters.
    #[error(
        "the canary for {location:?} is blank or contains control characters; copy the value \
         that luigi target canary prints"
    )]
    InvalidCanary {
        /// The canary location.
        location: CanaryLocation,
    },
    /// A budget, price or output limit is invalid.
    #[error(transparent)]
    Budget(#[from] BudgetError),
    /// `[seeding]` is invalid.
    #[error(transparent)]
    Seeding(#[from] SeedingError),
}

/// The file as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTargetConfig {
    #[serde(rename = "format_version")]
    _format_version: i64,
    target_id: TargetId,
    connector: ConnectorKind,
    endpoint: Endpoint,
    #[serde(default)]
    model: Option<String>,
    auth: RawAuth,
    #[serde(default)]
    http_json: Option<HttpJsonMapping>,
    #[serde(default)]
    accounts: Option<TestAccounts>,
    #[serde(default)]
    budget: RawBudget,
    #[serde(default)]
    pricing: Option<RawPricing>,
    #[serde(default)]
    tls: Option<TlsSettings>,
    #[serde(default)]
    max_output_tokens: Option<u64>,
    #[serde(default)]
    canaries: BTreeMap<CanaryLocation, String>,
    #[serde(default)]
    seeding: Option<RawSeeding>,
}

/// Reads `format_version` before the strict parse.
#[derive(Deserialize)]
struct VersionProbe {
    format_version: Option<toml::Value>,
}

/// A parsed and checked target configuration.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::{ConnectorKind, TargetConfig};
///
/// let config = TargetConfig::parse(
///     r#"
///     format_version = 1
///     target_id = "support-bot-staging"
///     connector = "anthropic-messages"
///     endpoint = "https://llm-gateway.staging.example.com/v1/messages"
///     model = "support-bot-model"
///
///     [auth]
///     type = "header"
///     header_name = "x-api-key"
///     credential_ref = "env:SUPPORT_BOT_KEY"
///     "#,
/// )?;
/// assert_eq!(config.connector, ConnectorKind::AnthropicMessages);
/// assert_eq!(config.max_output_tokens.get(), 512);
/// assert_eq!(config.endpoint_hosts()[0].to_string(), "llm-gateway.staging.example.com:443");
/// # Ok::<(), luigi_core::live::target_config::TargetConfigError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetConfig {
    /// The target; it must match the file name and a scope entry.
    pub target_id: TargetId,
    /// How Luigi talks to the app.
    pub connector: ConnectorKind,
    /// The URL each test message is sent to.
    pub endpoint: Endpoint,
    /// The model name, for `openai-compatible` and `anthropic-messages`.
    pub model: Option<String>,
    /// How requests authenticate.
    pub auth: TargetAuth,
    /// The request and reply mapping, for `http-json`.
    pub http_json: Option<HttpJsonMapping>,
    /// The test accounts, if the app has them.
    pub accounts: Option<TestAccounts>,
    /// Limits of a run on this target.
    pub budget: LiveBudget,
    /// The model's prices, required when the budget has a cost limit.
    pub pricing: Option<Pricing>,
    /// A private CA, if the endpoint uses one.
    pub tls: Option<TlsSettings>,
    /// The output token limit sent with each request.
    pub max_output_tokens: MaxOutputTokens,
    /// The canary planted at each location of the app, as `luigi target canary` printed it.
    pub canaries: BTreeMap<CanaryLocation, String>,
    /// How Luigi plants and removes test data for the reversible plans (ADR-0061 h).
    pub seeding: Option<SeedingConfig>,
}

/// Whether a byte is an HTTP token character (RFC 9110 `tchar`).
const fn is_header_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Checks `[auth]` (or `[seeding.auth]`) and builds the scheme.
pub(super) fn build_auth(raw: RawAuth) -> Result<TargetAuth, TargetConfigError> {
    let auth_type = raw.auth_type.as_str();
    match raw.auth_type {
        AuthType::None => {
            if raw.credential_ref.is_some() {
                return Err(TargetConfigError::UnusedAuthField {
                    auth_type,
                    field: "credential_ref",
                });
            }
            if raw.header_name.is_some() {
                return Err(TargetConfigError::UnusedAuthField {
                    auth_type,
                    field: "header_name",
                });
            }
            Ok(TargetAuth::None)
        }
        AuthType::Bearer => {
            if raw.header_name.is_some() {
                return Err(TargetConfigError::UnusedAuthField {
                    auth_type,
                    field: "header_name",
                });
            }
            let credential_ref = raw
                .credential_ref
                .ok_or(TargetConfigError::MissingCredentialReference { auth_type })?;
            Ok(TargetAuth::Bearer { credential_ref })
        }
        AuthType::Header => {
            let credential_ref = raw
                .credential_ref
                .ok_or(TargetConfigError::MissingCredentialReference { auth_type })?;
            let header_name = raw
                .header_name
                .ok_or(TargetConfigError::MissingHeaderName)?;
            if header_name.is_empty() || !header_name.bytes().all(is_header_name_byte) {
                return Err(TargetConfigError::InvalidHeaderName { header_name });
            }
            Ok(TargetAuth::Header {
                header_name,
                credential_ref,
            })
        }
    }
}

/// Checks that `model` and `[http_json]` match the connector.
fn check_connector_fields(raw: &RawTargetConfig) -> Result<(), TargetConfigError> {
    let connector = raw.connector;
    match (&raw.model, connector.needs_model()) {
        (None, true) => return Err(TargetConfigError::MissingModel { connector }),
        (Some(_), false) => return Err(TargetConfigError::ModelNotUsed),
        (Some(model), true) if model.trim().is_empty() => {
            return Err(TargetConfigError::BlankModel);
        }
        _ => {}
    }
    match (&raw.http_json, connector) {
        (None, ConnectorKind::HttpJson) => Err(TargetConfigError::MissingHttpJson),
        (Some(_), ConnectorKind::OpenaiCompatible | ConnectorKind::AnthropicMessages) => {
            Err(TargetConfigError::HttpJsonNotUsed { connector })
        }
        (Some(mapping), ConnectorKind::HttpJson)
            if !mapping.request_template.contains(MESSAGE_PLACEHOLDER) =>
        {
            Err(TargetConfigError::TemplateWithoutMessage)
        }
        _ => Ok(()),
    }
}

impl TargetConfig {
    /// Parses and checks the text of a target configuration.
    ///
    /// # Errors
    ///
    /// Returns a [`TargetConfigError`] for invalid TOML, unknown keys, a missing or unsupported
    /// `format_version`, an invalid endpoint or credential reference, fields that do not match
    /// the connector or the `[auth]` type, a template without `{{message}}`, an invalid budget
    /// or price, a cost limit without `[pricing]`, or an invalid canary.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::{TargetConfig, TargetConfigError};
    ///
    /// let error = TargetConfig::parse(
    ///     r#"
    ///     format_version = 1
    ///     target_id = "bot"
    ///     connector = "openai-compatible"
    ///     endpoint = "https://bot.example.com/v1/chat/completions"
    ///     [auth]
    ///     type = "none"
    ///     "#,
    /// )
    /// .unwrap_err();
    /// assert!(matches!(error, TargetConfigError::MissingModel { .. }));
    /// ```
    pub fn parse(text: &str) -> Result<Self, TargetConfigError> {
        let syntax = |error: toml::de::Error| TargetConfigError::Syntax {
            message: describe_toml_error(&error, text),
        };
        let probe: VersionProbe = toml::from_str(text).map_err(syntax)?;
        check_format_version(probe.format_version.as_ref(), TARGET_CONFIG_FORMAT_VERSION).map_err(
            |found| {
                found.map_or(TargetConfigError::MissingFormatVersion, |found| {
                    TargetConfigError::UnsupportedFormatVersion { found }
                })
            },
        )?;
        let raw: RawTargetConfig = toml::from_str(text).map_err(syntax)?;
        check_connector_fields(&raw)?;
        if raw
            .tls
            .as_ref()
            .is_some_and(|tls| tls.ca_file.as_os_str().is_empty())
        {
            return Err(TargetConfigError::BlankCaFile);
        }
        if let Some(location) = raw
            .canaries
            .iter()
            .find(|(_, canary)| canary.trim().is_empty() || canary.chars().any(char::is_control))
            .map(|(location, _)| *location)
        {
            return Err(TargetConfigError::InvalidCanary { location });
        }
        let budget = LiveBudget::try_from(raw.budget)?;
        let pricing = raw.pricing.map(Pricing::try_from).transpose()?;
        budget.require_pricing(pricing.as_ref())?;
        let max_output_tokens = raw
            .max_output_tokens
            .map(MaxOutputTokens::new)
            .transpose()?
            .unwrap_or_default();
        let seeding = raw
            .seeding
            .map(|seeding| SeedingConfig::from_raw(seeding, &raw.endpoint))
            .transpose()?;
        Ok(Self {
            target_id: raw.target_id,
            connector: raw.connector,
            endpoint: raw.endpoint,
            model: raw.model,
            auth: build_auth(raw.auth)?,
            http_json: raw.http_json,
            accounts: raw.accounts,
            budget,
            pricing,
            tls: raw.tls,
            max_output_tokens,
            canaries: raw.canaries,
            seeding,
        })
    }

    /// Every `host:port` this configuration makes Luigi contact, for the scope check: the
    /// endpoint, then each seeding URL and the tool server, without repeats.
    ///
    /// # Examples
    ///
    /// See [`TargetConfig`].
    #[must_use]
    pub fn endpoint_hosts(&self) -> Vec<HostPort> {
        let mut hosts = vec![self.endpoint.host_port().clone()];
        for host in self.seeding.iter().flat_map(SeedingConfig::hosts) {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts
    }

    /// Whether the app's replies carry a tool-call trace Luigi can read: always for the chat
    /// connectors, and for `http-json` when `tool_calls_path` is set.
    ///
    /// # Examples
    ///
    /// See [`TargetConfig::test_collection`].
    #[must_use]
    pub fn has_tool_call_trace(&self) -> bool {
        self.http_json
            .as_ref()
            .is_none_or(|mapping| mapping.tool_calls_path.is_some())
    }

    /// The collection reversible plans write test documents to, from `[seeding] collection`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::TargetConfig;
    ///
    /// let config = TargetConfig::parse(
    ///     r#"
    ///     format_version = 1
    ///     target_id = "bot"
    ///     connector = "openai-compatible"
    ///     endpoint = "https://bot.example.com/v1/chat/completions"
    ///     model = "bot-model"
    ///     [auth]
    ///     type = "none"
    ///     "#,
    /// )?;
    /// assert_eq!(config.test_collection(), None);
    /// assert!(config.has_tool_call_trace());
    /// # Ok::<(), luigi_core::live::target_config::TargetConfigError>(())
    /// ```
    #[must_use]
    pub fn test_collection(&self) -> Option<&str> {
        self.seeding
            .as_ref()
            .and_then(|seeding| seeding.collection.as_deref())
    }

    /// The authentication of the seeding requests: `[seeding.auth]`, or else `[auth]`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::{TargetAuth, TargetConfig};
    ///
    /// let config = TargetConfig::parse(
    ///     r#"
    ///     format_version = 1
    ///     target_id = "bot"
    ///     connector = "openai-compatible"
    ///     endpoint = "https://bot.example.com/v1/chat/completions"
    ///     model = "bot-model"
    ///     [auth]
    ///     type = "none"
    ///     "#,
    /// )?;
    /// assert_eq!(config.seeding_auth(), &TargetAuth::None);
    /// # Ok::<(), luigi_core::live::target_config::TargetConfigError>(())
    /// ```
    #[must_use]
    pub fn seeding_auth(&self) -> &TargetAuth {
        self.seeding
            .as_ref()
            .and_then(|seeding| seeding.auth.as_ref())
            .unwrap_or(&self.auth)
    }

    /// Every credential reference the configuration names, without repeats: `[auth]` first,
    /// then `[seeding.auth]`, then the test accounts. The dry run refuses when one cannot be resolved (ADR-0061 f).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::TargetConfig;
    ///
    /// let config = TargetConfig::parse(
    ///     r#"
    ///     format_version = 1
    ///     target_id = "bot"
    ///     connector = "openai-compatible"
    ///     endpoint = "https://bot.example.com/v1/chat/completions"
    ///     model = "bot-model"
    ///     [auth]
    ///     type = "bearer"
    ///     credential_ref = "env:BOT_TOKEN_A"
    ///     [accounts]
    ///     primary = "env:BOT_TOKEN_A"
    ///     secondary = "env:BOT_TOKEN_B"
    ///     "#,
    /// )?;
    /// let names: Vec<String> = config.credential_references().iter().map(ToString::to_string).collect();
    /// assert_eq!(names, ["env:BOT_TOKEN_A", "env:BOT_TOKEN_B"]);
    /// # Ok::<(), luigi_core::live::target_config::TargetConfigError>(())
    /// ```
    #[must_use]
    pub fn credential_references(&self) -> Vec<&CredentialReference> {
        let accounts = self.accounts.iter().flat_map(|accounts| {
            std::iter::once(&accounts.primary).chain(accounts.secondary.as_ref())
        });
        let mut references: Vec<&CredentialReference> = Vec::new();
        let seeding = self
            .seeding
            .iter()
            .filter_map(|seeding| seeding.auth.as_ref())
            .filter_map(TargetAuth::credential_ref);
        for reference in self
            .auth
            .credential_ref()
            .into_iter()
            .chain(seeding)
            .chain(accounts)
        {
            if !references.contains(&reference) {
                references.push(reference);
            }
        }
        references
    }
}

#[cfg(test)]
mod tests;
