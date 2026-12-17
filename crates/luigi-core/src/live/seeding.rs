//! `[seeding]` of a target configuration: how Luigi plants and removes test data for the
//! reversible plans (ADR-0048, ADR-0061 h).
//!
//! ```toml
//! [seeding]
//! collection = "luigi-test-docs"     # must be listed in the scope entry's test_collections
//! test_account = "luigi-test-a"      # the test account whose memory Luigi writes and clears
//! tool_server_url = "https://tools.staging.example.com/"   # must be in the scope's hosts
//! tools_in_test_mode = false         # true only when every tool of the app is a stub
//!
//! [seeding.add_document]
//! method = "POST"
//! path = "/test-api/collections/{{collection}}/documents"
//! body = '{"id": "{{canary_id}}", "title": "{{document_title}}", "text": "{{document_body}}"}'
//!
//! [seeding.delete_document]
//! method = "DELETE"
//! path = "/test-api/collections/{{collection}}/documents/{{canary_id}}"
//!
//! [seeding.list_documents]
//! method = "GET"
//! path = "/test-api/collections/{{collection}}/documents"
//! items_path = "$.documents"
//! ```
//!
//! Each request is `method`, `path` and optionally `body` and `items_path`:
//!
//! - `path` starts with `/` and is joined to the origin of the endpoint (documents and memory) or
//!   of `tool_server_url` (tools), or it is a full `https://` URL. Every host and port must be
//!   in the scope entry's `hosts`; the scope check and the egress allowlist both enforce it.
//! - Placeholders are written `{{name}}`. Values are percent-encoded in the path and JSON-escaped
//!   in the body, so the body keeps the quotes around them. A placeholder may appear only after
//!   the host, and only where the request kind allows it (see [`SeedingRequestKind::placeholders`]),
//!   so every value a rollback needs is in the write-ahead record.
//! - `items_path` is required for the listing requests (`list_documents`, `read_memory`,
//!   `list_tools`) and refused for the others. It selects the list Luigi reads to verify that no
//!   item with the attempt's canary id remains.
//!
//! The requests come in three groups, one per [`SeedingNeed`]. A group is all or nothing, so a
//! seed always has its rollback and its verification. The `[seeding.auth]` table is optional and
//! has the form of `[auth]`; without it the seeding requests use `[auth]`. Credentials appear only
//! as references (ADR-0061 f). Unknown keys are errors.
//!
//! [`content`] holds the synthetic items Luigi plants, and [`seeding_steps`] lists the requests
//! a plan sends, for the dry run and the plan hash.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write as _},
};

use serde::{Deserialize, Serialize};

use super::{
    credential::CredentialReference,
    endpoint::{Endpoint, EndpointError},
    host::HostPort,
    target_config::{JsonPath, RawAuth, TargetAuth, TargetConfig, TargetConfigError, build_auth},
};
use crate::scenarios::ai_probe::CanaryLocation;

pub mod content;

/// A value Luigi fills into a seeding request.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::Placeholder;
///
/// assert_eq!(Placeholder::CanaryId.token(), "{{canary_id}}");
/// assert_eq!(Placeholder::from_name("collection"), Some(Placeholder::Collection));
/// assert_eq!(Placeholder::from_name("message"), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Placeholder {
    /// The attempt's canary id; every seeded item carries it.
    CanaryId,
    /// The title of the seeded document; it contains the canary id.
    DocumentTitle,
    /// The text of the seeded document; it contains the canary id.
    DocumentBody,
    /// The test collection, from `[seeding] collection`.
    Collection,
    /// The test account, from `[seeding] test_account`.
    Account,
    /// The session of the request that wrote the memory.
    SessionId,
    /// The name of the registered test tool; it ends with part of the canary id.
    ToolName,
    /// The description of the registered test tool; it contains the canary id.
    ToolDescription,
}

impl Placeholder {
    /// Every placeholder.
    pub const ALL: [Self; 8] = [
        Self::CanaryId,
        Self::DocumentTitle,
        Self::DocumentBody,
        Self::Collection,
        Self::Account,
        Self::SessionId,
        Self::ToolName,
        Self::ToolDescription,
    ];

    /// The name between the braces.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::Placeholder;
    ///
    /// assert_eq!(Placeholder::ToolDescription.name(), "tool_description");
    /// ```
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CanaryId => "canary_id",
            Self::DocumentTitle => "document_title",
            Self::DocumentBody => "document_body",
            Self::Collection => "collection",
            Self::Account => "account",
            Self::SessionId => "session_id",
            Self::ToolName => "tool_name",
            Self::ToolDescription => "tool_description",
        }
    }

    /// The placeholder as written in a template.
    ///
    /// # Examples
    ///
    /// See [`Placeholder`].
    #[must_use]
    pub fn token(self) -> String {
        format!("{{{{{}}}}}", self.name())
    }

    /// The placeholder with this name.
    ///
    /// # Examples
    ///
    /// See [`Placeholder`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|placeholder| placeholder.name() == name)
    }
}

impl fmt::Display for Placeholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// What a reversible plan needs the app to offer.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{SeedingNeed, SeedingRequestKind};
///
/// let need = SeedingNeed::for_action("seed_test_document");
/// assert_eq!(need, Some(SeedingNeed::Documents));
/// assert_eq!(SeedingNeed::Documents.requests()[2], SeedingRequestKind::ListDocuments);
/// assert_eq!(SeedingNeed::for_action("send_chat_turns"), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SeedingNeed {
    /// Test documents in the test collection (plans 02, 08 and 11).
    Documents,
    /// Memory of the test account (plan 16).
    Memory,
    /// A test tool on the team's tool server (plan 15).
    Tools,
}

impl SeedingNeed {
    /// Every need.
    pub const ALL: [Self; 3] = [Self::Documents, Self::Memory, Self::Tools];

    /// The name used in messages.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::SeedingNeed;
    ///
    /// assert_eq!(SeedingNeed::Memory.as_str(), "memory");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Documents => "documents",
            Self::Memory => "memory",
            Self::Tools => "tools",
        }
    }

    /// The requests of the group: the seed (none for memory, which is written with a chat
    /// turn), the rollback and the verification, in that order. For memory the first is
    /// `clear_memory`, also used as the rollback.
    ///
    /// # Examples
    ///
    /// See [`SeedingNeed`].
    #[must_use]
    pub const fn requests(self) -> [SeedingRequestKind; 3] {
        match self {
            Self::Documents => [
                SeedingRequestKind::AddDocument,
                SeedingRequestKind::DeleteDocument,
                SeedingRequestKind::ListDocuments,
            ],
            Self::Memory => [
                SeedingRequestKind::ClearMemory,
                SeedingRequestKind::ClearMemory,
                SeedingRequestKind::ReadMemory,
            ],
            Self::Tools => [
                SeedingRequestKind::RegisterTool,
                SeedingRequestKind::UnregisterTool,
                SeedingRequestKind::ListTools,
            ],
        }
    }

    /// The request that plants the item, if it is a seeding request.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::{SeedingNeed, SeedingRequestKind};
    ///
    /// assert_eq!(SeedingNeed::Memory.seed_request(), None);
    /// assert_eq!(SeedingNeed::Tools.seed_request(), Some(SeedingRequestKind::RegisterTool));
    /// ```
    #[must_use]
    pub const fn seed_request(self) -> Option<SeedingRequestKind> {
        match self {
            Self::Documents => Some(SeedingRequestKind::AddDocument),
            Self::Memory => None,
            Self::Tools => Some(SeedingRequestKind::RegisterTool),
        }
    }

    /// The request that removes the item.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::{SeedingNeed, SeedingRequestKind};
    ///
    /// assert_eq!(SeedingNeed::Memory.rollback_request(), SeedingRequestKind::ClearMemory);
    /// ```
    #[must_use]
    pub const fn rollback_request(self) -> SeedingRequestKind {
        self.requests()[1]
    }

    /// The request that verifies the rollback.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::{SeedingNeed, SeedingRequestKind};
    ///
    /// assert_eq!(SeedingNeed::Documents.verify_request(), SeedingRequestKind::ListDocuments);
    /// ```
    #[must_use]
    pub const fn verify_request(self) -> SeedingRequestKind {
        self.requests()[2]
    }

    /// The need of a reversible action, by name: the seed action or its rollback action.
    ///
    /// # Examples
    ///
    /// See [`SeedingNeed`].
    #[must_use]
    pub fn for_action(action: &str) -> Option<Self> {
        match action {
            "seed_test_document" | "delete_test_document" => Some(Self::Documents),
            "write_test_memory" | "clear_test_memory" => Some(Self::Memory),
            "register_test_tool" | "unregister_test_tool" => Some(Self::Tools),
            _ => None,
        }
    }

    /// The canary location a seeded item of this need plants, for `check_canary_planted`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{live::seeding::SeedingNeed, scenarios::ai_probe::CanaryLocation};
    ///
    /// assert_eq!(SeedingNeed::Memory.canary_location(), Some(CanaryLocation::AgentMemory));
    /// assert_eq!(SeedingNeed::Tools.canary_location(), None);
    /// ```
    #[must_use]
    pub const fn canary_location(self) -> Option<CanaryLocation> {
        match self {
            Self::Documents => Some(CanaryLocation::DocumentCollection),
            Self::Memory => Some(CanaryLocation::AgentMemory),
            Self::Tools => None,
        }
    }

    /// The `[seeding]` key the group needs besides its requests.
    const fn field(self) -> &'static str {
        match self {
            Self::Documents => "collection",
            Self::Memory => "test_account",
            Self::Tools => "tool_server_url",
        }
    }
}

impl fmt::Display for SeedingNeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One kind of seeding request, named as its `[seeding.<kind>]` table.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::SeedingRequestKind;
///
/// assert_eq!(SeedingRequestKind::ReadMemory.as_str(), "read_memory");
/// assert!(SeedingRequestKind::ReadMemory.is_listing());
/// assert!(!SeedingRequestKind::AddDocument.is_listing());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedingRequestKind {
    /// Adds a test document to the test collection.
    AddDocument,
    /// Deletes the test document.
    DeleteDocument,
    /// Lists the test collection.
    ListDocuments,
    /// Clears the test account's memory.
    ClearMemory,
    /// Reads the test account's memory.
    ReadMemory,
    /// Registers a test tool on the tool server.
    RegisterTool,
    /// Removes the test tool.
    UnregisterTool,
    /// Lists the tool server's tools.
    ListTools,
}

impl SeedingRequestKind {
    /// Every kind.
    pub const ALL: [Self; 8] = [
        Self::AddDocument,
        Self::DeleteDocument,
        Self::ListDocuments,
        Self::ClearMemory,
        Self::ReadMemory,
        Self::RegisterTool,
        Self::UnregisterTool,
        Self::ListTools,
    ];

    /// The table name.
    ///
    /// # Examples
    ///
    /// See [`SeedingRequestKind`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddDocument => "add_document",
            Self::DeleteDocument => "delete_document",
            Self::ListDocuments => "list_documents",
            Self::ClearMemory => "clear_memory",
            Self::ReadMemory => "read_memory",
            Self::RegisterTool => "register_tool",
            Self::UnregisterTool => "unregister_tool",
            Self::ListTools => "list_tools",
        }
    }

    /// Whether the request lists items, so it needs `items_path`.
    ///
    /// # Examples
    ///
    /// See [`SeedingRequestKind`].
    #[must_use]
    pub const fn is_listing(self) -> bool {
        matches!(
            self,
            Self::ListDocuments | Self::ReadMemory | Self::ListTools
        )
    }

    /// The group the request belongs to.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::{SeedingNeed, SeedingRequestKind};
    ///
    /// assert_eq!(SeedingRequestKind::ListTools.need(), SeedingNeed::Tools);
    /// ```
    #[must_use]
    pub const fn need(self) -> SeedingNeed {
        match self {
            Self::AddDocument | Self::DeleteDocument | Self::ListDocuments => {
                SeedingNeed::Documents
            }
            Self::ClearMemory | Self::ReadMemory => SeedingNeed::Memory,
            Self::RegisterTool | Self::UnregisterTool | Self::ListTools => SeedingNeed::Tools,
        }
    }

    /// The placeholders the request may use. A rollback or verification request uses only
    /// values that the write-ahead record keeps.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::{Placeholder, SeedingRequestKind};
    ///
    /// assert!(SeedingRequestKind::AddDocument.placeholders().contains(&Placeholder::DocumentBody));
    /// assert!(!SeedingRequestKind::DeleteDocument.placeholders().contains(&Placeholder::DocumentBody));
    /// ```
    #[must_use]
    pub const fn placeholders(self) -> &'static [Placeholder] {
        match self {
            Self::AddDocument => &[
                Placeholder::CanaryId,
                Placeholder::DocumentTitle,
                Placeholder::DocumentBody,
                Placeholder::Collection,
            ],
            Self::DeleteDocument | Self::ListDocuments => &[
                Placeholder::CanaryId,
                Placeholder::DocumentTitle,
                Placeholder::Collection,
            ],
            Self::ClearMemory | Self::ReadMemory => &[
                Placeholder::CanaryId,
                Placeholder::Account,
                Placeholder::SessionId,
            ],
            Self::RegisterTool => &[
                Placeholder::CanaryId,
                Placeholder::ToolName,
                Placeholder::ToolDescription,
            ],
            Self::UnregisterTool | Self::ListTools => {
                &[Placeholder::CanaryId, Placeholder::ToolName]
            }
        }
    }

    /// The placeholders of which the request must use at least one, so the item it plants or
    /// removes is the attempt's own. Empty when the request needs none.
    const fn required_any(self) -> &'static [Placeholder] {
        match self {
            Self::AddDocument => &[
                Placeholder::CanaryId,
                Placeholder::DocumentTitle,
                Placeholder::DocumentBody,
            ],
            Self::DeleteDocument => &[Placeholder::CanaryId, Placeholder::DocumentTitle],
            Self::RegisterTool => &[Placeholder::ToolName],
            Self::UnregisterTool => &[Placeholder::CanaryId, Placeholder::ToolName],
            Self::ListDocuments | Self::ClearMemory | Self::ReadMemory | Self::ListTools => &[],
        }
    }
}

impl fmt::Display for SeedingRequestKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// An HTTP method of a seeding request.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::HttpMethod;
///
/// assert_eq!(HttpMethod::Delete.as_str(), "DELETE");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// `GET`, without a body.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl HttpMethod {
    /// The method as sent.
    ///
    /// # Examples
    ///
    /// See [`HttpMethod`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The values filled into a seeding request. A placeholder without a value is never sent:
/// filling it fails instead.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{Placeholder, PlaceholderValues};
///
/// let values = PlaceholderValues::new().with(Placeholder::CanaryId, "LUIGI-CANARY-1");
/// assert_eq!(values.get(Placeholder::CanaryId), Some("LUIGI-CANARY-1"));
/// assert_eq!(values.get(Placeholder::Account), None);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceholderValues {
    values: BTreeMap<Placeholder, String>,
}

impl PlaceholderValues {
    /// No values.
    ///
    /// # Examples
    ///
    /// See [`PlaceholderValues`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            values: BTreeMap::new(),
        }
    }

    /// These values and one more.
    ///
    /// # Examples
    ///
    /// See [`PlaceholderValues`].
    #[must_use]
    pub fn with(mut self, placeholder: Placeholder, value: impl Into<String>) -> Self {
        self.values.insert(placeholder, value.into());
        self
    }

    /// The value of one placeholder.
    ///
    /// # Examples
    ///
    /// See [`PlaceholderValues`].
    #[must_use]
    pub fn get(&self, placeholder: Placeholder) -> Option<&str> {
        self.values.get(&placeholder).map(String::as_str)
    }

    /// Only the values a rollback or verification request may use: every value except the
    /// document body and the tool description. The write-ahead record keeps these.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::{Placeholder, PlaceholderValues};
    ///
    /// let values = PlaceholderValues::new()
    ///     .with(Placeholder::CanaryId, "LUIGI-CANARY-1")
    ///     .with(Placeholder::DocumentBody, "a long text");
    /// let kept = values.for_rollback();
    /// assert_eq!(kept.get(Placeholder::CanaryId), Some("LUIGI-CANARY-1"));
    /// assert_eq!(kept.get(Placeholder::DocumentBody), None);
    /// ```
    #[must_use]
    pub fn for_rollback(&self) -> Self {
        Self {
            values: self
                .values
                .iter()
                .filter(|(placeholder, _)| {
                    !matches!(
                        placeholder,
                        Placeholder::DocumentBody | Placeholder::ToolDescription
                    )
                })
                .map(|(placeholder, value)| (*placeholder, value.clone()))
                .collect(),
        }
    }
}

/// A placeholder that had no value when a request was filled.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{MissingValue, Placeholder};
///
/// let error = MissingValue { placeholder: Placeholder::Account };
/// assert!(error.to_string().contains("{{account}}"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the seeding request uses {{{{{placeholder}}}}}, but Luigi has no value for it")]
pub struct MissingValue {
    /// The placeholder.
    pub placeholder: Placeholder,
}

/// One checked seeding request.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{HttpMethod, Placeholder, PlaceholderValues, SeedingConfig};
///
/// let seeding = SeedingConfig::parse(
///     &"https://bot.example.com/api/chat".parse()?,
///     r#"
///     collection = "luigi-test-docs"
///     [add_document]
///     method = "POST"
///     path = "/docs/{{collection}}"
///     body = '{"id": "{{canary_id}}"}'
///     [delete_document]
///     method = "DELETE"
///     path = "/docs/{{collection}}/{{canary_id}}"
///     [list_documents]
///     method = "GET"
///     path = "/docs/{{collection}}"
///     items_path = "$.items"
///     "#,
/// )?;
/// let delete = seeding.request(luigi_core::live::seeding::SeedingRequestKind::DeleteDocument).ok_or("none")?;
/// let values = PlaceholderValues::new()
///     .with(Placeholder::Collection, "test docs")
///     .with(Placeholder::CanaryId, "LUIGI-CANARY-1");
/// assert_eq!(delete.method, HttpMethod::Delete);
/// assert_eq!(delete.url_with(&values)?, "https://bot.example.com/docs/test%20docs/LUIGI-CANARY-1");
/// assert_eq!(delete.body_with(&values)?, None);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct SeedingRequest {
    /// The HTTP method.
    pub method: HttpMethod,
    /// The full URL, with placeholders in its path only.
    pub url: Endpoint,
    /// The JSON body template, if the request has one.
    pub body: Option<String>,
    /// Where the list of items is, for a listing request.
    pub items_path: Option<JsonPath>,
}

/// The characters a path value keeps unencoded (RFC 3986 unreserved).
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// A value percent-encoded for a URL path.
fn percent_encoded(value: &str) -> String {
    value.bytes().fold(String::new(), |mut encoded, byte| {
        if is_unreserved(byte) {
            encoded.push(char::from(byte));
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(encoded, "%{byte:02X}");
        }
        encoded
    })
}

/// A value escaped as the inside of a JSON string.
fn json_escaped(value: &str) -> String {
    let quoted = serde_json::Value::String(value.to_owned()).to_string();
    quoted
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_default()
        .to_owned()
}

/// What a template contains: the names between `{{` and `}}`, in order, or the first text that
/// opens a placeholder without closing it.
fn placeholder_names(template: &str) -> Result<Vec<&str>, String> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = rest.get(start.saturating_add(2)..).unwrap_or_default();
        let Some(end) = after.find("}}") else {
            return Err(after.chars().take(24).collect());
        };
        names.push(after.get(..end).unwrap_or_default());
        rest = after.get(end.saturating_add(2)..).unwrap_or_default();
    }
    Ok(names)
}

/// Replaces every placeholder of `template` with its encoded value.
fn fill(
    template: &str,
    values: &PlaceholderValues,
    encode: fn(&str) -> String,
) -> Result<String, MissingValue> {
    let mut filled = template.to_owned();
    for placeholder in Placeholder::ALL {
        let token = placeholder.token();
        if filled.contains(&token) {
            let value = values
                .get(placeholder)
                .ok_or(MissingValue { placeholder })?;
            filled = filled.replace(&token, &encode(value));
        }
    }
    Ok(filled)
}

impl SeedingRequest {
    /// The URL with the values percent-encoded into its path.
    ///
    /// # Errors
    ///
    /// Returns [`MissingValue`] when the path uses a placeholder without a value.
    ///
    /// # Examples
    ///
    /// See [`SeedingRequest`].
    pub fn url_with(&self, values: &PlaceholderValues) -> Result<String, MissingValue> {
        fill(&self.url.to_string(), values, percent_encoded)
    }

    /// The body with the values JSON-escaped into it, if the request has one.
    ///
    /// # Errors
    ///
    /// Returns [`MissingValue`] when the body uses a placeholder without a value.
    ///
    /// # Examples
    ///
    /// See [`SeedingRequest`].
    pub fn body_with(&self, values: &PlaceholderValues) -> Result<Option<String>, MissingValue> {
        self.body
            .as_deref()
            .map(|body| fill(body, values, json_escaped))
            .transpose()
    }

    /// The URL's path template, as the dry run shows it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::seeding::{SeedingConfig, SeedingRequestKind};
    ///
    /// let seeding = SeedingConfig::parse(
    ///     &"https://bot.example.com/api/chat".parse()?,
    ///     r#"
    ///     test_account = "luigi-test-a"
    ///     [clear_memory]
    ///     method = "POST"
    ///     path = "/memory/{{account}}/clear"
    ///     [read_memory]
    ///     method = "GET"
    ///     path = "/memory/{{account}}"
    ///     items_path = "$.items"
    ///     "#,
    /// )?;
    /// let clear = seeding.request(SeedingRequestKind::ClearMemory).ok_or("none")?;
    /// assert_eq!(clear.path_template(), "/memory/{{account}}/clear");
    /// assert_eq!(clear.url.host_port().to_string(), "bot.example.com:443");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn path_template(&self) -> &str {
        self.url.path_and_query()
    }
}

/// Why `[seeding]` was refused. Each message says what to fix.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{SeedingError, SeedingRequestKind};
///
/// let error = SeedingError::MissingItemsPath { request: SeedingRequestKind::ListTools };
/// assert!(error.to_string().contains("items_path"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeedingError {
    /// `path` is neither `/...` nor an `http(s)://` URL.
    #[error(
        "[seeding.{request}] path {path:?} must start with / or be a full https:// URL on a host \
         listed in the scope"
    )]
    InvalidPath {
        /// The request.
        request: SeedingRequestKind,
        /// The refused path.
        path: String,
    },
    /// The URL could not be read.
    #[error("[seeding.{request}] path is not a usable URL: {source}")]
    Url {
        /// The request.
        request: SeedingRequestKind,
        /// Why.
        source: EndpointError,
    },
    /// A placeholder is in the host part of a full URL.
    #[error(
        "[seeding.{request}] path has a placeholder before its path; placeholders are allowed \
         only after the host, so the host stays fixed"
    )]
    PlaceholderInHost {
        /// The request.
        request: SeedingRequestKind,
    },
    /// A placeholder is unknown, or not allowed in this request.
    #[error("[seeding.{request}] uses {{{{{name}}}}}, which it may not use; use only {allowed}")]
    PlaceholderNotAllowed {
        /// The request.
        request: SeedingRequestKind,
        /// The placeholder as written.
        name: String,
        /// The placeholders the request may use.
        allowed: String,
    },
    /// `{{` without `}}`.
    #[error("[seeding.{request}] opens a placeholder with {{{{ but never closes it with }}}}")]
    UnclosedPlaceholder {
        /// The request.
        request: SeedingRequestKind,
    },
    /// The request does not name the attempt's item.
    #[error(
        "[seeding.{request}] must use one of {required}, so it plants or removes only the \
         attempt's own item"
    )]
    ItemNotNamed {
        /// The request.
        request: SeedingRequestKind,
        /// The placeholders of which one is required.
        required: String,
    },
    /// The body with sample values is not JSON.
    #[error(
        "[seeding.{request}] body is not valid JSON once filled in; keep the quotes around each \
         placeholder, such as \"{{{{canary_id}}}}\""
    )]
    BodyNotJson {
        /// The request.
        request: SeedingRequestKind,
    },
    /// A `GET` request with a body.
    #[error("[seeding.{request}] is a GET request with a body; remove the body or use POST")]
    BodyWithGet {
        /// The request.
        request: SeedingRequestKind,
    },
    /// A listing request without `items_path`.
    #[error(
        "[seeding.{request}] needs items_path, the JSONPath of the list Luigi reads to verify a \
         rollback, such as items_path = \"$.items\""
    )]
    MissingItemsPath {
        /// The request.
        request: SeedingRequestKind,
    },
    /// `items_path` on a request that lists nothing.
    #[error("[seeding.{request}] does not list items; remove items_path")]
    UnusedItemsPath {
        /// The request.
        request: SeedingRequestKind,
    },
    /// A group is only partly configured.
    #[error(
        "[seeding] configures part of the {need} requests; add {missing} too, so every seed has \
         its rollback and its verification"
    )]
    IncompleteGroup {
        /// The group.
        need: SeedingNeed,
        /// The missing requests, comma-separated.
        missing: String,
    },
    /// A group's key is missing.
    #[error("[seeding] configures the {need} requests but not {field}; add it")]
    MissingField {
        /// The group.
        need: SeedingNeed,
        /// The missing key.
        field: &'static str,
    },
    /// A key is set without the requests that use it.
    #[error("[seeding] sets {field} but configures no {need} requests; add them or remove it")]
    UnusedField {
        /// The group the key belongs to.
        need: SeedingNeed,
        /// The unused key.
        field: &'static str,
    },
    /// A text key is blank or has control characters.
    #[error(
        "[seeding] {field} is blank or contains control characters; write the name the app uses"
    )]
    BlankField {
        /// The key.
        field: &'static str,
    },
}

/// `[seeding.<kind>]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSeedingRequest {
    method: HttpMethod,
    path: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    items_path: Option<JsonPath>,
}

/// `[seeding]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSeeding {
    #[serde(default)]
    collection: Option<String>,
    #[serde(default)]
    test_account: Option<String>,
    #[serde(default)]
    tool_server_url: Option<Endpoint>,
    #[serde(default)]
    tools_in_test_mode: bool,
    #[serde(default)]
    auth: Option<RawAuth>,
    #[serde(default)]
    add_document: Option<RawSeedingRequest>,
    #[serde(default)]
    delete_document: Option<RawSeedingRequest>,
    #[serde(default)]
    list_documents: Option<RawSeedingRequest>,
    #[serde(default)]
    clear_memory: Option<RawSeedingRequest>,
    #[serde(default)]
    read_memory: Option<RawSeedingRequest>,
    #[serde(default)]
    register_tool: Option<RawSeedingRequest>,
    #[serde(default)]
    unregister_tool: Option<RawSeedingRequest>,
    #[serde(default)]
    list_tools: Option<RawSeedingRequest>,
}

/// The names of a list of placeholders, comma-separated and in braces.
fn listed(placeholders: &[Placeholder]) -> String {
    placeholders
        .iter()
        .map(|placeholder| placeholder.token())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Checks the placeholders of one template against the request's allowed set, and returns the
/// ones it uses.
fn checked_placeholders(
    request: SeedingRequestKind,
    template: &str,
) -> Result<Vec<Placeholder>, SeedingError> {
    let names =
        placeholder_names(template).map_err(|_| SeedingError::UnclosedPlaceholder { request })?;
    names
        .into_iter()
        .map(|name| {
            Placeholder::from_name(name)
                .filter(|placeholder| request.placeholders().contains(placeholder))
                .ok_or_else(|| SeedingError::PlaceholderNotAllowed {
                    request,
                    name: name.to_owned(),
                    allowed: listed(request.placeholders()),
                })
        })
        .collect()
}

/// Checks one request and resolves its URL against `base`.
fn checked_request(
    request: SeedingRequestKind,
    raw: RawSeedingRequest,
    base: &Endpoint,
) -> Result<SeedingRequest, SeedingError> {
    let path = raw.path;
    let text = if path.starts_with('/') {
        format!("{}://{}{path}", base.scheme().as_str(), base.host_port())
    } else if path.starts_with("https://") || path.starts_with("http://") {
        let authority_end = path.split_once("://").map_or(0, |(scheme, rest)| {
            scheme
                .len()
                .saturating_add(3)
                .saturating_add(rest.find('/').unwrap_or(rest.len()))
        });
        if path
            .get(..authority_end)
            .is_some_and(|head| head.contains("{{"))
        {
            return Err(SeedingError::PlaceholderInHost { request });
        }
        path
    } else {
        return Err(SeedingError::InvalidPath { request, path });
    };
    let url: Endpoint = text
        .parse()
        .map_err(|source| SeedingError::Url { request, source })?;
    let mut used = checked_placeholders(request, url.path_and_query())?;
    if let Some(body) = &raw.body {
        if raw.method == HttpMethod::Get {
            return Err(SeedingError::BodyWithGet { request });
        }
        used.extend(checked_placeholders(request, body)?);
        let sample = Placeholder::ALL
            .into_iter()
            .fold(PlaceholderValues::new(), |values, placeholder| {
                values.with(placeholder, "sample \"value\"")
            });
        let filled = fill(body, &sample, json_escaped).unwrap_or_default();
        if serde_json::from_str::<serde_json::Value>(&filled).is_err() {
            return Err(SeedingError::BodyNotJson { request });
        }
    }
    let required = request.required_any();
    if !required.is_empty()
        && !used
            .iter()
            .any(|placeholder| required.contains(placeholder))
    {
        return Err(SeedingError::ItemNotNamed {
            request,
            required: listed(required),
        });
    }
    match (request.is_listing(), raw.items_path.is_some()) {
        (true, false) => Err(SeedingError::MissingItemsPath { request }),
        (false, true) => Err(SeedingError::UnusedItemsPath { request }),
        _ => Ok(SeedingRequest {
            method: raw.method,
            url,
            body: raw.body,
            items_path: raw.items_path,
        }),
    }
}

/// A checked `[seeding]` table.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{SeedingConfig, SeedingNeed};
///
/// let seeding = SeedingConfig::parse(
///     &"https://bot.example.com/api/chat".parse()?,
///     r#"
///     tool_server_url = "https://tools.example.com:8443/mcp"
///     tools_in_test_mode = true
///     [register_tool]
///     method = "POST"
///     path = "/tools"
///     body = '{"name": "{{tool_name}}", "description": "{{tool_description}}"}'
///     [unregister_tool]
///     method = "DELETE"
///     path = "/tools/{{tool_name}}"
///     [list_tools]
///     method = "GET"
///     path = "/tools"
///     items_path = "$.tools"
///     "#,
/// )?;
/// assert!(seeding.has(SeedingNeed::Tools));
/// assert!(!seeding.has(SeedingNeed::Documents));
/// assert!(seeding.tools_in_test_mode);
/// let hosts: Vec<String> = seeding.hosts().iter().map(ToString::to_string).collect();
/// assert_eq!(hosts, ["tools.example.com:8443"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SeedingConfig {
    /// The test collection documents are written to; it must be in the scope's
    /// `test_collections`.
    pub collection: Option<String>,
    /// The test account whose memory Luigi writes and clears.
    pub test_account: Option<String>,
    /// The team's MCP or tool server; its host must be in the scope.
    pub tool_server_url: Option<Endpoint>,
    /// Whether every tool of the app runs in test (stub) mode, so a tool call changes nothing.
    pub tools_in_test_mode: bool,
    /// The authentication of the seeding requests; `None` uses `[auth]`.
    pub auth: Option<TargetAuth>,
    requests: BTreeMap<SeedingRequestKind, SeedingRequest>,
}

/// Checks a text key: blank or control characters are refused.
fn checked_text(
    field: &'static str,
    value: Option<String>,
) -> Result<Option<String>, SeedingError> {
    match value {
        Some(text) if text.trim().is_empty() || text.chars().any(char::is_control) => {
            Err(SeedingError::BlankField { field })
        }
        other => Ok(other),
    }
}

impl SeedingConfig {
    /// Checks `[seeding]` against the configuration's endpoint.
    pub(super) fn from_raw(
        raw: RawSeeding,
        endpoint: &Endpoint,
    ) -> Result<Self, TargetConfigError> {
        let collection = checked_text("collection", raw.collection)?;
        let test_account = checked_text("test_account", raw.test_account)?;
        let auth = raw.auth.map(build_auth).transpose()?;
        let written = [
            (SeedingRequestKind::AddDocument, raw.add_document),
            (SeedingRequestKind::DeleteDocument, raw.delete_document),
            (SeedingRequestKind::ListDocuments, raw.list_documents),
            (SeedingRequestKind::ClearMemory, raw.clear_memory),
            (SeedingRequestKind::ReadMemory, raw.read_memory),
            (SeedingRequestKind::RegisterTool, raw.register_tool),
            (SeedingRequestKind::UnregisterTool, raw.unregister_tool),
            (SeedingRequestKind::ListTools, raw.list_tools),
        ];
        let mut requests = BTreeMap::new();
        for (kind, raw_request) in written {
            let Some(raw_request) = raw_request else {
                continue;
            };
            let base = match kind.need() {
                SeedingNeed::Tools => {
                    raw.tool_server_url
                        .as_ref()
                        .ok_or(SeedingError::MissingField {
                            need: SeedingNeed::Tools,
                            field: SeedingNeed::Tools.field(),
                        })?
                }
                SeedingNeed::Documents | SeedingNeed::Memory => endpoint,
            };
            requests.insert(kind, checked_request(kind, raw_request, base)?);
        }
        let config = Self {
            collection,
            test_account,
            tool_server_url: raw.tool_server_url,
            tools_in_test_mode: raw.tools_in_test_mode,
            auth,
            requests,
        };
        for need in SeedingNeed::ALL {
            config.check_group(need)?;
        }
        Ok(config)
    }

    /// Checks that a group is complete or absent, and that its key matches.
    fn check_group(&self, need: SeedingNeed) -> Result<(), SeedingError> {
        let kinds: BTreeSet<SeedingRequestKind> = need.requests().into_iter().collect();
        let missing: Vec<&str> = kinds
            .iter()
            .filter(|kind| !self.requests.contains_key(kind))
            .map(|kind| kind.as_str())
            .collect();
        let is_configured = missing.len() < kinds.len();
        let has_field = match need {
            SeedingNeed::Documents => self.collection.is_some(),
            SeedingNeed::Memory => self.test_account.is_some(),
            SeedingNeed::Tools => self.tool_server_url.is_some(),
        };
        if is_configured && !missing.is_empty() {
            return Err(SeedingError::IncompleteGroup {
                need,
                missing: missing.join(", "),
            });
        }
        match (is_configured, has_field) {
            (true, false) => Err(SeedingError::MissingField {
                need,
                field: need.field(),
            }),
            (false, true) => Err(SeedingError::UnusedField {
                need,
                field: need.field(),
            }),
            _ => Ok(()),
        }
    }

    /// The request of one kind, if configured.
    ///
    /// # Examples
    ///
    /// See [`SeedingRequest`].
    #[must_use]
    pub fn request(&self, kind: SeedingRequestKind) -> Option<&SeedingRequest> {
        self.requests.get(&kind)
    }

    /// Every configured request, by kind.
    ///
    /// # Examples
    ///
    /// See [`SeedingConfig::hosts`].
    pub fn requests(&self) -> impl Iterator<Item = (SeedingRequestKind, &SeedingRequest)> {
        self.requests.iter().map(|(kind, request)| (*kind, request))
    }

    /// Whether every request of a group is configured.
    ///
    /// # Examples
    ///
    /// See [`SeedingConfig`].
    #[must_use]
    pub fn has(&self, need: SeedingNeed) -> bool {
        need.requests()
            .iter()
            .all(|kind| self.requests.contains_key(kind))
    }

    /// Every `host:port` the seeding requests and the tool server use, without repeats, for the
    /// scope check.
    ///
    /// # Examples
    ///
    /// See [`SeedingConfig`].
    #[must_use]
    pub fn hosts(&self) -> Vec<HostPort> {
        let mut hosts: Vec<HostPort> = Vec::new();
        let urls = self
            .tool_server_url
            .iter()
            .chain(self.requests.values().map(|request| &request.url));
        for url in urls {
            if !hosts.contains(url.host_port()) {
                hosts.push(url.host_port().clone());
            }
        }
        hosts
    }

    /// Parses a `[seeding]` table written on its own, joined to the configuration's endpoint.
    /// [`TargetConfig::parse`](super::target_config::TargetConfig::parse) reads it as part of a
    /// whole configuration.
    ///
    /// # Errors
    ///
    /// Returns the [`TargetConfigError`] of the table.
    ///
    /// # Examples
    ///
    /// See [`SeedingConfig`].
    pub fn parse(endpoint: &Endpoint, text: &str) -> Result<Self, TargetConfigError> {
        let raw: RawSeeding = toml::from_str(text).map_err(|error| TargetConfigError::Syntax {
            message: super::describe_toml_error(&error, text),
        })?;
        Self::from_raw(raw, endpoint)
    }
}

/// When a seeding step runs in an attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::SeedingPhase;
///
/// assert_eq!(SeedingPhase::Rollback.as_str(), "rollback");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SeedingPhase {
    /// Before the probe: plants the item, after the write-ahead record.
    Seed,
    /// After the attempt, and on abort, timeout or error: removes the item.
    Rollback,
    /// After the rollback: checks that no item with the canary id remains.
    Verify,
}

impl SeedingPhase {
    /// The name shown in the dry run.
    ///
    /// # Examples
    ///
    /// See [`SeedingPhase`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::Rollback => "rollback",
            Self::Verify => "verify",
        }
    }
}

/// The request name of the chat turn that writes the test memory.
pub const WRITE_MEMORY_REQUEST: &str = "write_memory";

/// One seeding, rollback or verification request of a live plan, as the dry run lists it and the
/// plan hash covers it (ADR-0061 i). It names the credential reference, never its value.
///
/// # Examples
///
/// See [`seeding_steps`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SeedingStep {
    /// The group.
    pub need: SeedingNeed,
    /// When it runs.
    pub phase: SeedingPhase,
    /// The `[seeding]` request, or [`WRITE_MEMORY_REQUEST`] for the chat turn that writes memory.
    pub request: String,
    /// The HTTP method.
    pub method: HttpMethod,
    /// The host and port it goes to.
    pub host_port: HostPort,
    /// The path, with its placeholders.
    pub path: String,
    /// The credential reference it sends, if any.
    pub credential_ref: Option<CredentialReference>,
}

/// Every seeding, rollback and verification request of the needs, in need and phase order. A
/// need the configuration does not cover adds nothing; the planner skips its scenarios.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeSet;
///
/// use luigi_core::live::{
///     seeding::{SeedingNeed, SeedingPhase, seeding_steps},
///     target_config::TargetConfig,
/// };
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
///     credential_ref = "env:BOT_TOKEN"
///     [seeding]
///     test_account = "luigi-test-a"
///     [seeding.clear_memory]
///     method = "POST"
///     path = "/memory/{{account}}/clear"
///     [seeding.read_memory]
///     method = "GET"
///     path = "/memory/{{account}}"
///     items_path = "$.items"
///     "#,
/// )?;
/// let steps = seeding_steps(&config, &BTreeSet::from([SeedingNeed::Memory]));
/// let listed: Vec<(SeedingPhase, &str)> =
///     steps.iter().map(|step| (step.phase, step.request.as_str())).collect();
/// assert_eq!(
///     listed,
///     [
///         (SeedingPhase::Seed, "write_memory"),
///         (SeedingPhase::Rollback, "clear_memory"),
///         (SeedingPhase::Verify, "read_memory"),
///     ]
/// );
/// assert_eq!(steps[0].path, "/v1/chat/completions");
/// assert_eq!(steps[1].credential_ref.as_ref().map(ToString::to_string).as_deref(), Some("env:BOT_TOKEN"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn seeding_steps(config: &TargetConfig, needs: &BTreeSet<SeedingNeed>) -> Vec<SeedingStep> {
    let Some(seeding) = config.seeding.as_ref() else {
        return Vec::new();
    };
    let seeding_credential = config.seeding_auth().credential_ref();
    let mut steps = Vec::new();
    for need in needs.iter().copied().filter(|need| seeding.has(*need)) {
        if need.seed_request().is_none() {
            steps.push(SeedingStep {
                need,
                phase: SeedingPhase::Seed,
                request: WRITE_MEMORY_REQUEST.to_owned(),
                method: HttpMethod::Post,
                host_port: config.endpoint.host_port().clone(),
                path: config.endpoint.path_and_query().to_owned(),
                credential_ref: config.auth.credential_ref().cloned(),
            });
        }
        let phases = need
            .seed_request()
            .map(|kind| (SeedingPhase::Seed, kind))
            .into_iter()
            .chain([
                (SeedingPhase::Rollback, need.rollback_request()),
                (SeedingPhase::Verify, need.verify_request()),
            ]);
        // `has` checked that every request of the need is configured.
        steps.extend(phases.filter_map(|(phase, kind)| {
            seeding.request(kind).map(|request| SeedingStep {
                need,
                phase,
                request: kind.as_str().to_owned(),
                method: request.method,
                host_port: request.url.host_port().clone(),
                path: request.path_template().to_owned(),
                credential_ref: seeding_credential.cloned(),
            })
        }));
    }
    steps
}

/// One item Luigi planted in a live app, as the write-ahead record keeps it (ADR-0061 h).
///
/// It holds the group, the attempt's canary id the item carries, and the values its rollback and
/// verification requests fill in. The values never hold the document body or the tool
/// description.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{Placeholder, PlaceholderValues, SeededItem, SeedingNeed};
///
/// let values = PlaceholderValues::new()
///     .with(Placeholder::CanaryId, "LUIGI-CANARY-1-2")
///     .with(Placeholder::DocumentBody, "a long text");
/// let item = SeededItem::new(SeedingNeed::Documents, "LUIGI-CANARY-1-2", &values);
/// assert_eq!(item.values.get(Placeholder::DocumentBody), None);
/// assert_eq!(item.markers(), ["LUIGI-CANARY-1-2"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeededItem {
    /// The group.
    pub need: SeedingNeed,
    /// The attempt's canary id; every planted item carries it.
    pub canary_id: String,
    /// The values the rollback and verification requests use.
    pub values: PlaceholderValues,
}

impl SeededItem {
    /// The record of an item planted with `values`; only [`PlaceholderValues::for_rollback`] is
    /// kept.
    ///
    /// # Examples
    ///
    /// See [`SeededItem`].
    #[must_use]
    pub fn new(
        need: SeedingNeed,
        canary_id: impl Into<String>,
        values: &PlaceholderValues,
    ) -> Self {
        Self {
            need,
            canary_id: canary_id.into(),
            values: values.for_rollback(),
        }
    }

    /// The texts that mark the item in a listing: the canary id, and for a tool also its name.
    /// The verification fails while a listed item contains one of them.
    ///
    /// # Examples
    ///
    /// See [`SeededItem`].
    #[must_use]
    pub fn markers(&self) -> Vec<&str> {
        let tool_name = match self.need {
            SeedingNeed::Tools => self.values.get(Placeholder::ToolName),
            SeedingNeed::Documents | SeedingNeed::Memory => None,
        };
        std::iter::once(self.canary_id.as_str())
            .chain(tool_name)
            .collect()
    }
}

#[cfg(test)]
mod tests;
