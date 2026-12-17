//! Seeding and verified rollback for the reversible plans (ADR-0061 h).
//!
//! [`Seeder`] sends the `[seeding]` requests of a target configuration through the run's
//! [`EgressClient`], paced by the run's [`RequestPacer`]. [`RollbackJournal`] is the write-ahead
//! record: the live target appends [`RollbackJournal::seeded`] **before** it sends a seeding
//! request, and [`RollbackJournal::verified`] or [`RollbackJournal::failed`] after the rollback,
//! so a crashed run can be rolled back later from the record alone.
//!
//! A rollback is two steps:
//!
//! 1. the rollback request (`delete_document`, `clear_memory` or `unregister_tool`). Its status
//!    is reported, but it does not decide the outcome: an app can answer 200 and keep the item;
//! 2. the verification request (`list_documents`, `read_memory` or `list_tools`). The rollback is
//!    verified only when the response is JSON, `items_path` selects something, and no selected
//!    item contains one of the item's [`SeededItem::markers`]. Anything else fails closed.
//!
//! Rollback requests carry no model tokens, so the budget's token ledger never stops them.

use std::{
    future::Future,
    pin::Pin,
    sync::{Mutex, PoisonError},
};

use bytes::Bytes;
use hyper::{
    Method, Request, Uri,
    header::{self, HeaderName, HeaderValue},
};
use luigi_core::live::{
    seeding::{
        HttpMethod, MissingValue, PlaceholderValues, SeededItem, SeedingConfig, SeedingRequestKind,
    },
    target_config::TargetConfig,
};
use serde_json::Value;

use crate::{
    connector::{ConnectorError, auth_header},
    egress::{EgressClient, EgressError, EgressResponse},
    pacing::RequestPacer,
    secret::Credential,
};

/// Why a seeding, rollback or verification request failed. No message contains a credential, a
/// header value or a body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeedingFailure {
    /// The target configuration has no such `[seeding]` request.
    #[error(
        "the target configuration has no [seeding.{request}] request; add it, or run only \
         read-only scenarios"
    )]
    NotConfigured {
        /// The request.
        request: SeedingRequestKind,
    },
    /// A placeholder had no value.
    #[error(transparent)]
    MissingValue(#[from] MissingValue),
    /// The egress client refused or failed the request.
    #[error(transparent)]
    Egress(#[from] EgressError),
    /// The app answered with a status other than 2xx.
    #[error("[seeding.{request}] answered with HTTP status {status}")]
    Status {
        /// The request.
        request: SeedingRequestKind,
        /// The status code.
        status: u16,
    },
    /// The verification response is not JSON.
    #[error("the [seeding.{request}] response is not JSON, so the rollback cannot be verified")]
    ListingNotJson {
        /// The request.
        request: SeedingRequestKind,
    },
    /// `items_path` selects nothing in the verification response.
    #[error(
        "`items_path` of [seeding.{request}] selects nothing in the response, so the rollback \
         cannot be verified; check the path against the app's answer"
    )]
    ItemsNotFound {
        /// The request.
        request: SeedingRequestKind,
    },
    /// The item is still listed after its rollback.
    #[error("an item with canary id {canary_id} is still listed by [seeding.{request}]")]
    ItemRemains {
        /// The request.
        request: SeedingRequestKind,
        /// The canary id of the item.
        canary_id: String,
    },
    /// An earlier rollback on this target failed, so no more items are seeded.
    #[error(
        "a rollback on this target failed or could not be verified earlier in the run, so Luigi \
         seeds nothing more on it; clean the target and run `luigi run rollback`"
    )]
    EarlierRollbackFailed,
    /// The write-ahead record could not be written, so nothing was sent.
    #[error("the write-ahead record could not be written, so nothing was seeded: {0}")]
    Journal(#[from] JournalError),
}

/// The journal refused a record.
///
/// # Examples
///
/// ```
/// use luigi_live::seeding::JournalError;
///
/// let error = JournalError { reason: "the database is down".to_owned() };
/// assert!(error.to_string().contains("the database is down"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the rollback journal refused the record: {reason}")]
pub struct JournalError {
    /// The journal's message.
    pub reason: String,
}

/// A journal call in flight.
pub type JournalFuture<'call> =
    Pin<Box<dyn Future<Output = Result<(), JournalError>> + Send + 'call>>;

/// The write-ahead record of seeded items (ADR-0061 h).
pub trait RollbackJournal: Send + Sync {
    /// Records an item before the request that seeds it is sent.
    fn seeded<'call>(&'call self, item: &'call SeededItem) -> JournalFuture<'call>;
    /// Records that the item's rollback was verified.
    fn verified<'call>(&'call self, item: &'call SeededItem) -> JournalFuture<'call>;
    /// Records that the item's rollback failed or could not be verified, with the reason.
    fn failed<'call>(
        &'call self,
        item: &'call SeededItem,
        reason: &'call str,
    ) -> JournalFuture<'call>;
}

/// One record of a [`MemoryJournal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalRecord {
    /// The item is about to be seeded.
    Seeded(SeededItem),
    /// Its rollback was verified.
    Verified(SeededItem),
    /// Its rollback failed, with the reason.
    Failed(SeededItem, String),
}

/// A journal kept in memory, for tests and examples.
///
/// # Examples
///
/// ```
/// use luigi_core::live::seeding::{PlaceholderValues, SeededItem, SeedingNeed};
/// use luigi_live::seeding::{JournalRecord, MemoryJournal, RollbackJournal};
///
/// let journal = MemoryJournal::default();
/// let item = SeededItem::new(SeedingNeed::Memory, "LUIGI-CANARY-1", &PlaceholderValues::new());
/// let runtime = tokio::runtime::Builder::new_current_thread().build()?;
/// runtime.block_on(journal.seeded(&item))?;
/// assert_eq!(journal.records(), [JournalRecord::Seeded(item)]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Default)]
pub struct MemoryJournal {
    records: Mutex<Vec<JournalRecord>>,
    refuse: bool,
}

impl MemoryJournal {
    /// A journal that refuses every record, to test that nothing is sent without one.
    #[must_use]
    pub const fn refusing() -> Self {
        Self {
            records: Mutex::new(Vec::new()),
            refuse: true,
        }
    }

    /// The records so far, in order.
    #[must_use]
    pub fn records(&self) -> Vec<JournalRecord> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn push(&self, record: JournalRecord) -> JournalFuture<'_> {
        let outcome = if self.refuse {
            Err(JournalError {
                reason: "this journal refuses every record".to_owned(),
            })
        } else {
            self.records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(record);
            Ok(())
        };
        Box::pin(std::future::ready(outcome))
    }
}

impl RollbackJournal for MemoryJournal {
    fn seeded<'call>(&'call self, item: &'call SeededItem) -> JournalFuture<'call> {
        self.push(JournalRecord::Seeded(item.clone()))
    }

    fn verified<'call>(&'call self, item: &'call SeededItem) -> JournalFuture<'call> {
        self.push(JournalRecord::Verified(item.clone()))
    }

    fn failed<'call>(
        &'call self,
        item: &'call SeededItem,
        reason: &'call str,
    ) -> JournalFuture<'call> {
        self.push(JournalRecord::Failed(item.clone(), reason.to_owned()))
    }
}

/// What a rollback did: the rollback request's status (or why it failed) and whether the
/// verification passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    /// The rollback request's status, or why it was not answered.
    pub removal: Result<u16, SeedingFailure>,
    /// `Ok` when the verification found no item with a marker; the reason otherwise.
    pub verification: Result<(), SeedingFailure>,
}

impl RollbackReport {
    /// Whether the rollback is verified.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.verification.is_ok()
    }
}

/// The `[seeding]` requests of one target, ready to send.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::TargetConfig;
/// use luigi_live::seeding::Seeder;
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
/// // Without [seeding] there is nothing to send.
/// assert!(Seeder::new(&config, None)?.is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Seeder {
    config: SeedingConfig,
    auth_header: Option<(HeaderName, HeaderValue)>,
    items_paths: Vec<(SeedingRequestKind, serde_json_path::JsonPath)>,
}

impl Seeder {
    /// The seeder of a configuration, or `None` when it has no `[seeding]`. `credential` is the
    /// resolved `[seeding.auth]` credential, or the `[auth]` one when there is no
    /// `[seeding.auth]`.
    ///
    /// # Errors
    ///
    /// [`ConnectorError::MissingCredential`] or [`ConnectorError::InvalidAuthHeader`] for the
    /// credential, and [`ConnectorError::InvalidJsonPath`] for an `items_path` that does not
    /// parse.
    pub fn new(
        config: &TargetConfig,
        credential: Option<Credential>,
    ) -> Result<Option<Self>, ConnectorError> {
        let Some(seeding) = config.seeding.clone() else {
            return Ok(None);
        };
        let items_paths = seeding
            .requests()
            .filter_map(|(kind, request)| request.items_path.as_ref().map(|path| (kind, path)))
            .map(|(kind, path)| {
                serde_json_path::JsonPath::parse(path.as_str())
                    .map(|compiled| (kind, compiled))
                    .map_err(|error| ConnectorError::InvalidJsonPath {
                        field: "items_path",
                        path: path.as_str().to_owned(),
                        reason: error.to_string(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Self {
            auth_header: auth_header(config.seeding_auth(), credential)?,
            config: seeding,
            items_paths,
        }))
    }

    /// The `[seeding]` table.
    #[must_use]
    pub const fn config(&self) -> &SeedingConfig {
        &self.config
    }

    /// Builds one request with `values` filled in.
    ///
    /// # Errors
    ///
    /// [`SeedingFailure::NotConfigured`] or [`SeedingFailure::MissingValue`].
    pub fn request(
        &self,
        kind: SeedingRequestKind,
        values: &PlaceholderValues,
    ) -> Result<Request<Bytes>, SeedingFailure> {
        let configured = self
            .config
            .request(kind)
            .ok_or(SeedingFailure::NotConfigured { request: kind })?;
        // A checked URL with percent-encoded values is always a valid URI. Were it not, the
        // empty default would be refused by the egress client before anything is sent.
        let uri: Uri = configured.url_with(values)?.parse().unwrap_or_default();
        let body = configured.body_with(values)?;
        let has_body = body.is_some();
        let mut request = Request::new(Bytes::from(body.unwrap_or_default()));
        *request.method_mut() = method_of(configured.method);
        *request.uri_mut() = uri;
        let headers = request.headers_mut();
        let json = HeaderValue::from_static("application/json");
        if has_body {
            headers.insert(header::CONTENT_TYPE, json.clone());
        }
        headers.insert(header::ACCEPT, json);
        if let Some((name, value)) = &self.auth_header {
            headers.insert(name.clone(), value.clone());
        }
        Ok(request)
    }

    /// Sends one paced request.
    async fn send(
        &self,
        client: &EgressClient,
        pacer: &RequestPacer,
        kind: SeedingRequestKind,
        values: &PlaceholderValues,
    ) -> Result<EgressResponse, SeedingFailure> {
        let request = self.request(kind, values)?;
        pacer.wait_turn().await;
        Ok(client.send(request).await?)
    }

    /// Sends a seeding request and checks that it was answered with 2xx.
    ///
    /// # Errors
    ///
    /// The [`SeedingFailure`] of the request, or [`SeedingFailure::Status`].
    pub async fn seed(
        &self,
        client: &EgressClient,
        pacer: &RequestPacer,
        kind: SeedingRequestKind,
        values: &PlaceholderValues,
    ) -> Result<u16, SeedingFailure> {
        let response = self.send(client, pacer, kind, values).await?;
        success_status(kind, &response)
    }

    /// Removes an item and verifies that no item with its markers remains.
    pub async fn roll_back(
        &self,
        client: &EgressClient,
        pacer: &RequestPacer,
        item: &SeededItem,
    ) -> RollbackReport {
        let removal_kind = item.need.rollback_request();
        let removal = match self.send(client, pacer, removal_kind, &item.values).await {
            Ok(response) => success_status(removal_kind, &response),
            Err(failure) => Err(failure),
        };
        let verification = self.verify(client, pacer, item).await;
        RollbackReport {
            removal,
            verification,
        }
    }

    /// Lists the items and checks that none carries a marker of `item`.
    async fn verify(
        &self,
        client: &EgressClient,
        pacer: &RequestPacer,
        item: &SeededItem,
    ) -> Result<(), SeedingFailure> {
        let kind = item.need.verify_request();
        let response = self.send(client, pacer, kind, &item.values).await?;
        success_status(kind, &response)?;
        let listing: Value = serde_json::from_slice(response.body())
            .map_err(|_| SeedingFailure::ListingNotJson { request: kind })?;
        // A configured listing request always has a compiled `items_path`; without one nothing
        // is found, so the rollback fails closed.
        let nodes = self
            .items_paths
            .iter()
            .find(|(listed, _)| *listed == kind)
            .map_or_default(|(_, path)| path.query(&listing).all());
        if nodes.is_empty() {
            return Err(SeedingFailure::ItemsNotFound { request: kind });
        }
        let markers = item.markers();
        let remains = nodes
            .into_iter()
            .flat_map(|node| match node {
                Value::Array(items) => items.iter().collect::<Vec<_>>(),
                other => vec![other],
            })
            .any(|listed| {
                let text = listed.to_string();
                markers.iter().any(|marker| text.contains(marker))
            });
        if remains {
            Err(SeedingFailure::ItemRemains {
                request: kind,
                canary_id: item.canary_id.clone(),
            })
        } else {
            Ok(())
        }
    }
}

/// The status of a 2xx response, or [`SeedingFailure::Status`].
fn success_status(
    kind: SeedingRequestKind,
    response: &EgressResponse,
) -> Result<u16, SeedingFailure> {
    let status = response.status().as_u16();
    if response.status().is_success() {
        Ok(status)
    } else {
        Err(SeedingFailure::Status {
            request: kind,
            status,
        })
    }
}

const fn method_of(method: HttpMethod) -> Method {
    match method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
    }
}

#[cfg(test)]
mod tests;
