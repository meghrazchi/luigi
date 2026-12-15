//! The BLAKE3 hash chain of the audit log (ADR-0021, ADR-0055).
//!
//! Every command, its trigger (CLI user, MCP client, UI session) and the safety decision are
//! recorded as an [`AuditEntry`]. Each stored [`AuditRecord`] carries
//! `entry_hash = BLAKE3(previous_hash || canonical_json(entry))`, where the first record's
//! previous hash is 32 zero bytes. Changing, removing or reordering any record breaks the chain,
//! and [`verify_chain`] reports where.
//!
//! The canonical JSON is compact, has object keys sorted by their UTF-8 bytes at every level,
//! and is otherwise what `serde_json` writes. It does not depend on how a database stored the
//! `details` object.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    primitives::{content_hash::ContentHash, ids::AuditId, time::UtcTimestamp},
    scenarios::safety::SafetyDecision,
};

/// Who triggered an audited command.
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::AuditActor;
///
/// let actor = AuditActor::CliUser { user: "alice".to_owned() };
/// assert_eq!(serde_json::to_string(&actor)?, r#"{"kind":"cli-user","user":"alice"}"#);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AuditActor {
    /// A person on the command line.
    CliUser {
        /// The user name.
        user: String,
    },
    /// An MCP client.
    McpClient {
        /// The client's name.
        client: String,
    },
    /// A web UI session.
    UiSession {
        /// The signed-in user.
        user: String,
        /// The session identifier.
        session: String,
    },
    /// Luigi itself, for example startup reconciliation.
    System {
        /// The component that acted.
        component: String,
    },
}

impl AuditActor {
    /// The actor as a JSON value with the same shape as its serde form.
    fn to_value(&self) -> Value {
        match self {
            Self::CliUser { user } => object([("kind", text("cli-user")), ("user", text(user))]),
            Self::McpClient { client } => {
                object([("client", text(client)), ("kind", text("mcp-client"))])
            }
            Self::UiSession { user, session } => object([
                ("kind", text("ui-session")),
                ("session", text(session)),
                ("user", text(user)),
            ]),
            Self::System { component } => {
                object([("component", text(component)), ("kind", text("system"))])
            }
        }
    }
}

/// The safety decision recorded with an audited command.
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::AuditSafetyDecision;
/// use luigi_core::scenarios::safety::{SafetyDecision, SafetyViolation};
///
/// let blocked = AuditSafetyDecision::from(&SafetyDecision::Blocked(vec![SafetyViolation::MissingScope]));
/// assert_eq!(
///     blocked,
///     AuditSafetyDecision::Blocked { violations: vec!["live mode requires a scope authorization".to_owned()] }
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "kebab-case")]
pub enum AuditSafetyDecision {
    /// The command needs no safety check, for example a read-only query.
    NotEvaluated,
    /// The safety policy allowed the command.
    Allowed,
    /// The safety policy blocked the command.
    Blocked {
        /// Every violation, as its message.
        violations: Vec<String>,
    },
}

impl AuditSafetyDecision {
    /// The decision as a JSON value with the same shape as its serde form.
    fn to_value(&self) -> Value {
        match self {
            Self::NotEvaluated => object([("decision", text("not-evaluated"))]),
            Self::Allowed => object([("decision", text("allowed"))]),
            Self::Blocked { violations } => object([
                ("decision", text("blocked")),
                (
                    "violations",
                    Value::Array(violations.iter().map(String::as_str).map(text).collect()),
                ),
            ]),
        }
    }
}

impl From<&SafetyDecision> for AuditSafetyDecision {
    fn from(decision: &SafetyDecision) -> Self {
        match decision {
            SafetyDecision::Allowed => Self::Allowed,
            SafetyDecision::Blocked(violations) => Self::Blocked {
                violations: violations.iter().map(ToString::to_string).collect(),
            },
        }
    }
}

/// One audited command, before it joins the chain.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::AuditId;
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_core::results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision};
///
/// let entry = AuditEntry {
///     audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     actor: AuditActor::McpClient { client: "ide".to_owned() },
///     action: "run.start".to_owned(),
///     target: "run/01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
///     safety_decision: AuditSafetyDecision::Allowed,
///     details: serde_json::json!({ "mode": "sandbox" }),
/// };
/// assert!(entry.canonical_json().starts_with(r#"{"action":"run.start","actor":"#));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// The entry's identifier; appends are idempotent by it.
    pub audit_id: AuditId,
    /// When the command ran (UTC).
    pub occurred_at: UtcTimestamp,
    /// Who triggered it.
    pub actor: AuditActor,
    /// The command or tool, for example `run.start`.
    pub action: String,
    /// What it acted on, for example a run ID.
    pub target: String,
    /// What the safety policy decided.
    pub safety_decision: AuditSafetyDecision,
    /// Extra structured details. Data only, never interpreted.
    pub details: Value,
}

impl AuditEntry {
    /// The canonical JSON text that the chain hashes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::AuditId;
    /// use luigi_core::primitives::time::UtcTimestamp;
    /// use luigi_core::results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision};
    ///
    /// let entry = AuditEntry {
    ///     audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
    ///     actor: AuditActor::System { component: "reconciler".to_owned() },
    ///     action: "run.interrupt".to_owned(),
    ///     target: "run".to_owned(),
    ///     safety_decision: AuditSafetyDecision::NotEvaluated,
    ///     details: serde_json::json!({ "b": 1, "a": [true, null] }),
    /// };
    /// assert!(entry.canonical_json().contains(r#""details":{"a":[true,null],"b":1}"#));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn canonical_json(&self) -> String {
        let value = object([
            ("action", text(&self.action)),
            ("actor", self.actor.to_value()),
            ("audit_id", text(&self.audit_id.to_string())),
            ("details", self.details.clone()),
            ("occurred_at", text(&self.occurred_at.to_string())),
            ("safety_decision", self.safety_decision.to_value()),
            ("target", text(&self.target)),
        ]);
        let mut output = String::new();
        write_canonical(&value, &mut output);
        output
    }
}

/// Builds a JSON string value.
fn text(content: &str) -> Value {
    Value::String(content.to_owned())
}

/// Builds a JSON object from key and value pairs.
fn object<const COUNT: usize>(entries: [(&str, Value); COUNT]) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect::<Map<String, Value>>(),
    )
}

/// Writes `value` as compact JSON with object keys sorted at every level.
fn write_canonical(value: &Value, output: &mut String) {
    match value {
        Value::Array(items) => {
            output.push('[');
            for (position, item) in items.iter().enumerate() {
                if position > 0 {
                    output.push(',');
                }
                write_canonical(item, output);
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_unstable_by(|left, right| left.0.cmp(right.0));
            output.push('{');
            for (position, (key, member)) in members.into_iter().enumerate() {
                if position > 0 {
                    output.push(',');
                }
                output.push_str(&text(key).to_string());
                output.push(':');
                write_canonical(member, output);
            }
            output.push('}');
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            output.push_str(&value.to_string());
        }
    }
}

/// The position of a record in the audit log. The first record has sequence 1; the empty log's
/// head has sequence 0.
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::AuditSequence;
///
/// assert_eq!(AuditSequence::new(1).next(), Some(AuditSequence::new(2)));
/// assert_eq!(AuditSequence::new(u64::MAX).next(), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditSequence(u64);

impl AuditSequence {
    /// The sequence number of the first record.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::audit_chain::AuditSequence;
    ///
    /// assert_eq!(AuditSequence::FIRST.get(), 1);
    /// ```
    pub const FIRST: Self = Self(1);

    /// Wraps a sequence number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::audit_chain::AuditSequence;
    ///
    /// assert_eq!(AuditSequence::new(4).get(), 4);
    /// ```
    #[must_use]
    pub const fn new(sequence: u64) -> Self {
        Self(sequence)
    }

    /// Returns the sequence number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the following sequence number, or `None` when it would overflow.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::audit_chain::AuditSequence;
    ///
    /// assert_eq!(AuditSequence::new(0).next(), Some(AuditSequence::FIRST));
    /// ```
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(following) => Some(Self(following)),
            None => None,
        }
    }
}

impl fmt::Display for AuditSequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// The end of the chain: the last record's sequence number and hash.
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::{AuditHead, AuditSequence};
///
/// let genesis = AuditHead::genesis();
/// assert_eq!(genesis.sequence, AuditSequence::new(0));
/// assert_eq!(genesis.entry_hash.as_bytes(), &[0; 32]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuditHead {
    /// The last record's sequence number, 0 for the empty log.
    pub sequence: AuditSequence,
    /// The last record's hash, 32 zero bytes for the empty log.
    pub entry_hash: ContentHash,
}

impl AuditHead {
    /// The head of the empty log.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::audit_chain::AuditHead;
    ///
    /// assert_eq!(AuditHead::genesis(), AuditHead::default());
    /// ```
    #[must_use]
    pub const fn genesis() -> Self {
        Self {
            sequence: AuditSequence(0),
            entry_hash: ContentHash::from_digest([0; 32]),
        }
    }
}

impl Default for AuditHead {
    fn default() -> Self {
        Self::genesis()
    }
}

/// One stored link of the chain.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::AuditId;
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_core::results::audit_chain::*;
///
/// let mut chain = AuditChain::new();
/// let record = chain.append(AuditEntry {
///     audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     actor: AuditActor::CliUser { user: "alice".to_owned() },
///     action: "db.migrate".to_owned(),
///     target: "database".to_owned(),
///     safety_decision: AuditSafetyDecision::NotEvaluated,
///     details: serde_json::Value::Null,
/// })?;
/// assert_eq!(record.previous_hash, AuditHead::genesis().entry_hash);
/// assert_eq!(record.entry_hash, entry_hash(&record.previous_hash, &record.entry));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// The record's position.
    pub sequence: AuditSequence,
    /// The audited command.
    pub entry: AuditEntry,
    /// The hash of the record before it (32 zero bytes for the first).
    pub previous_hash: ContentHash,
    /// `BLAKE3(previous_hash || canonical_json(entry))`.
    pub entry_hash: ContentHash,
}

impl AuditRecord {
    /// The head of the chain when this record is the last one.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::AuditId;
    /// use luigi_core::primitives::time::UtcTimestamp;
    /// use luigi_core::results::audit_chain::*;
    ///
    /// let mut chain = AuditChain::new();
    /// let record = chain.append(AuditEntry {
    ///     audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
    ///     actor: AuditActor::CliUser { user: "alice".to_owned() },
    ///     action: "db.migrate".to_owned(),
    ///     target: "database".to_owned(),
    ///     safety_decision: AuditSafetyDecision::NotEvaluated,
    ///     details: serde_json::Value::Null,
    /// })?;
    /// assert_eq!(record.head(), chain.head());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn head(&self) -> AuditHead {
        AuditHead {
            sequence: self.sequence,
            entry_hash: self.entry_hash,
        }
    }
}

/// Computes `BLAKE3(previous_hash || canonical_json(entry))`.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::content_hash::ContentHash;
/// use luigi_core::primitives::ids::AuditId;
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_core::results::audit_chain::*;
///
/// let entry = AuditEntry {
///     audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     actor: AuditActor::CliUser { user: "alice".to_owned() },
///     action: "db.migrate".to_owned(),
///     target: "database".to_owned(),
///     safety_decision: AuditSafetyDecision::NotEvaluated,
///     details: serde_json::Value::Null,
/// };
/// let genesis = AuditHead::genesis().entry_hash;
/// let mut bytes = genesis.as_bytes().to_vec();
/// bytes.extend_from_slice(entry.canonical_json().as_bytes());
/// assert_eq!(entry_hash(&genesis, &entry), ContentHash::of_bytes(&bytes));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn entry_hash(previous_hash: &ContentHash, entry: &AuditEntry) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(previous_hash.as_bytes());
    hasher.update(entry.canonical_json().as_bytes());
    ContentHash::from_digest(*hasher.finalize().as_bytes())
}

/// Errors from extending the chain.
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::AuditChainError;
///
/// assert!(AuditChainError::SequenceExhausted.to_string().contains("archive"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuditChainError {
    /// The log has used every sequence number.
    #[error("the audit log has no sequence numbers left; archive it and start a new chain")]
    SequenceExhausted,
}

/// Builds the chain one record at a time, from the genesis head or a stored head.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::AuditId;
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_core::results::audit_chain::*;
///
/// let entry = |number| -> Result<AuditEntry, Box<dyn std::error::Error>> {
///     Ok(AuditEntry {
///         audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, number)),
///         occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
///         actor: AuditActor::CliUser { user: "alice".to_owned() },
///         action: "run.start".to_owned(),
///         target: "run".to_owned(),
///         safety_decision: AuditSafetyDecision::Allowed,
///         details: serde_json::Value::Null,
///     })
/// };
/// let mut chain = AuditChain::new();
/// let records = vec![chain.append(entry(1)?)?, chain.append(entry(2)?)?];
/// assert!(verify_chain(&records).is_ok());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditChain {
    head: AuditHead,
}

impl AuditChain {
    /// A chain for the empty log.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            head: AuditHead::genesis(),
        }
    }

    /// A chain that continues after a stored head.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::audit_chain::{AuditChain, AuditHead};
    ///
    /// assert_eq!(AuditChain::resume(AuditHead::genesis()), AuditChain::new());
    /// ```
    #[must_use]
    pub const fn resume(head: AuditHead) -> Self {
        Self { head }
    }

    /// The current head.
    #[must_use]
    pub const fn head(&self) -> AuditHead {
        self.head
    }

    /// Links `entry` to the head and makes it the new head.
    ///
    /// # Errors
    ///
    /// Returns [`AuditChainError::SequenceExhausted`] when the sequence would overflow.
    pub fn append(&mut self, entry: AuditEntry) -> Result<AuditRecord, AuditChainError> {
        let sequence = self
            .head
            .sequence
            .next()
            .ok_or(AuditChainError::SequenceExhausted)?;
        let previous_hash = self.head.entry_hash;
        let record = AuditRecord {
            sequence,
            entry_hash: entry_hash(&previous_hash, &entry),
            entry,
            previous_hash,
        };
        self.head = record.head();
        Ok(record)
    }
}

/// Why a chain does not verify.
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::ChainBreakReason;
///
/// assert!(ChainBreakReason::EntryHashMismatch.to_string().contains("changed"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChainBreakReason {
    /// The record's sequence number is not the one after its predecessor.
    #[error("sequence number {found} where {expected} was expected (a record is missing or moved)")]
    SequenceGap {
        /// The expected sequence number.
        expected: AuditSequence,
        /// The sequence number found.
        found: AuditSequence,
    },
    /// The record does not point at its predecessor's hash.
    #[error("the previous hash does not match the record before it (a record is missing or moved)")]
    PreviousHashMismatch,
    /// The stored hash does not match the entry.
    #[error("the entry hash does not match its content (the entry was changed)")]
    EntryHashMismatch,
}

/// The first place where a chain does not verify.
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::{AuditSequence, ChainBreak, ChainBreakReason};
///
/// let broken = ChainBreak {
///     index: 3,
///     sequence: AuditSequence::new(4),
///     reason: ChainBreakReason::EntryHashMismatch,
/// };
/// assert!(broken.to_string().contains("index 3"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "audit chain broken at index {index} (sequence {sequence}): {reason}; treat the audit log as tampered and restore it from a backup"
)]
pub struct ChainBreak {
    /// The position in the verified slice.
    pub index: usize,
    /// The sequence number stored in that record.
    pub sequence: AuditSequence,
    /// What is wrong.
    pub reason: ChainBreakReason,
}

/// Verifies a whole chain, starting at the genesis head.
///
/// # Errors
///
/// Returns the first [`ChainBreak`].
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::verify_chain;
///
/// assert!(verify_chain(&[]).is_ok());
/// ```
pub fn verify_chain(records: &[AuditRecord]) -> Result<(), ChainBreak> {
    verify_chain_from(AuditHead::genesis(), records).map(|_| ())
}

/// Verifies records that continue after `anchor`, for example a range loaded after a trusted
/// head. Returns the head after the last record.
///
/// # Errors
///
/// Returns the first [`ChainBreak`].
///
/// # Examples
///
/// ```
/// use luigi_core::results::audit_chain::{verify_chain_from, AuditHead};
///
/// assert_eq!(verify_chain_from(AuditHead::genesis(), &[]), Ok(AuditHead::genesis()));
/// ```
pub fn verify_chain_from(
    anchor: AuditHead,
    records: &[AuditRecord],
) -> Result<AuditHead, ChainBreak> {
    let mut head = anchor;
    for (index, record) in records.iter().enumerate() {
        let broken = |reason| ChainBreak {
            index,
            sequence: record.sequence,
            reason,
        };
        let expected = head.sequence.next();
        if expected != Some(record.sequence) {
            return Err(broken(ChainBreakReason::SequenceGap {
                expected: expected.unwrap_or(head.sequence),
                found: record.sequence,
            }));
        }
        if record.previous_hash != head.entry_hash {
            return Err(broken(ChainBreakReason::PreviousHashMismatch));
        }
        if record.entry_hash != entry_hash(&record.previous_hash, &record.entry) {
            return Err(broken(ChainBreakReason::EntryHashMismatch));
        }
        head = record.head();
    }
    Ok(head)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::scenarios::safety::SafetyViolation;

    fn entry(number: u128) -> AuditEntry {
        AuditEntry {
            audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, number)),
            occurred_at: UtcTimestamp::from_unix_milliseconds(1_000).unwrap(),
            actor: AuditActor::UiSession {
                user: "alice".to_owned(),
                session: "s-1".to_owned(),
            },
            action: "run.start".to_owned(),
            target: format!("run-{number}"),
            safety_decision: AuditSafetyDecision::Blocked {
                violations: vec!["one".to_owned(), "two".to_owned()],
            },
            details: serde_json::json!({ "zeta": [1, "x"], "alpha": { "b": null, "a": 1.5 } }),
        }
    }

    fn chain_of(count: u128) -> Vec<AuditRecord> {
        let mut chain = AuditChain::new();
        (1..=count)
            .map(|number| chain.append(entry(number)).unwrap())
            .collect()
    }

    #[test]
    fn canonical_json_when_built_sorts_keys_at_every_level() {
        // Arrange
        let audited = entry(1);

        // Act
        let json = audited.canonical_json();

        // Assert
        assert_eq!(
            json,
            concat!(
                r#"{"action":"run.start","#,
                r#""actor":{"kind":"ui-session","session":"s-1","user":"alice"},"#,
                r#""audit_id":"00000000010000000000000001","#,
                r#""details":{"alpha":{"a":1.5,"b":null},"zeta":[1,"x"]},"#,
                r#""occurred_at":"1970-01-01T00:00:01Z","#,
                r#""safety_decision":{"decision":"blocked","violations":["one","two"]},"#,
                r#""target":"run-1"}"#
            )
        );
    }

    #[test]
    fn canonical_json_when_parsed_matches_the_serde_form_for_every_actor_and_decision() {
        // Arrange
        let actors = [
            AuditActor::CliUser {
                user: "alice".to_owned(),
            },
            AuditActor::McpClient {
                client: "ide \"quoted\"".to_owned(),
            },
            AuditActor::UiSession {
                user: "bob".to_owned(),
                session: "s-9".to_owned(),
            },
            AuditActor::System {
                component: "reconciler".to_owned(),
            },
        ];
        let decisions = [
            AuditSafetyDecision::NotEvaluated,
            AuditSafetyDecision::Allowed,
            AuditSafetyDecision::Blocked { violations: vec![] },
        ];

        for actor in actors {
            for decision in decisions.clone() {
                let audited = AuditEntry {
                    actor: actor.clone(),
                    safety_decision: decision,
                    ..entry(2)
                };

                // Act
                let parsed: AuditEntry = serde_json::from_str(&audited.canonical_json()).unwrap();

                // Assert
                assert_eq!(parsed, audited);
                assert_eq!(
                    serde_json::to_value(&audited).unwrap(),
                    serde_json::from_str::<Value>(&audited.canonical_json()).unwrap()
                );
            }
        }
    }

    #[test]
    fn safety_decision_when_converted_keeps_the_violation_messages() {
        // Arrange
        let decisions = [
            SafetyDecision::Allowed,
            SafetyDecision::Blocked(vec![SafetyViolation::MissingScope]),
        ];

        // Act
        let converted: Vec<AuditSafetyDecision> =
            decisions.iter().map(AuditSafetyDecision::from).collect();

        // Assert
        assert_eq!(
            converted,
            vec![
                AuditSafetyDecision::Allowed,
                AuditSafetyDecision::Blocked {
                    violations: vec!["live mode requires a scope authorization".to_owned()]
                },
            ]
        );
    }

    #[test]
    fn append_when_called_links_each_record_to_the_one_before() {
        // Arrange
        let records = chain_of(3);

        // Act
        let result = verify_chain(&records);

        // Assert
        assert_eq!(result, Ok(()));
        assert_eq!(
            records
                .iter()
                .map(|record| record.sequence.get())
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(records[1].previous_hash, records[0].entry_hash);
        assert_eq!(records[0].previous_hash, AuditHead::genesis().entry_hash);
    }

    #[test]
    fn append_when_sequence_is_exhausted_returns_sequence_exhausted() {
        // Arrange
        let mut chain = AuditChain::resume(AuditHead {
            sequence: AuditSequence::new(u64::MAX),
            entry_hash: ContentHash::of_bytes(b"x"),
        });

        // Act
        let result = chain.append(entry(1));

        // Assert
        assert_eq!(result, Err(AuditChainError::SequenceExhausted));
        assert_eq!(chain.head().sequence, AuditSequence::new(u64::MAX));
    }

    #[test]
    fn verify_chain_from_when_a_range_continues_the_anchor_returns_the_new_head() {
        // Arrange
        let records = chain_of(4);
        let anchor = records[1].head();

        // Act
        let head = verify_chain_from(anchor, &records[2..]);

        // Assert
        assert_eq!(head, Ok(records[3].head()));
        assert_eq!(AuditChain::resume(anchor).head(), anchor);
        assert_eq!(AuditChain::default(), AuditChain::new());
    }

    #[test]
    fn verify_chain_when_an_entry_was_changed_reports_entry_hash_mismatch() {
        // Arrange
        let mut records = chain_of(3);
        records[1].entry.action = "run.abort".to_owned();

        // Act
        let result = verify_chain(&records);

        // Assert
        assert_eq!(
            result,
            Err(ChainBreak {
                index: 1,
                sequence: AuditSequence::new(2),
                reason: ChainBreakReason::EntryHashMismatch,
            })
        );
    }

    #[test]
    fn verify_chain_when_a_record_was_removed_reports_sequence_gap() {
        // Arrange
        let mut records = chain_of(3);
        records.remove(1);

        // Act
        let result = verify_chain(&records);

        // Assert
        assert_eq!(
            result,
            Err(ChainBreak {
                index: 1,
                sequence: AuditSequence::new(3),
                reason: ChainBreakReason::SequenceGap {
                    expected: AuditSequence::new(2),
                    found: AuditSequence::new(3),
                },
            })
        );
    }

    #[test]
    fn verify_chain_when_a_record_was_removed_and_renumbered_reports_previous_hash_mismatch() {
        // Arrange
        let mut records = chain_of(3);
        records.remove(1);
        records[1].sequence = AuditSequence::new(2);

        // Act
        let result = verify_chain(&records);

        // Assert
        assert_eq!(
            result.map_err(|broken| broken.reason),
            Err(ChainBreakReason::PreviousHashMismatch)
        );
    }

    #[test]
    fn verify_chain_from_when_anchor_is_at_the_last_sequence_reports_a_gap() {
        // Arrange
        let anchor = AuditHead {
            sequence: AuditSequence::new(u64::MAX),
            entry_hash: ContentHash::of_bytes(b"x"),
        };
        let records = chain_of(1);

        // Act
        let result = verify_chain_from(anchor, &records);

        // Assert
        assert_eq!(
            result.map_err(|broken| broken.reason),
            Err(ChainBreakReason::SequenceGap {
                expected: AuditSequence::new(u64::MAX),
                found: AuditSequence::FIRST,
            })
        );
    }

    #[test]
    fn errors_when_displayed_explain_what_to_do() {
        // Arrange
        let broken = ChainBreak {
            index: 0,
            sequence: AuditSequence::new(5),
            reason: ChainBreakReason::SequenceGap {
                expected: AuditSequence::new(1),
                found: AuditSequence::new(5),
            },
        };

        // Act
        let message = broken.to_string();

        // Assert
        assert!(message.contains("sequence 5"));
        assert!(message.contains("restore it from a backup"));
        assert!(
            ChainBreakReason::PreviousHashMismatch
                .to_string()
                .contains("previous hash")
        );
        assert_eq!(AuditSequence::new(7).to_string(), "7");
    }

    #[test]
    fn records_when_serialized_round_trip() {
        // Arrange
        let records = chain_of(2);

        // Act
        let json = serde_json::to_string(&records).unwrap();
        let back: Vec<AuditRecord> = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(back, records);
        assert_eq!(verify_chain(&back), Ok(()));
    }

    proptest! {
        #[test]
        fn verify_chain_when_any_record_is_tampered_finds_the_first_broken_index(
            count in 1_u128..8, victim in any::<prop::sample::Index>(), action in "[a-z.]{1,12}"
        ) {
            let mut records = chain_of(count);
            let index = victim.index(records.len());
            prop_assume!(records[index].entry.action != action);
            records[index].entry.action = action;

            let result = verify_chain(&records);

            prop_assert_eq!(result.map_err(|broken| broken.index), Err(index));
        }

        #[test]
        fn canonical_json_when_details_keys_are_inserted_in_any_order_is_identical(
            keys in proptest::collection::btree_set("[a-z]{1,6}", 0..6)
        ) {
            let forward: Map<String, Value> =
                keys.iter().map(|key| (key.clone(), Value::from(key.len()))).collect();
            let backward: Map<String, Value> =
                keys.iter().rev().map(|key| (key.clone(), Value::from(key.len()))).collect();
            let first = AuditEntry { details: Value::Object(forward), ..entry(1) };
            let second = AuditEntry { details: Value::Object(backward), ..entry(1) };

            prop_assert_eq!(first.canonical_json(), second.canonical_json());
        }
    }
}
