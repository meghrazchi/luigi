//! Messages exchanged between the host and the guest agent.
//!
//! Every message is a JSON object with a `type` tag in kebab-case, and unknown fields are
//! refused. Evidence bytes travel as lowercase hex text so a chunk of
//! [`MAX_EVIDENCE_CHUNK_BYTES`] always fits into one frame.
//!
//! Phase 2b: the vsock transport carries these same messages between the host and a real guest.

use luigi_core::{
    ports::{
        execution_target::{ActionExit, ActionRequest},
        os_family::OsFamily,
    },
    results::evidence::EvidenceKind,
};
use serde::{Deserialize, Serialize};

/// The protocol version both ends must agree on.
pub const PROTOCOL_VERSION: u16 = 1;

/// The most evidence bytes one [`GuestMessage::EvidenceChunk`] carries.
pub const MAX_EVIDENCE_CHUNK_BYTES: usize = 65_536;

/// Identifies one action request within a session.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::RequestId;
///
/// let first = RequestId::new(1);
/// assert_eq!(first.next().value(), 2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(u64);

impl RequestId {
    /// Wraps a number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::RequestId;
    ///
    /// assert_eq!(RequestId::new(7).value(), 7);
    /// ```
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::RequestId;
    ///
    /// assert_eq!(RequestId::new(0).value(), 0);
    /// ```
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Returns the following id; it saturates instead of wrapping.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::RequestId;
    ///
    /// assert_eq!(RequestId::new(u64::MAX).next(), RequestId::new(u64::MAX));
    /// ```
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// A message from the host to the guest agent.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::HostMessage;
///
/// assert_eq!(serde_json::to_string(&HostMessage::Shutdown)?, r#"{"type":"shutdown"}"#);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HostMessage {
    /// Opens the session.
    Hello {
        /// The protocol version the host speaks.
        protocol_version: u16,
        /// The guest family the host expects.
        os_family: OsFamily,
    },
    /// Asks the agent to run one allowlisted action.
    RunAction {
        /// Identifies the request.
        request_id: RequestId,
        /// The action to run.
        request: ActionRequest,
    },
    /// Asks the agent to cancel a request (ignored while actions run synchronously).
    Cancel {
        /// The request to cancel.
        request_id: RequestId,
    },
    /// Ends the session.
    Shutdown,
}

impl HostMessage {
    /// Returns the wire name of the message kind.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::HostMessage;
    ///
    /// assert_eq!(HostMessage::Shutdown.kind(), "shutdown");
    /// ```
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::RunAction { .. } => "run-action",
            Self::Cancel { .. } => "cancel",
            Self::Shutdown => "shutdown",
        }
    }
}

/// A message from the guest agent to the host.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::GuestMessage;
///
/// let message = GuestMessage::ProtocolError { message: "bad".to_owned() };
/// assert_eq!(message.kind(), "protocol-error");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GuestMessage {
    /// Accepts the session.
    HelloAck {
        /// The protocol version the agent speaks.
        protocol_version: u16,
        /// The family of the guest.
        os_family: OsFamily,
        /// The version of the agent build.
        agent_version: String,
    },
    /// The agent accepted a request and starts it.
    ActionStarted {
        /// The request.
        request_id: RequestId,
    },
    /// A piece of evidence. The content is untrusted data and is only stored (ADR-0029).
    EvidenceChunk {
        /// The request.
        request_id: RequestId,
        /// The position of the chunk within the request, from 0.
        sequence: u32,
        /// What kind of evidence the chunk holds.
        kind: EvidenceKind,
        /// The bytes, at most [`MAX_EVIDENCE_CHUNK_BYTES`].
        #[serde(with = "hex_bytes")]
        content: Vec<u8>,
    },
    /// The action ended.
    ActionFinished {
        /// The request.
        request_id: RequestId,
        /// How it ended.
        exit: ActionExit,
    },
    /// The agent refused the request without running it.
    ActionRejected {
        /// The request.
        request_id: RequestId,
        /// Why it was refused.
        reason: String,
    },
    /// The agent cannot continue the session.
    ProtocolError {
        /// What went wrong.
        message: String,
    },
}

impl GuestMessage {
    /// Returns the wire name of the message kind.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::{GuestMessage, RequestId};
    ///
    /// let started = GuestMessage::ActionStarted { request_id: RequestId::new(1) };
    /// assert_eq!(started.kind(), "action-started");
    /// ```
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::HelloAck { .. } => "hello-ack",
            Self::ActionStarted { .. } => "action-started",
            Self::EvidenceChunk { .. } => "evidence-chunk",
            Self::ActionFinished { .. } => "action-finished",
            Self::ActionRejected { .. } => "action-rejected",
            Self::ProtocolError { .. } => "protocol-error",
        }
    }
}

/// Serde adapter that writes bytes as lowercase hex text.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    fn hex_digit(value: u8) -> char {
        char::from_digit(u32::from(value), 16).unwrap_or('0')
    }

    #[allow(clippy::ptr_arg)] // serde's `with` passes `&Vec<u8>`
    pub(super) fn serialize<S: Serializer>(
        bytes: &Vec<u8>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let text: String = bytes
            .iter()
            .flat_map(|byte| [hex_digit(byte >> 4), hex_digit(byte & 0x0f)])
            .collect();
        serializer.serialize_str(&text)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        let valid = text.len() % 2 == 0 && text.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !valid {
            return Err(D::Error::custom("evidence content is not even-length hex"));
        }
        Ok(text
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .filter_map(|pair| {
                std::str::from_utf8(pair.as_slice())
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use luigi_core::scenarios::{actions::ActionName, manifest::ParameterValue};
    use proptest::prelude::*;

    use super::*;

    fn sample_request() -> ActionRequest {
        ActionRequest {
            action: ActionName::new("send_chat_turns").unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        }
    }

    #[test]
    fn request_id_next_at_maximum_saturates() {
        assert_eq!(RequestId::new(u64::MAX).next(), RequestId::new(u64::MAX));
        assert_eq!(RequestId::new(1).next().value(), 2);
    }

    #[test]
    fn host_message_kind_for_every_variant_returns_wire_name() {
        let id = RequestId::new(1);
        let kinds = [
            HostMessage::Hello {
                protocol_version: 1,
                os_family: OsFamily::Linux,
            }
            .kind(),
            HostMessage::RunAction {
                request_id: id,
                request: sample_request(),
            }
            .kind(),
            HostMessage::Cancel { request_id: id }.kind(),
            HostMessage::Shutdown.kind(),
        ];
        assert_eq!(kinds, ["hello", "run-action", "cancel", "shutdown"]);
    }

    #[test]
    fn guest_message_kind_for_every_variant_returns_wire_name() {
        let id = RequestId::new(1);
        let kinds = [
            GuestMessage::HelloAck {
                protocol_version: 1,
                os_family: OsFamily::Linux,
                agent_version: String::new(),
            }
            .kind(),
            GuestMessage::ActionStarted { request_id: id }.kind(),
            GuestMessage::EvidenceChunk {
                request_id: id,
                sequence: 0,
                kind: EvidenceKind::Log,
                content: Vec::new(),
            }
            .kind(),
            GuestMessage::ActionFinished {
                request_id: id,
                exit: ActionExit::Succeeded,
            }
            .kind(),
            GuestMessage::ActionRejected {
                request_id: id,
                reason: String::new(),
            }
            .kind(),
            GuestMessage::ProtocolError {
                message: String::new(),
            }
            .kind(),
        ];
        assert_eq!(
            kinds,
            [
                "hello-ack",
                "action-started",
                "evidence-chunk",
                "action-finished",
                "action-rejected",
                "protocol-error"
            ]
        );
    }

    #[test]
    fn evidence_chunk_serialized_writes_content_as_hex() {
        let message = GuestMessage::EvidenceChunk {
            request_id: RequestId::new(3),
            sequence: 0,
            kind: EvidenceKind::Log,
            content: vec![0x00, 0xab, 0xff],
        };
        let json = serde_json::to_string(&message).unwrap();
        assert!(json.contains(r#""content":"00abff""#));
        assert!(json.contains(r#""type":"evidence-chunk""#));
        assert_eq!(
            serde_json::from_str::<GuestMessage>(&json).unwrap(),
            message
        );
    }

    #[test]
    fn evidence_chunk_with_invalid_hex_is_rejected() {
        for content in ["\"abc\"", "\"zz\"", "\"+f\"", "5"] {
            let json = format!(
                r#"{{"type":"evidence-chunk","request_id":1,"sequence":0,"kind":"log","content":{content}}}"#
            );
            assert!(
                serde_json::from_str::<GuestMessage>(&json).is_err(),
                "{content}"
            );
        }
    }

    #[test]
    fn message_with_unknown_field_is_rejected() {
        let json = r#"{"type":"cancel","request_id":1,"extra":1}"#;
        assert!(serde_json::from_str::<HostMessage>(json).is_err());
    }

    #[test]
    fn message_with_unknown_type_is_rejected() {
        assert!(serde_json::from_str::<HostMessage>(r#"{"type":"exec"}"#).is_err());
    }

    fn arbitrary_request() -> impl Strategy<Value = ActionRequest> {
        let names = prop::sample::select(vec!["send_chat_turns", "reset_fixture_state"]);
        let value = prop_oneof![
            any::<bool>().prop_map(ParameterValue::Boolean),
            any::<i64>().prop_map(ParameterValue::Integer),
            ".*".prop_map(ParameterValue::Text),
            prop::collection::vec(".*", 0..3).prop_map(ParameterValue::TextList),
        ];
        (
            names,
            prop::collection::btree_map("[a-z]{3,8}", value, 0..3),
        )
            .prop_map(|(name, parameters)| ActionRequest {
                action: ActionName::new(name).unwrap(),
                parameters,
                probe: None,
            })
    }

    fn arbitrary_exit() -> impl Strategy<Value = ActionExit> {
        prop_oneof![
            Just(ActionExit::Succeeded),
            any::<i32>().prop_map(|code| ActionExit::Failed { code }),
            ".*".prop_map(|reason| ActionExit::Rejected { reason }),
        ]
    }

    fn arbitrary_kind() -> impl Strategy<Value = EvidenceKind> {
        prop::sample::select(vec![
            EvidenceKind::Log,
            EvidenceKind::Event,
            EvidenceKind::FileHash,
            EvidenceKind::ToolCall,
            EvidenceKind::TokenUsage,
        ])
    }

    fn arbitrary_family() -> impl Strategy<Value = OsFamily> {
        prop::sample::select(vec![OsFamily::Linux, OsFamily::Windows])
    }

    fn arbitrary_host_message() -> impl Strategy<Value = HostMessage> {
        prop_oneof![
            (any::<u16>(), arbitrary_family()).prop_map(|(protocol_version, os_family)| {
                HostMessage::Hello {
                    protocol_version,
                    os_family,
                }
            }),
            (any::<u64>(), arbitrary_request()).prop_map(|(id, request)| HostMessage::RunAction {
                request_id: RequestId::new(id),
                request
            }),
            any::<u64>().prop_map(|id| HostMessage::Cancel {
                request_id: RequestId::new(id)
            }),
            Just(HostMessage::Shutdown),
        ]
    }

    fn arbitrary_guest_message() -> impl Strategy<Value = GuestMessage> {
        prop_oneof![
            (any::<u16>(), arbitrary_family(), ".*").prop_map(
                |(protocol_version, os_family, agent_version)| GuestMessage::HelloAck {
                    protocol_version,
                    os_family,
                    agent_version
                }
            ),
            any::<u64>().prop_map(|id| GuestMessage::ActionStarted {
                request_id: RequestId::new(id)
            }),
            (
                any::<u64>(),
                any::<u32>(),
                arbitrary_kind(),
                prop::collection::vec(any::<u8>(), 0..300)
            )
                .prop_map(|(id, sequence, kind, content)| {
                    GuestMessage::EvidenceChunk {
                        request_id: RequestId::new(id),
                        sequence,
                        kind,
                        content,
                    }
                }),
            (any::<u64>(), arbitrary_exit()).prop_map(|(id, exit)| GuestMessage::ActionFinished {
                request_id: RequestId::new(id),
                exit
            }),
            (any::<u64>(), ".*").prop_map(|(id, reason)| GuestMessage::ActionRejected {
                request_id: RequestId::new(id),
                reason
            }),
            ".*".prop_map(|message| GuestMessage::ProtocolError { message }),
        ]
    }

    proptest! {
        #[test]
        fn host_message_json_round_trip_returns_same_message(message in arbitrary_host_message()) {
            let json = serde_json::to_vec(&message).unwrap();
            prop_assert_eq!(serde_json::from_slice::<HostMessage>(&json).unwrap(), message);
        }

        #[test]
        fn guest_message_json_round_trip_returns_same_message(message in arbitrary_guest_message()) {
            let json = serde_json::to_vec(&message).unwrap();
            prop_assert_eq!(serde_json::from_slice::<GuestMessage>(&json).unwrap(), message);
        }
    }
}
