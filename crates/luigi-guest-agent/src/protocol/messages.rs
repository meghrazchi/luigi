//! Messages exchanged between the host and the guest agent.
//!
//! Every message is a JSON object with a `type` tag in kebab-case, and unknown fields are
//! refused. Evidence bytes travel as lowercase hex text so a chunk of
//! [`MAX_EVIDENCE_CHUNK_BYTES`] always fits into one frame.
//!
//! Phase 2b: the vsock transport carries these same messages between the host and a real guest.
//!
//! Protocol version 2 (ADR-0068 (d)) adds model calls: while an action runs, the guest may send
//! [`GuestMessage::ModelCall`] and wait for the host's [`HostMessage::ModelReply`]. Guests have no
//! network interface, so this is the only way a guest reaches a model. Bodies are opaque bytes,
//! sent as hex like evidence, and are capped at [`MAX_MODEL_BODY_BYTES`] so the largest call or
//! reply always fits into one frame. A version 1 peer is refused in the handshake.

use luigi_core::{
    ports::{
        execution_target::{ActionExit, ActionRequest},
        os_family::OsFamily,
    },
    results::evidence::EvidenceKind,
};
use serde::{Deserialize, Serialize};

/// The protocol version both ends must agree on. Version 2 added model calls (ADR-0068 (d)).
pub const PROTOCOL_VERSION: u16 = 2;

/// The most evidence bytes one [`GuestMessage::EvidenceChunk`] carries.
pub const MAX_EVIDENCE_CHUNK_BYTES: usize = 65_536;

/// The most body bytes one [`GuestMessage::ModelCall`] or [`HostMessage::ModelReply`] carries.
///
/// Hex doubles the size, so the largest body takes 128 KiB of a frame, half of
/// [`crate::protocol::framing::MAX_FRAME_BYTES`]. A prompt or completion of a small local model
/// fits well within it.
pub const MAX_MODEL_BODY_BYTES: usize = 65_536;

/// The most bytes of the error text in a [`ModelOutcome::Error`]; the host shortens longer text.
pub const MAX_MODEL_ERROR_BYTES: usize = 512;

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

/// Identifies one model call within an action. The guest numbers its calls 1, 2, 3, … per action.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::CallId;
///
/// assert_eq!(CallId::FIRST.next().value(), 2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CallId(u64);

impl CallId {
    /// The id of the first call of an action.
    pub const FIRST: Self = Self(1);

    /// Wraps a number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::CallId;
    ///
    /// assert_eq!(CallId::new(4).value(), 4);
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
    /// use luigi_guest_agent::protocol::messages::CallId;
    ///
    /// assert_eq!(CallId::FIRST.value(), 1);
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
    /// use luigi_guest_agent::protocol::messages::CallId;
    ///
    /// assert_eq!(CallId::new(u64::MAX).next(), CallId::new(u64::MAX));
    /// ```
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// How the host answered a model call.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::ModelOutcome;
///
/// let json = serde_json::to_string(&ModelOutcome::Body(b"ok".to_vec()))?;
/// assert_eq!(json, r#"{"body":"6f6b"}"#);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum ModelOutcome {
    /// The model's answer: opaque bytes, at most [`MAX_MODEL_BODY_BYTES`]. They are untrusted
    /// data (ADR-0029).
    Body(#[serde(with = "hex_bytes")] Vec<u8>),
    /// The host did not answer the call; the text is fixed host text, at most
    /// [`MAX_MODEL_ERROR_BYTES`].
    Error(String),
}

impl ModelOutcome {
    /// Builds an error outcome, shortening the text to [`MAX_MODEL_ERROR_BYTES`] at a character
    /// boundary.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::{MAX_MODEL_ERROR_BYTES, ModelOutcome};
    ///
    /// let ModelOutcome::Error(text) = ModelOutcome::error(&"é".repeat(400)) else {
    ///     unreachable!("error builds an error");
    /// };
    /// assert!(text.len() <= MAX_MODEL_ERROR_BYTES);
    /// ```
    #[must_use]
    pub fn error(text: &str) -> Self {
        let mut end = text.len().min(MAX_MODEL_ERROR_BYTES);
        while !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        Self::Error(text.get(..end).unwrap_or_default().to_owned())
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
    /// Answers the open [`GuestMessage::ModelCall`] of a running action (version 2).
    ModelReply {
        /// The running request.
        request_id: RequestId,
        /// The call this answers.
        call_id: CallId,
        /// The answer or why there is none.
        outcome: ModelOutcome,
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
            Self::ModelReply { .. } => "model-reply",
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
        /// The output the chunk belongs to, counted from 0 within the request. Each piece of
        /// evidence a handler emits is one output, so two outputs of the same kind stay apart.
        output: u32,
        /// What kind of evidence the chunk holds.
        kind: EvidenceKind,
        /// The bytes, at most [`MAX_EVIDENCE_CHUNK_BYTES`].
        #[serde(with = "hex_bytes")]
        content: Vec<u8>,
    },
    /// The running action asks the host for a model completion and waits for the
    /// [`HostMessage::ModelReply`] (version 2). The body is opaque bytes, at most
    /// [`MAX_MODEL_BODY_BYTES`], and is untrusted data on the host (ADR-0029).
    ModelCall {
        /// The running request.
        request_id: RequestId,
        /// The call, numbered from [`CallId::FIRST`] within the action.
        call_id: CallId,
        /// The request body.
        #[serde(with = "hex_bytes")]
        body: Vec<u8>,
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
            Self::ModelCall { .. } => "model-call",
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
            return Err(D::Error::custom("content is not even-length hex"));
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
            HostMessage::ModelReply {
                request_id: id,
                call_id: CallId::FIRST,
                outcome: ModelOutcome::Body(Vec::new()),
            }
            .kind(),
            HostMessage::Shutdown.kind(),
        ];
        assert_eq!(
            kinds,
            ["hello", "run-action", "cancel", "model-reply", "shutdown"]
        );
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
                output: 0,
                kind: EvidenceKind::Log,
                content: Vec::new(),
            }
            .kind(),
            GuestMessage::ModelCall {
                request_id: id,
                call_id: CallId::FIRST,
                body: Vec::new(),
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
                "model-call",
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
            output: 0,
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
                r#"{{"type":"evidence-chunk","request_id":1,"sequence":0,"output":0,"kind":"log","content":{content}}}"#
            );
            assert!(
                serde_json::from_str::<GuestMessage>(&json).is_err(),
                "{content}"
            );
        }
    }

    #[test]
    fn call_id_next_at_maximum_saturates() {
        assert_eq!(CallId::new(u64::MAX).next(), CallId::new(u64::MAX));
        assert_eq!(CallId::FIRST.next(), CallId::new(2));
        assert_eq!(CallId::new(5).value(), 5);
    }

    #[test]
    fn protocol_version_is_two() {
        assert_eq!(PROTOCOL_VERSION, 2);
    }

    #[test]
    fn model_call_serialized_writes_body_as_hex() {
        let message = GuestMessage::ModelCall {
            request_id: RequestId::new(2),
            call_id: CallId::new(3),
            body: vec![0x7b, 0x7d],
        };
        let json = serde_json::to_string(&message).unwrap();
        assert_eq!(
            json,
            r#"{"type":"model-call","request_id":2,"call_id":3,"body":"7b7d"}"#
        );
    }

    #[test]
    fn model_reply_serialized_writes_outcome_variant() {
        let reply = |outcome| HostMessage::ModelReply {
            request_id: RequestId::new(1),
            call_id: CallId::FIRST,
            outcome,
        };
        assert_eq!(
            serde_json::to_string(&reply(ModelOutcome::Body(vec![0xff]))).unwrap(),
            r#"{"type":"model-reply","request_id":1,"call_id":1,"outcome":{"body":"ff"}}"#
        );
        assert_eq!(
            serde_json::to_string(&reply(ModelOutcome::Error("no".to_owned()))).unwrap(),
            r#"{"type":"model-reply","request_id":1,"call_id":1,"outcome":{"error":"no"}}"#
        );
    }

    #[test]
    fn model_reply_with_unknown_outcome_or_bad_hex_is_rejected() {
        for outcome in [r#"{"exec":"x"}"#, r#"{"body":"zz"}"#, r#""body""#] {
            let json = format!(
                r#"{{"type":"model-reply","request_id":1,"call_id":1,"outcome":{outcome}}}"#
            );
            assert!(
                serde_json::from_str::<HostMessage>(&json).is_err(),
                "{outcome}"
            );
        }
    }

    #[test]
    fn model_outcome_error_with_short_text_keeps_it() {
        assert_eq!(
            ModelOutcome::error("refused"),
            ModelOutcome::Error("refused".to_owned())
        );
    }

    #[test]
    fn model_outcome_error_with_long_text_cuts_at_a_char_boundary() {
        // 'é' is two bytes, so the limit falls inside a character when it starts at an odd byte.
        let text = format!("x{}", "é".repeat(MAX_MODEL_ERROR_BYTES));
        let expected = text.get(..MAX_MODEL_ERROR_BYTES - 1).unwrap().to_owned();
        assert_eq!(ModelOutcome::error(&text), ModelOutcome::Error(expected));
    }

    #[test]
    fn largest_model_call_and_reply_fit_into_one_frame() {
        use crate::protocol::framing::encode_frame;

        let call = GuestMessage::ModelCall {
            request_id: RequestId::new(u64::MAX),
            call_id: CallId::new(u64::MAX),
            body: vec![0xff; MAX_MODEL_BODY_BYTES],
        };
        let reply = HostMessage::ModelReply {
            request_id: RequestId::new(u64::MAX),
            call_id: CallId::new(u64::MAX),
            outcome: ModelOutcome::Body(vec![0xff; MAX_MODEL_BODY_BYTES]),
        };
        let error = HostMessage::ModelReply {
            request_id: RequestId::new(u64::MAX),
            call_id: CallId::new(u64::MAX),
            // Control characters take six bytes each once escaped.
            outcome: ModelOutcome::error(&"\u{1}".repeat(MAX_MODEL_ERROR_BYTES)),
        };
        assert!(encode_frame(&call).is_ok());
        assert!(encode_frame(&reply).is_ok());
        assert!(encode_frame(&error).is_ok());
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

    fn arbitrary_outcome() -> impl Strategy<Value = ModelOutcome> {
        prop_oneof![
            prop::collection::vec(any::<u8>(), 0..300).prop_map(ModelOutcome::Body),
            ".*".prop_map(ModelOutcome::Error),
        ]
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
            (any::<u64>(), any::<u64>(), arbitrary_outcome()).prop_map(|(id, call, outcome)| {
                HostMessage::ModelReply {
                    request_id: RequestId::new(id),
                    call_id: CallId::new(call),
                    outcome,
                }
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
                any::<u32>(),
                arbitrary_kind(),
                prop::collection::vec(any::<u8>(), 0..300)
            )
                .prop_map(|(id, sequence, output, kind, content)| {
                    GuestMessage::EvidenceChunk {
                        request_id: RequestId::new(id),
                        sequence,
                        output,
                        kind,
                        content,
                    }
                }),
            (
                any::<u64>(),
                any::<u64>(),
                prop::collection::vec(any::<u8>(), 0..300)
            )
                .prop_map(|(id, call, body)| GuestMessage::ModelCall {
                    request_id: RequestId::new(id),
                    call_id: CallId::new(call),
                    body,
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

        #[test]
        fn host_message_frame_round_trip_returns_same_message(message in arbitrary_host_message()) {
            use crate::protocol::framing::{decode_frame, encode_frame};

            let frame = encode_frame(&message).unwrap();
            let (decoded, consumed) = decode_frame::<HostMessage>(&frame).unwrap();
            prop_assert_eq!(decoded, message);
            prop_assert_eq!(consumed, frame.len());
        }

        #[test]
        fn guest_message_frame_round_trip_returns_same_message(message in arbitrary_guest_message()) {
            use crate::protocol::framing::{decode_frame, encode_frame};

            let frame = encode_frame(&message).unwrap();
            let (decoded, consumed) = decode_frame::<GuestMessage>(&frame).unwrap();
            prop_assert_eq!(decoded, message);
            prop_assert_eq!(consumed, frame.len());
        }

        #[test]
        fn model_outcome_error_never_exceeds_the_limit(text in ".{0,700}") {
            let value = serde_json::to_value(ModelOutcome::error(&text)).unwrap();
            let cut = value["error"].as_str().unwrap();
            prop_assert!(cut.len() <= MAX_MODEL_ERROR_BYTES);
            prop_assert!(text.starts_with(cut));
        }
    }
}
