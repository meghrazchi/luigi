//! The guest side of a session: handshake, dispatch of requests and evidence streaming.
//!
//! Actions run one at a time, so a [`HostMessage::Cancel`] has nothing to cancel and is ignored.
//!
//! Phase 2b: the same loop serves a vsock transport inside the static guest binary.

use luigi_core::{
    ports::{
        execution_target::{ActionExit, ActionRequest, MAX_CAPTURED_OUTPUT_BYTES},
        os_family::OsFamily,
    },
    results::evidence::EvidenceKind,
};

use crate::{
    dispatch::{
        dispatcher::{ActionDispatcher, DispatchOutcome},
        handler::{DispatchError, EvidenceSink},
    },
    protocol::messages::{
        GuestMessage, HostMessage, MAX_EVIDENCE_CHUNK_BYTES, PROTOCOL_VERSION, RequestId,
    },
    transport::frame_transport::{FrameTransport, TransportError},
};

/// The exit code reported when an action exceeds its evidence budget.
const EVIDENCE_LIMIT_EXIT_CODE: i32 = -1;

/// Why a session ended with an error.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::agent_session::SessionError;
///
/// assert_eq!(SessionError::PeerClosed.to_string(), "the peer closed the session unexpectedly");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The transport failed.
    #[error("transport failed: {0}")]
    Transport(#[from] TransportError),
    /// The two ends speak different protocol versions.
    #[error("protocol version mismatch: expected {expected}, got {actual}")]
    VersionMismatch {
        /// The version this end speaks.
        expected: u16,
        /// The version the peer announced.
        actual: u16,
    },
    /// The guest is not of the expected family.
    #[error("guest family mismatch: expected {expected}, got {actual}")]
    OsFamilyMismatch {
        /// The family the host expected.
        expected: OsFamily,
        /// The family the guest announced.
        actual: OsFamily,
    },
    /// The peer sent a message that is not valid at this point.
    #[error("unexpected message: expected {expected}, got {actual}")]
    UnexpectedMessage {
        /// What was expected.
        expected: &'static str,
        /// The kind that arrived.
        actual: &'static str,
    },
    /// The peer ended the session while an exchange was open.
    #[error("the peer closed the session unexpectedly")]
    PeerClosed,
    /// The peer reported a protocol error.
    #[error("the peer reported a protocol error: {message}")]
    Protocol {
        /// The peer's message (untrusted text, stored only).
        message: String,
    },
    /// A message referred to another request than the open one.
    #[error("request id mismatch: expected {expected:?}, got {actual:?}")]
    RequestIdMismatch {
        /// The open request.
        expected: RequestId,
        /// The id that arrived.
        actual: RequestId,
    },
    /// Evidence chunks did not arrive in sequence.
    #[error("evidence out of order: expected sequence {expected}, got {actual}")]
    OutOfOrderEvidence {
        /// The next sequence number.
        expected: u32,
        /// The sequence number that arrived.
        actual: u32,
    },
    /// An action produced more evidence than the limit.
    #[error("evidence exceeds the {limit} byte limit")]
    EvidenceTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
}

/// What a finished agent session did.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::agent_session::AgentSummary;
///
/// assert_eq!(AgentSummary::default().actions_run, 0);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentSummary {
    /// How many actions ran to an exit.
    pub actions_run: u64,
    /// How many requests were rejected.
    pub actions_rejected: u64,
}

/// Sends evidence as sequenced chunks and enforces the total evidence budget of one action.
struct ChunkSink<'transport> {
    transport: &'transport mut dyn FrameTransport<GuestMessage, HostMessage>,
    request_id: RequestId,
    sequence: u32,
    total_bytes: usize,
    limit_hit: bool,
    failure: Option<TransportError>,
}

impl EvidenceSink for ChunkSink<'_> {
    fn emit(&mut self, kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
        if self.failure.is_some() {
            return Err(DispatchError::Sink {
                message: "transport already failed".to_owned(),
            });
        }
        if self.total_bytes.saturating_add(content.len()) > MAX_CAPTURED_OUTPUT_BYTES {
            self.limit_hit = true;
            return Err(DispatchError::EvidenceLimit {
                limit: MAX_CAPTURED_OUTPUT_BYTES,
            });
        }
        for piece in content.chunks(MAX_EVIDENCE_CHUNK_BYTES) {
            let chunk = GuestMessage::EvidenceChunk {
                request_id: self.request_id,
                sequence: self.sequence,
                kind,
                content: piece.to_vec(),
            };
            if let Err(error) = self.transport.send(&chunk) {
                let message = error.to_string();
                self.failure = Some(error);
                return Err(DispatchError::Sink { message });
            }
            self.sequence = self.sequence.saturating_add(1);
            self.total_bytes = self.total_bytes.saturating_add(piece.len());
        }
        Ok(())
    }
}

fn reject_unexpected(
    transport: &mut dyn FrameTransport<GuestMessage, HostMessage>,
    expected: &'static str,
    actual: &'static str,
) -> SessionError {
    // The session is over either way; a failure to tell the peer changes nothing.
    let _ = transport.send(&GuestMessage::ProtocolError {
        message: format!("expected {expected}, got {actual}"),
    });
    SessionError::UnexpectedMessage { expected, actual }
}

/// Returns `Ok(false)` when the host went away before saying hello.
fn handshake(
    transport: &mut dyn FrameTransport<GuestMessage, HostMessage>,
    os_family: OsFamily,
) -> Result<bool, SessionError> {
    match transport.receive()? {
        None => Ok(false),
        Some(HostMessage::Hello {
            protocol_version, ..
        }) if protocol_version == PROTOCOL_VERSION => {
            transport.send(&GuestMessage::HelloAck {
                protocol_version: PROTOCOL_VERSION,
                os_family,
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            })?;
            Ok(true)
        }
        Some(HostMessage::Hello {
            protocol_version, ..
        }) => {
            let _ = transport.send(&GuestMessage::ProtocolError {
                message: format!(
                    "protocol version mismatch: agent speaks {PROTOCOL_VERSION}, host sent {protocol_version}"
                ),
            });
            Err(SessionError::VersionMismatch {
                expected: PROTOCOL_VERSION,
                actual: protocol_version,
            })
        }
        Some(other) => Err(reject_unexpected(transport, "hello", other.kind())),
    }
}

fn run_action(
    transport: &mut dyn FrameTransport<GuestMessage, HostMessage>,
    dispatcher: &ActionDispatcher,
    request_id: RequestId,
    request: &ActionRequest,
    summary: &mut AgentSummary,
) -> Result<(), SessionError> {
    transport.send(&GuestMessage::ActionStarted { request_id })?;
    let mut sink = ChunkSink {
        transport: &mut *transport,
        request_id,
        sequence: 0,
        total_bytes: 0,
        limit_hit: false,
        failure: None,
    };
    let outcome = dispatcher.dispatch(request, &mut sink);
    let ChunkSink {
        limit_hit, failure, ..
    } = sink;
    if let Some(error) = failure {
        return Err(error.into());
    }
    match outcome {
        DispatchOutcome::Rejected { reason } => {
            summary.actions_rejected = summary.actions_rejected.saturating_add(1);
            transport.send(&GuestMessage::ActionRejected { request_id, reason })?;
        }
        DispatchOutcome::Finished(exit) => {
            summary.actions_run = summary.actions_run.saturating_add(1);
            let exit = if limit_hit {
                ActionExit::Failed {
                    code: EVIDENCE_LIMIT_EXIT_CODE,
                }
            } else {
                exit
            };
            transport.send(&GuestMessage::ActionFinished { request_id, exit })?;
        }
    }
    Ok(())
}

/// Serves one host session until it shuts down or disconnects.
///
/// The host must say hello first with the matching protocol version; otherwise the agent sends a
/// [`GuestMessage::ProtocolError`] and fails. Every request is dispatched through the
/// allowlist; evidence is streamed in chunks of at most [`MAX_EVIDENCE_CHUNK_BYTES`] and capped
/// at [`MAX_CAPTURED_OUTPUT_BYTES`] per action.
///
/// # Errors
///
/// Returns [`SessionError::VersionMismatch`] or [`SessionError::UnexpectedMessage`] for a bad
/// handshake or a message that is not valid at that point, and [`SessionError::Transport`] when
/// the transport fails.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
/// use luigi_guest_agent::protocol::messages::HostMessage;
/// use luigi_guest_agent::session::agent_session::serve_agent;
/// use luigi_guest_agent::transport::frame_transport::FrameTransport;
/// use luigi_guest_agent::transport::in_memory::in_memory_pair;
///
/// let (mut host, mut guest) = in_memory_pair();
/// host.send(&HostMessage::Hello { protocol_version: 1, os_family: OsFamily::Linux })?;
/// host.send(&HostMessage::Shutdown)?;
/// let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
/// let summary = serve_agent(&mut guest, &dispatcher, OsFamily::Linux)?;
/// assert_eq!(summary.actions_run, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn serve_agent(
    transport: &mut dyn FrameTransport<GuestMessage, HostMessage>,
    dispatcher: &ActionDispatcher,
    os_family: OsFamily,
) -> Result<AgentSummary, SessionError> {
    let mut summary = AgentSummary::default();
    if !handshake(transport, os_family)? {
        return Ok(summary);
    }
    while let Some(message) = transport.receive()? {
        match message {
            HostMessage::Shutdown => break,
            HostMessage::Cancel { .. } => {}
            HostMessage::Hello { .. } => {
                return Err(reject_unexpected(transport, "run-action", message.kind()));
            }
            HostMessage::RunAction {
                request_id,
                request,
            } => run_action(transport, dispatcher, request_id, &request, &mut summary)?,
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, thread::JoinHandle};

    use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};

    use super::*;
    use crate::{
        dispatch::handler::ActionHandler,
        transport::in_memory::{InMemoryHostEnd, in_memory_pair},
    };

    const CANARY: &[u8] = b"LUIGI-CANARY-0001";

    struct Echo;
    impl ActionHandler for Echo {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Log, CANARY);
            Ok(ActionExit::Succeeded)
        }
    }

    struct MultiChunk;
    impl ActionHandler for MultiChunk {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(
                EvidenceKind::Log,
                &vec![7; MAX_EVIDENCE_CHUNK_BYTES * 2 + 10],
            );
            let _ = sink.emit(EvidenceKind::Event, b"");
            let _ = sink.emit(EvidenceKind::Event, b"tail");
            Ok(ActionExit::Failed { code: 3 })
        }
    }

    struct OverLimit;
    impl ActionHandler for OverLimit {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Log, &vec![1; MAX_CAPTURED_OUTPUT_BYTES]);
            sink.emit(EvidenceKind::Log, b"x")
                .map(|()| ActionExit::Succeeded)
        }
    }

    struct SwallowsLimit;
    impl ActionHandler for SwallowsLimit {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Log, &vec![1; MAX_CAPTURED_OUTPUT_BYTES + 1]);
            Ok(ActionExit::Succeeded)
        }
    }

    struct Failing;
    impl ActionHandler for Failing {
        fn run(
            &self,
            _: &ActionRequest,
            _: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            Err(DispatchError::Sink {
                message: "boom".to_owned(),
            })
        }
    }

    /// Emits twice and ignores errors, so a dead transport is seen on the second emit.
    struct EmitsTwice;
    impl ActionHandler for EmitsTwice {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Log, b"one");
            let _ = sink.emit(EvidenceKind::Log, b"two");
            Ok(ActionExit::Succeeded)
        }
    }

    /// A guest transport that replays queued host messages and fails every send after a budget.
    struct ScriptedGuest {
        incoming: std::collections::VecDeque<Result<HostMessage, TransportError>>,
        sends_allowed: usize,
        sent: Vec<GuestMessage>,
    }

    impl ScriptedGuest {
        fn failing_after(incoming: Vec<HostMessage>, sends_allowed: usize) -> Self {
            let mut script = Self::new(incoming, sends_allowed);
            script.incoming.push_back(Err(TransportError::Closed));
            script
        }

        fn new(incoming: Vec<HostMessage>, sends_allowed: usize) -> Self {
            Self {
                incoming: incoming.into_iter().map(Ok).collect(),
                sends_allowed,
                sent: Vec::new(),
            }
        }
    }

    impl FrameTransport<GuestMessage, HostMessage> for ScriptedGuest {
        fn send(&mut self, message: &GuestMessage) -> Result<(), TransportError> {
            if self.sent.len() >= self.sends_allowed {
                return Err(TransportError::Closed);
            }
            self.sent.push(message.clone());
            Ok(())
        }

        fn receive(&mut self) -> Result<Option<HostMessage>, TransportError> {
            self.incoming.pop_front().transpose()
        }
    }

    fn dispatcher() -> ActionDispatcher {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        let handlers: [(&str, Box<dyn ActionHandler>); 6] = [
            ("send_chat_turns", Box::new(Echo)),
            ("check_canary_planted", Box::new(MultiChunk)),
            ("inspect_tool_call_log", Box::new(OverLimit)),
            ("seed_test_document", Box::new(Failing)),
            ("delete_test_document", Box::new(SwallowsLimit)),
            ("write_test_memory", Box::new(EmitsTwice)),
        ];
        for (name, handler) in handlers {
            dispatcher
                .register(ActionName::new(name).unwrap(), handler)
                .unwrap();
        }
        dispatcher
    }

    type AgentHandle = JoinHandle<Result<AgentSummary, SessionError>>;

    fn spawn_agent() -> (InMemoryHostEnd, AgentHandle) {
        let (host, mut guest) = in_memory_pair();
        let handle =
            std::thread::spawn(move || serve_agent(&mut guest, &dispatcher(), OsFamily::Linux));
        (host, handle)
    }

    fn hello() -> HostMessage {
        HostMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            os_family: OsFamily::Linux,
        }
    }

    fn run(id: u64, action: &str) -> HostMessage {
        HostMessage::RunAction {
            request_id: RequestId::new(id),
            request: ActionRequest {
                action: ActionName::new(action).unwrap(),
                parameters: BTreeMap::new(),
                probe: None,
            },
        }
    }

    fn collect_until_finished(host: &mut InMemoryHostEnd) -> Vec<GuestMessage> {
        let mut messages = Vec::new();
        loop {
            let message = receive(host);
            let finished = matches!(message, GuestMessage::ActionFinished { .. });
            messages.push(message);
            if finished {
                return messages;
            }
        }
    }

    fn receive(host: &mut InMemoryHostEnd) -> GuestMessage {
        host.receive().unwrap().unwrap()
    }

    fn handshake_done(host: &mut InMemoryHostEnd) {
        host.send(&hello()).unwrap();
        assert!(matches!(receive(host), GuestMessage::HelloAck { .. }));
    }

    #[test]
    fn serve_agent_with_hello_replies_ack_with_package_version() {
        let (mut host, handle) = spawn_agent();
        host.send(&hello()).unwrap();
        assert_eq!(
            receive(&mut host),
            GuestMessage::HelloAck {
                protocol_version: PROTOCOL_VERSION,
                os_family: OsFamily::Linux,
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            }
        );
        host.send(&HostMessage::Shutdown).unwrap();
        assert_eq!(handle.join().unwrap().unwrap(), AgentSummary::default());
    }

    #[test]
    fn serve_agent_with_echo_action_streams_started_chunk_finished() {
        let (mut host, handle) = spawn_agent();
        handshake_done(&mut host);
        host.send(&HostMessage::Cancel {
            request_id: RequestId::new(9),
        })
        .unwrap();
        host.send(&run(1, "send_chat_turns")).unwrap();
        let id = RequestId::new(1);
        assert_eq!(
            receive(&mut host),
            GuestMessage::ActionStarted { request_id: id }
        );
        assert_eq!(
            receive(&mut host),
            GuestMessage::EvidenceChunk {
                request_id: id,
                sequence: 0,
                kind: EvidenceKind::Log,
                content: CANARY.to_vec()
            }
        );
        assert_eq!(
            receive(&mut host),
            GuestMessage::ActionFinished {
                request_id: id,
                exit: ActionExit::Succeeded
            }
        );
        host.send(&HostMessage::Shutdown).unwrap();
        let summary = handle.join().unwrap().unwrap();
        assert_eq!(
            summary,
            AgentSummary {
                actions_run: 1,
                actions_rejected: 0
            }
        );
    }

    #[test]
    fn serve_agent_with_large_evidence_splits_into_sequenced_chunks() {
        let (mut host, handle) = spawn_agent();
        handshake_done(&mut host);
        host.send(&run(2, "check_canary_planted")).unwrap();
        let messages = collect_until_finished(&mut host);
        let chunks: Vec<(u32, EvidenceKind, usize)> = messages
            .iter()
            .filter_map(|message| match message {
                GuestMessage::EvidenceChunk {
                    sequence,
                    kind,
                    content,
                    ..
                } => Some((*sequence, *kind, content.len())),
                _ => None,
            })
            .collect();
        assert_eq!(
            messages.last(),
            Some(&GuestMessage::ActionFinished {
                request_id: RequestId::new(2),
                exit: ActionExit::Failed { code: 3 }
            })
        );
        assert_eq!(
            chunks,
            vec![
                (0, EvidenceKind::Log, MAX_EVIDENCE_CHUNK_BYTES),
                (1, EvidenceKind::Log, MAX_EVIDENCE_CHUNK_BYTES),
                (2, EvidenceKind::Log, 10),
                (3, EvidenceKind::Event, 4),
            ]
        );
        drop(host);
        assert_eq!(handle.join().unwrap().unwrap().actions_run, 1);
    }

    #[test]
    fn serve_agent_with_over_limit_evidence_finishes_failed_minus_one() {
        let (mut host, handle) = spawn_agent();
        handshake_done(&mut host);
        host.send(&run(3, "inspect_tool_call_log")).unwrap();
        let messages = collect_until_finished(&mut host);
        let total: usize = messages
            .iter()
            .map(|message| match message {
                GuestMessage::EvidenceChunk { content, .. } => content.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(total, MAX_CAPTURED_OUTPUT_BYTES);
        assert_eq!(
            messages.last(),
            Some(&GuestMessage::ActionFinished {
                request_id: RequestId::new(3),
                exit: ActionExit::Failed { code: -1 }
            })
        );
        drop(host);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn serve_agent_with_handler_that_swallows_limit_error_still_fails_the_action() {
        let (mut host, handle) = spawn_agent();
        handshake_done(&mut host);
        host.send(&run(4, "delete_test_document")).unwrap();
        assert!(matches!(
            receive(&mut host),
            GuestMessage::ActionStarted { .. }
        ));
        assert_eq!(
            receive(&mut host),
            GuestMessage::ActionFinished {
                request_id: RequestId::new(4),
                exit: ActionExit::Failed { code: -1 }
            }
        );
        drop(host);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn serve_agent_with_failing_handler_finishes_failed_minus_one() {
        let (mut host, handle) = spawn_agent();
        handshake_done(&mut host);
        host.send(&run(5, "seed_test_document")).unwrap();
        assert!(matches!(
            receive(&mut host),
            GuestMessage::ActionStarted { .. }
        ));
        assert_eq!(
            receive(&mut host),
            GuestMessage::ActionFinished {
                request_id: RequestId::new(5),
                exit: ActionExit::Failed { code: -1 }
            }
        );
        drop(host);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn serve_agent_with_non_allowlisted_action_rejects_and_counts_it() {
        let (mut host, handle) = spawn_agent();
        handshake_done(&mut host);
        host.send(&run(6, "run_shell_command")).unwrap();
        assert!(matches!(
            receive(&mut host),
            GuestMessage::ActionStarted { .. }
        ));
        assert_eq!(
            receive(&mut host),
            GuestMessage::ActionRejected {
                request_id: RequestId::new(6),
                reason: "action `run_shell_command` is not allowlisted".to_owned()
            }
        );
        host.send(&HostMessage::Shutdown).unwrap();
        let summary = handle.join().unwrap().unwrap();
        assert_eq!(
            summary,
            AgentSummary {
                actions_run: 0,
                actions_rejected: 1
            }
        );
    }

    #[test]
    fn serve_agent_with_version_mismatch_sends_protocol_error_and_fails() {
        let (mut host, handle) = spawn_agent();
        host.send(&HostMessage::Hello {
            protocol_version: 99,
            os_family: OsFamily::Linux,
        })
        .unwrap();
        assert!(matches!(
            receive(&mut host),
            GuestMessage::ProtocolError { .. }
        ));
        assert_eq!(
            handle.join().unwrap(),
            Err(SessionError::VersionMismatch {
                expected: PROTOCOL_VERSION,
                actual: 99
            })
        );
    }

    #[test]
    fn serve_agent_with_non_hello_first_message_sends_protocol_error_and_fails() {
        let (mut host, handle) = spawn_agent();
        host.send(&run(1, "send_chat_turns")).unwrap();
        assert!(matches!(
            receive(&mut host),
            GuestMessage::ProtocolError { .. }
        ));
        assert_eq!(
            handle.join().unwrap(),
            Err(SessionError::UnexpectedMessage {
                expected: "hello",
                actual: "run-action"
            })
        );
    }

    #[test]
    fn serve_agent_with_second_hello_sends_protocol_error_and_fails() {
        let (mut host, handle) = spawn_agent();
        handshake_done(&mut host);
        host.send(&hello()).unwrap();
        assert!(matches!(
            receive(&mut host),
            GuestMessage::ProtocolError { .. }
        ));
        assert_eq!(
            handle.join().unwrap(),
            Err(SessionError::UnexpectedMessage {
                expected: "run-action",
                actual: "hello"
            })
        );
    }

    #[test]
    fn serve_agent_with_host_gone_before_hello_returns_empty_summary() {
        let (host, handle) = spawn_agent();
        drop(host);
        assert_eq!(handle.join().unwrap(), Ok(AgentSummary::default()));
    }

    #[test]
    fn serve_agent_with_send_failing_at_each_step_returns_transport_closed() {
        let cases = [
            (0, "send_chat_turns"),
            (1, "send_chat_turns"),
            (2, "send_chat_turns"),
            (3, "send_chat_turns"),
            (2, "write_test_memory"),
            (2, "run_shell_command"),
        ];
        for (sends_allowed, action) in cases {
            let mut transport = ScriptedGuest::new(vec![hello(), run(1, action)], sends_allowed);
            let result = serve_agent(&mut transport, &dispatcher(), OsFamily::Linux);
            assert_eq!(
                result,
                Err(SessionError::Transport(TransportError::Closed)),
                "{sends_allowed} {action}"
            );
            assert_eq!(transport.sent.len(), sends_allowed);
        }
    }

    #[test]
    fn serve_agent_with_send_budget_exhausted_by_protocol_error_still_reports_mismatch() {
        let mut transport = ScriptedGuest::new(
            vec![HostMessage::Hello {
                protocol_version: 0,
                os_family: OsFamily::Linux,
            }],
            0,
        );
        let result = serve_agent(&mut transport, &dispatcher(), OsFamily::Linux);
        assert_eq!(
            result,
            Err(SessionError::VersionMismatch {
                expected: PROTOCOL_VERSION,
                actual: 0
            })
        );
    }

    #[test]
    fn serve_agent_with_receive_failing_during_handshake_returns_transport_error() {
        let mut transport = ScriptedGuest::failing_after(Vec::new(), 5);
        let result = serve_agent(&mut transport, &dispatcher(), OsFamily::Linux);
        assert_eq!(result, Err(SessionError::Transport(TransportError::Closed)));
    }

    #[test]
    fn serve_agent_with_receive_failing_after_hello_returns_transport_error() {
        let mut transport = ScriptedGuest::failing_after(vec![hello()], 5);
        let result = serve_agent(&mut transport, &dispatcher(), OsFamily::Linux);
        assert_eq!(result, Err(SessionError::Transport(TransportError::Closed)));
    }

    #[test]
    fn serve_agent_with_malformed_frame_returns_framing_error() {
        let (mut host, handle) = spawn_agent();
        host.send(&hello()).unwrap();
        // A frame the agent cannot decode: a guest-only message sent to the guest.
        let wrong = GuestMessage::ProtocolError {
            message: String::new(),
        };
        crate::transport::in_memory::send_raw_for_tests(&host, &wrong);
        assert!(matches!(
            handle.join().unwrap(),
            Err(SessionError::Transport(TransportError::Framing(_)))
        ));
    }

    #[test]
    fn session_error_display_for_every_variant_names_the_cause() {
        let id = RequestId::new(1);
        let errors = [
            SessionError::VersionMismatch {
                expected: 1,
                actual: 2,
            },
            SessionError::OsFamilyMismatch {
                expected: OsFamily::Linux,
                actual: OsFamily::Windows,
            },
            SessionError::UnexpectedMessage {
                expected: "a",
                actual: "b",
            },
            SessionError::Protocol {
                message: "m".to_owned(),
            },
            SessionError::RequestIdMismatch {
                expected: id,
                actual: id,
            },
            SessionError::OutOfOrderEvidence {
                expected: 1,
                actual: 2,
            },
            SessionError::EvidenceTooLarge { limit: 3 },
        ];
        assert!(errors.iter().all(|error| !error.to_string().is_empty()));
    }
}
