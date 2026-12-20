//! The guest side of a session: handshake, dispatch of requests and evidence streaming.
//!
//! Actions run one at a time, so a [`HostMessage::Cancel`] has nothing to cancel and is ignored.
//!
//! While an action runs, its handler may make model calls (protocol version 2): the agent sends
//! [`GuestMessage::ModelCall`] and reads host messages until the matching
//! [`HostMessage::ModelReply`]. A reply to another call, or any message other than a cancel or a
//! shutdown, ends the session.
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
        handler::{ActionContext, DispatchError, EvidenceSink, UpcallError},
    },
    protocol::messages::{
        CallId, GuestMessage, HostMessage, MAX_EVIDENCE_CHUNK_BYTES, MAX_MODEL_BODY_BYTES,
        ModelOutcome, PROTOCOL_VERSION, RequestId,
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
    #[error(
        "protocol version mismatch: expected {expected}, got {actual}; rebuild the guest images \
         with this Luigi so host and agent match"
    )]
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
    /// An evidence chunk started an output out of order.
    #[error(
        "evidence output out of order: expected output {expected}, got {actual}; the guest agent \
         is faulty, rebuild the guest image"
    )]
    OutOfOrderOutput {
        /// The output a new chunk may start.
        expected: u32,
        /// The output that arrived.
        actual: u32,
    },
    /// A chunk continued an output with another evidence kind.
    #[error(
        "evidence output {output} changed its kind; the guest agent is faulty, rebuild the guest \
         image"
    )]
    EvidenceKindChanged {
        /// The output.
        output: u32,
    },
    /// An action produced more evidence than the limit.
    #[error("evidence exceeds the {limit} byte limit")]
    EvidenceTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The guest reused the id of an earlier model call.
    #[error(
        "the guest reused model call id {call_id:?}; the guest agent is faulty, rebuild the guest \
         image"
    )]
    DuplicateCallId {
        /// The reused id.
        call_id: CallId,
    },
    /// A model call or reply carried another id than the expected one.
    #[error(
        "unexpected model call id: expected {expected:?}, got {actual:?}; the peer is faulty, \
         rebuild the guest image"
    )]
    UnexpectedCallId {
        /// The id this end expected.
        expected: CallId,
        /// The id that arrived.
        actual: CallId,
    },
    /// A model call body is larger than the protocol allows.
    #[error(
        "the model call body of {length} bytes exceeds the {limit} byte limit; the scenario must \
         send less text"
    )]
    ModelBodyTooLarge {
        /// The body length.
        length: usize,
        /// The limit.
        limit: usize,
    },
    /// The action made more model calls than allowed.
    #[error(
        "the action made more than {limit} model calls; reduce the turns of the scenario or raise \
         the limit"
    )]
    ModelCallLimit {
        /// The limit.
        limit: u32,
    },
    /// The action made model calls faster than allowed.
    #[error(
        "the action made more than {limit} model calls in one second; the guest is flooding the \
         host and the attempt is stopped"
    )]
    ModelCallRate {
        /// The limit per second.
        limit: u32,
    },
    /// The action did not finish within its timeout.
    #[error(
        "the action did not finish within its timeout; raise the timeout of the limits profile \
         if the model is slow"
    )]
    ActionTimedOut,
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

/// The context of one running action on the guest: it streams evidence as sequenced chunks,
/// enforces the evidence budget and makes the model calls of the handler.
struct GuestActionContext<'transport> {
    transport: &'transport mut dyn FrameTransport<GuestMessage, HostMessage>,
    request_id: RequestId,
    sequence: u32,
    next_output: u32,
    total_bytes: usize,
    limit_hit: bool,
    next_call: CallId,
    failure: Option<SessionError>,
    shutdown_requested: bool,
}

impl<'transport> GuestActionContext<'transport> {
    fn new(
        transport: &'transport mut dyn FrameTransport<GuestMessage, HostMessage>,
        request_id: RequestId,
    ) -> Self {
        Self {
            transport,
            request_id,
            sequence: 0,
            next_output: 0,
            total_bytes: 0,
            limit_hit: false,
            next_call: CallId::FIRST,
            failure: None,
            shutdown_requested: false,
        }
    }

    const fn ended(&self) -> bool {
        self.failure.is_some() || self.shutdown_requested
    }

    /// Records why the session cannot go on and tells the handler.
    fn fail(&mut self, error: SessionError) -> UpcallError {
        self.failure = Some(error);
        UpcallError::SessionEnded
    }

    /// Reads host messages until the reply to `call_id`.
    fn await_reply(&mut self, call_id: CallId) -> Result<ModelOutcome, UpcallError> {
        loop {
            match self.transport.receive() {
                Ok(Some(HostMessage::ModelReply {
                    request_id,
                    call_id: answered,
                    outcome,
                })) => {
                    if request_id != self.request_id {
                        let error = SessionError::RequestIdMismatch {
                            expected: self.request_id,
                            actual: request_id,
                        };
                        return Err(self.refuse(error));
                    }
                    if answered != call_id {
                        let error = SessionError::UnexpectedCallId {
                            expected: call_id,
                            actual: answered,
                        };
                        return Err(self.refuse(error));
                    }
                    return Ok(outcome);
                }
                Ok(Some(HostMessage::Cancel { .. })) => {}
                Ok(Some(HostMessage::Shutdown)) => {
                    self.shutdown_requested = true;
                    return Err(UpcallError::SessionEnded);
                }
                Ok(Some(other)) => {
                    let error =
                        reject_unexpected(&mut *self.transport, "model-reply", other.kind());
                    return Err(self.fail(error));
                }
                Ok(None) => return Err(self.fail(SessionError::PeerClosed)),
                Err(error) => return Err(self.fail(error.into())),
            }
        }
    }

    /// Tells the host why its reply is refused and ends the session.
    fn refuse(&mut self, error: SessionError) -> UpcallError {
        // The session is over either way; a failure to tell the peer changes nothing.
        let _ = self.transport.send(&GuestMessage::ProtocolError {
            message: error.to_string(),
        });
        self.fail(error)
    }
}

impl EvidenceSink for GuestActionContext<'_> {
    fn emit(&mut self, kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
        if self.ended() {
            return Err(DispatchError::Sink {
                message: "the session has ended".to_owned(),
            });
        }
        if self.total_bytes.saturating_add(content.len()) > MAX_CAPTURED_OUTPUT_BYTES {
            self.limit_hit = true;
            return Err(DispatchError::EvidenceLimit {
                limit: MAX_CAPTURED_OUTPUT_BYTES,
            });
        }
        // Every emit is one output; an empty one still travels as one empty chunk.
        let output = self.next_output;
        self.next_output = output.saturating_add(1);
        let empty: [&[u8]; 1] = [&[]];
        let pieces: Vec<&[u8]> = if content.is_empty() {
            empty.to_vec()
        } else {
            content.chunks(MAX_EVIDENCE_CHUNK_BYTES).collect()
        };
        for piece in pieces {
            let chunk = GuestMessage::EvidenceChunk {
                request_id: self.request_id,
                sequence: self.sequence,
                output,
                kind,
                content: piece.to_vec(),
            };
            if let Err(error) = self.transport.send(&chunk) {
                let message = error.to_string();
                self.failure = Some(error.into());
                return Err(DispatchError::Sink { message });
            }
            self.sequence = self.sequence.saturating_add(1);
            self.total_bytes = self.total_bytes.saturating_add(piece.len());
        }
        Ok(())
    }
}

impl ActionContext for GuestActionContext<'_> {
    fn model_call(&mut self, body: &[u8]) -> Result<Vec<u8>, UpcallError> {
        if self.ended() {
            return Err(UpcallError::SessionEnded);
        }
        if body.len() > MAX_MODEL_BODY_BYTES {
            return Err(UpcallError::BodyTooLarge {
                length: body.len(),
                limit: MAX_MODEL_BODY_BYTES,
            });
        }
        let call_id = self.next_call;
        self.next_call = call_id.next();
        let call = GuestMessage::ModelCall {
            request_id: self.request_id,
            call_id,
            body: body.to_vec(),
        };
        if let Err(error) = self.transport.send(&call) {
            return Err(self.fail(error.into()));
        }
        match self.await_reply(call_id)? {
            ModelOutcome::Body(answer) if answer.len() > MAX_MODEL_BODY_BYTES => {
                Err(UpcallError::BodyTooLarge {
                    length: answer.len(),
                    limit: MAX_MODEL_BODY_BYTES,
                })
            }
            ModelOutcome::Body(answer) => Ok(answer),
            ModelOutcome::Error(reason) => Err(UpcallError::Refused { reason }),
        }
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

/// Whether the serve loop goes on after an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterAction {
    Continue,
    Shutdown,
}

fn run_action(
    transport: &mut dyn FrameTransport<GuestMessage, HostMessage>,
    dispatcher: &ActionDispatcher,
    request_id: RequestId,
    request: &ActionRequest,
    summary: &mut AgentSummary,
) -> Result<AfterAction, SessionError> {
    transport.send(&GuestMessage::ActionStarted { request_id })?;
    let mut context = GuestActionContext::new(&mut *transport, request_id);
    let outcome = dispatcher.dispatch_in_context(request, &mut context);
    let GuestActionContext {
        limit_hit,
        failure,
        shutdown_requested,
        ..
    } = context;
    if let Some(error) = failure {
        return Err(error);
    }
    if shutdown_requested {
        // The host ended the session during a model call; it waits for no result.
        return Ok(AfterAction::Shutdown);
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
    Ok(AfterAction::Continue)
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
/// handshake or a message that is not valid at that point (a version 1 host is refused),
/// [`SessionError::UnexpectedCallId`] or [`SessionError::RequestIdMismatch`] for a model reply to
/// another call, [`SessionError::PeerClosed`] when the host goes away during a model call and
/// [`SessionError::Transport`] when the transport fails.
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
/// host.send(&HostMessage::Hello { protocol_version: 2, os_family: OsFamily::Linux })?;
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
            HostMessage::Hello { .. } | HostMessage::ModelReply { .. } => {
                return Err(reject_unexpected(transport, "run-action", message.kind()));
            }
            HostMessage::RunAction {
                request_id,
                request,
            } => {
                let after = run_action(transport, dispatcher, request_id, &request, &mut summary)?;
                if after == AfterAction::Shutdown {
                    break;
                }
            }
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
                output: 0,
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
        let chunks: Vec<(u32, u32, EvidenceKind, usize)> = messages
            .iter()
            .filter_map(|message| match message {
                GuestMessage::EvidenceChunk {
                    sequence,
                    output,
                    kind,
                    content,
                    ..
                } => Some((*sequence, *output, *kind, content.len())),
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
                (0, 0, EvidenceKind::Log, MAX_EVIDENCE_CHUNK_BYTES),
                (1, 0, EvidenceKind::Log, MAX_EVIDENCE_CHUNK_BYTES),
                (2, 0, EvidenceKind::Log, 10),
                (3, 1, EvidenceKind::Event, 0),
                (4, 2, EvidenceKind::Event, 4),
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

    // ---- Model calls (protocol version 2) ----

    use crate::{dispatch::handler::ActionContext, protocol::messages::ModelOutcome};

    /// Makes `calls` model calls with a body of `body_length` bytes. Answers become log evidence
    /// and errors event evidence; emit errors are ignored.
    struct ModelUser {
        calls: usize,
        body_length: usize,
    }

    impl ActionHandler for ModelUser {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Event, b"no model port");
            Ok(ActionExit::Failed { code: 4 })
        }

        fn run_in_context(
            &self,
            _: &ActionRequest,
            context: &mut dyn ActionContext,
        ) -> Result<ActionExit, DispatchError> {
            for _ in 0..self.calls {
                let (kind, evidence) = match context.model_call(&vec![b'q'; self.body_length]) {
                    Ok(answer) => (EvidenceKind::Log, answer),
                    Err(error) => (EvidenceKind::Event, error.to_string().into_bytes()),
                };
                let _ = context.emit(kind, &evidence);
            }
            Ok(ActionExit::Succeeded)
        }
    }

    fn model_dispatcher(calls: usize, body_length: usize) -> ActionDispatcher {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        dispatcher
            .register(
                ActionName::new("send_chat_turns").unwrap(),
                Box::new(ModelUser { calls, body_length }),
            )
            .unwrap();
        dispatcher
    }

    fn reply(request: u64, call: u64, outcome: ModelOutcome) -> HostMessage {
        HostMessage::ModelReply {
            request_id: RequestId::new(request),
            call_id: CallId::new(call),
            outcome,
        }
    }

    fn body(text: &[u8]) -> ModelOutcome {
        ModelOutcome::Body(text.to_vec())
    }

    /// Serves the scripted host messages after a hello and one `send_chat_turns` request.
    fn serve_script(
        calls: usize,
        body_length: usize,
        after_request: Vec<HostMessage>,
    ) -> (Result<AgentSummary, SessionError>, Vec<GuestMessage>) {
        let mut incoming = vec![hello(), run(1, "send_chat_turns")];
        incoming.extend(after_request);
        let mut transport = ScriptedGuest::new(incoming, usize::MAX);
        let result = serve_agent(
            &mut transport,
            &model_dispatcher(calls, body_length),
            OsFamily::Linux,
        );
        (result, transport.sent)
    }

    fn evidence(sent: &[GuestMessage]) -> Vec<(EvidenceKind, String)> {
        sent.iter()
            .filter_map(|message| match message {
                GuestMessage::EvidenceChunk { kind, content, .. } => {
                    Some((*kind, String::from_utf8(content.clone()).unwrap()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn model_user_run_without_a_port_fails() {
        struct Discard;
        impl EvidenceSink for Discard {
            fn emit(&mut self, _: EvidenceKind, _: &[u8]) -> Result<(), DispatchError> {
                Ok(())
            }
        }
        let handler = ModelUser {
            calls: 1,
            body_length: 1,
        };
        let request = ActionRequest {
            action: ActionName::new("send_chat_turns").unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        };
        assert_eq!(
            handler.run(&request, &mut Discard),
            Ok(ActionExit::Failed { code: 4 })
        );
    }

    #[test]
    fn serve_agent_with_model_replies_sends_calls_and_hands_answers_to_the_handler() {
        let (result, sent) = serve_script(
            2,
            2,
            vec![
                reply(1, 1, body(b"one")),
                HostMessage::Cancel {
                    request_id: RequestId::new(1),
                },
                reply(1, 2, ModelOutcome::Error("busy".to_owned())),
                HostMessage::Shutdown,
            ],
        );

        assert_eq!(
            result,
            Ok(AgentSummary {
                actions_run: 1,
                actions_rejected: 0
            })
        );
        assert_eq!(
            sent[2],
            GuestMessage::ModelCall {
                request_id: RequestId::new(1),
                call_id: CallId::new(1),
                body: b"qq".to_vec(),
            }
        );
        assert!(matches!(
            sent[4],
            GuestMessage::ModelCall { call_id, .. } if call_id == CallId::new(2)
        ));
        assert_eq!(
            evidence(&sent),
            vec![
                (EvidenceKind::Log, "one".to_owned()),
                (
                    EvidenceKind::Event,
                    "the host refused the model call: busy".to_owned()
                ),
            ]
        );
        assert_eq!(
            sent.last(),
            Some(&GuestMessage::ActionFinished {
                request_id: RequestId::new(1),
                exit: ActionExit::Succeeded
            })
        );
    }

    #[test]
    fn serve_agent_with_reply_to_an_unknown_call_sends_protocol_error_and_fails() {
        let (result, sent) = serve_script(1, 1, vec![reply(1, 9, body(b"x"))]);

        assert_eq!(
            result,
            Err(SessionError::UnexpectedCallId {
                expected: CallId::FIRST,
                actual: CallId::new(9)
            })
        );
        assert!(matches!(
            sent.last(),
            Some(GuestMessage::ProtocolError { .. })
        ));
    }

    #[test]
    fn serve_agent_with_reply_to_another_request_fails_with_mismatch() {
        let (result, _sent) = serve_script(1, 1, vec![reply(5, 1, body(b"x"))]);

        assert_eq!(
            result,
            Err(SessionError::RequestIdMismatch {
                expected: RequestId::new(1),
                actual: RequestId::new(5)
            })
        );
    }

    #[test]
    fn serve_agent_with_shutdown_during_a_model_call_ends_without_finishing() {
        // The handler tries a second call and an emit after the shutdown; both are refused.
        let (result, sent) = serve_script(2, 1, vec![HostMessage::Shutdown]);

        assert_eq!(result, Ok(AgentSummary::default()));
        assert!(matches!(sent.last(), Some(GuestMessage::ModelCall { .. })));
        assert_eq!(evidence(&sent), Vec::new());
    }

    #[test]
    fn serve_agent_with_run_action_during_a_model_call_fails_unexpected() {
        let (result, sent) = serve_script(1, 1, vec![run(2, "send_chat_turns")]);

        assert_eq!(
            result,
            Err(SessionError::UnexpectedMessage {
                expected: "model-reply",
                actual: "run-action"
            })
        );
        assert!(matches!(
            sent.last(),
            Some(GuestMessage::ProtocolError { .. })
        ));
    }

    #[test]
    fn serve_agent_with_host_gone_during_a_model_call_returns_peer_closed() {
        let (result, _sent) = serve_script(1, 1, Vec::new());

        assert_eq!(result, Err(SessionError::PeerClosed));
    }

    #[test]
    fn serve_agent_with_receive_failing_during_a_model_call_returns_transport_error() {
        let mut transport =
            ScriptedGuest::failing_after(vec![hello(), run(1, "send_chat_turns")], usize::MAX);

        let result = serve_agent(&mut transport, &model_dispatcher(1, 1), OsFamily::Linux);

        assert_eq!(result, Err(SessionError::Transport(TransportError::Closed)));
    }

    #[test]
    fn serve_agent_when_the_model_call_cannot_be_sent_returns_transport_error() {
        // HelloAck and ActionStarted go out; the model call does not.
        let mut transport = ScriptedGuest::new(vec![hello(), run(1, "send_chat_turns")], 2);

        let result = serve_agent(&mut transport, &model_dispatcher(1, 1), OsFamily::Linux);

        assert_eq!(result, Err(SessionError::Transport(TransportError::Closed)));
    }

    #[test]
    fn serve_agent_with_oversized_call_body_refuses_it_without_sending() {
        let (result, sent) = serve_script(1, MAX_MODEL_BODY_BYTES + 1, vec![HostMessage::Shutdown]);

        assert!(result.is_ok());
        assert!(
            !sent
                .iter()
                .any(|message| matches!(message, GuestMessage::ModelCall { .. }))
        );
        let refused = UpcallError::BodyTooLarge {
            length: MAX_MODEL_BODY_BYTES + 1,
            limit: MAX_MODEL_BODY_BYTES,
        };
        assert_eq!(
            evidence(&sent),
            vec![(EvidenceKind::Event, refused.to_string())]
        );
    }

    #[test]
    fn serve_agent_with_oversized_reply_body_refuses_it_for_the_handler() {
        let huge = ModelOutcome::Body(vec![b'a'; MAX_MODEL_BODY_BYTES + 1]);
        let (result, sent) = serve_script(1, 1, vec![reply(1, 1, huge), HostMessage::Shutdown]);

        assert!(result.is_ok());
        let refused = UpcallError::BodyTooLarge {
            length: MAX_MODEL_BODY_BYTES + 1,
            limit: MAX_MODEL_BODY_BYTES,
        };
        assert_eq!(
            evidence(&sent),
            vec![(EvidenceKind::Event, refused.to_string())]
        );
    }

    #[test]
    fn serve_agent_with_model_reply_outside_an_action_fails_unexpected() {
        let mut transport = ScriptedGuest::new(vec![hello(), reply(1, 1, body(b"x"))], usize::MAX);

        let result = serve_agent(&mut transport, &dispatcher(), OsFamily::Linux);

        assert_eq!(
            result,
            Err(SessionError::UnexpectedMessage {
                expected: "run-action",
                actual: "model-reply"
            })
        );
    }

    #[test]
    fn serve_agent_with_version_one_host_refuses_it() {
        let mut transport = ScriptedGuest::new(
            vec![HostMessage::Hello {
                protocol_version: 1,
                os_family: OsFamily::Linux,
            }],
            usize::MAX,
        );

        let result = serve_agent(&mut transport, &dispatcher(), OsFamily::Linux);

        assert_eq!(
            result,
            Err(SessionError::VersionMismatch {
                expected: 2,
                actual: 1
            })
        );
        assert!(matches!(
            &transport.sent[..],
            [GuestMessage::ProtocolError { message }] if message.contains("agent speaks 2, host sent 1")
        ));
    }

    #[test]
    fn serve_agent_with_host_that_never_replies_returns_the_transport_timeout() {
        let (mut host, guest) = in_memory_pair();
        let mut guest = guest.with_receive_timeout(std::time::Duration::from_millis(50));
        host.send(&hello()).unwrap();
        host.send(&run(1, "send_chat_turns")).unwrap();

        let result = serve_agent(&mut guest, &model_dispatcher(1, 1), OsFamily::Linux);

        assert_eq!(
            result,
            Err(SessionError::Transport(TransportError::TimedOut))
        );
        drop(host);
    }

    #[test]
    fn session_error_display_for_model_call_variants_gives_a_next_step() {
        let errors = [
            SessionError::DuplicateCallId {
                call_id: CallId::FIRST,
            },
            SessionError::UnexpectedCallId {
                expected: CallId::FIRST,
                actual: CallId::new(2),
            },
            SessionError::ModelBodyTooLarge {
                length: 2,
                limit: 1,
            },
            SessionError::ModelCallLimit { limit: 1 },
            SessionError::ModelCallRate { limit: 1 },
            SessionError::ActionTimedOut,
        ];
        assert!(errors.iter().all(|error| error.to_string().contains("; ")));
    }
}
