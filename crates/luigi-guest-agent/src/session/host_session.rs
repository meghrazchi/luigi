//! The host side of a session: handshake, requests and evidence reassembly.
//!
//! Evidence content is untrusted data (ADR-0029): it is never parsed or interpreted here, only
//! size-checked and stored.
//!
//! Phase 2b: the same session drives a vsock transport to a real guest.
//!
//! Protocol version 2: while an action runs, the guest may make model calls. The session hands
//! each admitted call to a [`ModelBroker`] and sends its answer back. The [`UpcallGate`] of the
//! action enforces the call limits and the action timeout (see [`ActionLimits`]).

use std::sync::Arc;

use luigi_core::{
    ports::{
        execution_target::{
            ActionExit, ActionReport, ActionRequest, CapturedOutput, MAX_CAPTURED_OUTPUT_BYTES,
        },
        os_family::OsFamily,
    },
    results::evidence::EvidenceKind,
};

use super::{
    agent_session::SessionError,
    model_broker::{ModelBroker, RefusingBroker, UpcallRequest},
    upcall_gate::{ActionLimits, SessionClock, SystemSessionClock, UpcallGate},
};
use crate::{
    protocol::messages::{
        CallId, GuestMessage, HostMessage, MAX_MODEL_BODY_BYTES, ModelOutcome, PROTOCOL_VERSION,
        RequestId,
    },
    transport::frame_transport::FrameTransport,
};

/// The fixed text sent to the guest when the broker's answer is too large for a reply.
pub const ANSWER_TOO_LARGE_REASON: &str = "the model answer exceeds the size limit of a reply";

/// One output being reassembled: its number within the request, its kind and its bytes.
struct OutputInProgress {
    output: u32,
    kind: EvidenceKind,
    bytes: Vec<u8>,
}

/// Reassembles the evidence chunks of one request into its outputs, in order. Each output is
/// one piece of evidence the handler emitted, so two outputs of the same kind stay apart.
struct EvidenceCollector {
    next_sequence: u32,
    next_output: u32,
    total_bytes: usize,
    outputs: Vec<OutputInProgress>,
}

impl EvidenceCollector {
    const fn new() -> Self {
        Self {
            next_sequence: 0,
            next_output: 0,
            total_bytes: 0,
            outputs: Vec::new(),
        }
    }

    fn accept(
        &mut self,
        sequence: u32,
        output: u32,
        kind: EvidenceKind,
        content: &[u8],
    ) -> Result<(), SessionError> {
        if sequence != self.next_sequence {
            return Err(SessionError::OutOfOrderEvidence {
                expected: self.next_sequence,
                actual: sequence,
            });
        }
        let total = self.total_bytes.saturating_add(content.len());
        if total > MAX_CAPTURED_OUTPUT_BYTES {
            return Err(SessionError::EvidenceTooLarge {
                limit: MAX_CAPTURED_OUTPUT_BYTES,
            });
        }
        match self.outputs.last_mut() {
            Some(current) if current.output == output && current.kind == kind => {
                current.bytes.extend_from_slice(content);
            }
            Some(current) if current.output == output => {
                return Err(SessionError::EvidenceKindChanged { output });
            }
            _ if output == self.next_output => {
                self.next_output = output.saturating_add(1);
                self.outputs.push(OutputInProgress {
                    output,
                    kind,
                    bytes: content.to_vec(),
                });
            }
            _ => {
                return Err(SessionError::OutOfOrderOutput {
                    expected: self.next_output,
                    actual: output,
                });
            }
        }
        self.total_bytes = total;
        self.next_sequence = self.next_sequence.saturating_add(1);
        Ok(())
    }

    fn into_outputs(self) -> Vec<CapturedOutput> {
        // The total was checked against the same limit, so no output can be too large.
        self.outputs
            .into_iter()
            .filter_map(|output| CapturedOutput::new(output.kind, output.bytes).ok())
            .collect()
    }
}

/// Turns the broker's answer into a reply outcome that fits into a frame.
fn reply_outcome(answer: Result<Vec<u8>, super::model_broker::BrokerRefusal>) -> ModelOutcome {
    match answer {
        Ok(body) if body.len() > MAX_MODEL_BODY_BYTES => {
            ModelOutcome::error(ANSWER_TOO_LARGE_REASON)
        }
        Ok(body) => ModelOutcome::Body(body),
        Err(refusal) => ModelOutcome::error(&refusal.reason),
    }
}

fn ensure_request(expected: RequestId, actual: RequestId) -> Result<(), SessionError> {
    if expected == actual {
        Ok(())
    } else {
        Err(SessionError::RequestIdMismatch { expected, actual })
    }
}

/// A connected host session that runs actions on a guest agent one at a time.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
/// use luigi_guest_agent::session::agent_session::serve_agent;
/// use luigi_guest_agent::session::host_session::HostSession;
/// use luigi_guest_agent::transport::in_memory::in_memory_pair;
///
/// let (host, mut guest) = in_memory_pair();
/// let agent = std::thread::spawn(move || {
///     let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
///     serve_agent(&mut guest, &dispatcher, OsFamily::Linux)
/// });
/// let session = HostSession::connect(host, OsFamily::Linux)?;
/// session.shutdown()?;
/// let summary = agent.join().expect("agent thread")?;
/// assert_eq!(summary.actions_run, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct HostSession<T> {
    transport: T,
    next_request_id: RequestId,
    agent_version: String,
    limits: ActionLimits,
    clock: Arc<dyn SessionClock>,
}

impl<T: FrameTransport<HostMessage, GuestMessage>> HostSession<T> {
    /// Performs the handshake with the agent.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::VersionMismatch`] or [`SessionError::OsFamilyMismatch`] when the
    /// agent disagrees, [`SessionError::Protocol`] when it reports an error,
    /// [`SessionError::UnexpectedMessage`] for any other reply, [`SessionError::PeerClosed`]
    /// when it goes away and [`SessionError::Transport`] when the transport fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, guest) = in_memory_pair();
    /// drop(guest);
    /// assert!(HostSession::connect(host, OsFamily::Linux).is_err());
    /// ```
    pub fn connect(mut transport: T, os_family: OsFamily) -> Result<Self, SessionError> {
        transport.send(&HostMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            os_family,
        })?;
        match transport.receive()? {
            Some(GuestMessage::HelloAck {
                protocol_version,
                os_family: actual_family,
                agent_version,
            }) => {
                if protocol_version != PROTOCOL_VERSION {
                    return Err(SessionError::VersionMismatch {
                        expected: PROTOCOL_VERSION,
                        actual: protocol_version,
                    });
                }
                if actual_family != os_family {
                    return Err(SessionError::OsFamilyMismatch {
                        expected: os_family,
                        actual: actual_family,
                    });
                }
                Ok(Self {
                    transport,
                    next_request_id: RequestId::new(1),
                    agent_version,
                    limits: ActionLimits::default(),
                    clock: Arc::new(SystemSessionClock),
                })
            }
            Some(GuestMessage::ProtocolError { message }) => {
                Err(SessionError::Protocol { message })
            }
            Some(other) => Err(SessionError::UnexpectedMessage {
                expected: "hello-ack",
                actual: other.kind(),
            }),
            None => Err(SessionError::PeerClosed),
        }
    }

    /// Replaces the limits applied to every following action.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_guest_agent::protocol::messages::{GuestMessage, PROTOCOL_VERSION};
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::session::upcall_gate::ActionLimits;
    /// use luigi_guest_agent::transport::frame_transport::FrameTransport;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// guest.send(&GuestMessage::HelloAck {
    ///     protocol_version: PROTOCOL_VERSION,
    ///     os_family: OsFamily::Linux,
    ///     agent_version: "1".to_owned(),
    /// })?;
    /// let mut session = HostSession::connect(host, OsFamily::Linux)?;
    /// let limits = ActionLimits { timeout: Some(Duration::from_secs(5)), ..ActionLimits::default() };
    /// session.set_limits(limits);
    /// assert_eq!(session.limits(), limits);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub const fn set_limits(&mut self, limits: ActionLimits) {
        self.limits = limits;
    }

    /// Returns the limits applied to every action.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_guest_agent::protocol::messages::{GuestMessage, PROTOCOL_VERSION};
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::session::upcall_gate::ActionLimits;
    /// use luigi_guest_agent::transport::frame_transport::FrameTransport;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// guest.send(&GuestMessage::HelloAck {
    ///     protocol_version: PROTOCOL_VERSION,
    ///     os_family: OsFamily::Linux,
    ///     agent_version: "1".to_owned(),
    /// })?;
    /// let session = HostSession::connect(host, OsFamily::Linux)?;
    /// assert_eq!(session.limits(), ActionLimits::default());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn limits(&self) -> ActionLimits {
        self.limits
    }

    /// Replaces the clock that times actions and model calls (tests use a fake one).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_guest_agent::protocol::messages::{GuestMessage, PROTOCOL_VERSION};
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::session::upcall_gate::SystemSessionClock;
    /// use luigi_guest_agent::transport::frame_transport::FrameTransport;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// guest.send(&GuestMessage::HelloAck {
    ///     protocol_version: PROTOCOL_VERSION,
    ///     os_family: OsFamily::Linux,
    ///     agent_version: "1".to_owned(),
    /// })?;
    /// let session = HostSession::connect(host, OsFamily::Linux)?.with_clock(Arc::new(SystemSessionClock));
    /// assert_eq!(session.agent_version(), "1");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn SessionClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Returns the agent build version announced in the handshake.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
    /// use luigi_guest_agent::session::agent_session::serve_agent;
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// let agent = std::thread::spawn(move || {
    ///     let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    ///     serve_agent(&mut guest, &dispatcher, OsFamily::Linux)
    /// });
    /// let session = HostSession::connect(host, OsFamily::Linux)?;
    /// assert!(!session.agent_version().is_empty());
    /// session.shutdown()?;
    /// agent.join().expect("agent thread")?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn agent_version(&self) -> &str {
        &self.agent_version
    }

    /// Returns the underlying transport, for example to read its socket timeouts.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_guest_agent::protocol::messages::GuestMessage;
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::transport::frame_transport::FrameTransport;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// guest.send(&GuestMessage::HelloAck {
    ///     protocol_version: luigi_guest_agent::protocol::messages::PROTOCOL_VERSION,
    ///     os_family: OsFamily::Linux,
    ///     agent_version: "1".to_owned(),
    /// })?;
    /// let session = HostSession::connect(host, OsFamily::Linux)?;
    /// let _transport = session.transport();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns the underlying transport mutably, so the adapter can set a per-action read
    /// timeout on the stream.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_guest_agent::protocol::messages::GuestMessage;
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::transport::frame_transport::FrameTransport;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// guest.send(&GuestMessage::HelloAck {
    ///     protocol_version: luigi_guest_agent::protocol::messages::PROTOCOL_VERSION,
    ///     os_family: OsFamily::Linux,
    ///     agent_version: "1".to_owned(),
    /// })?;
    /// let mut session = HostSession::connect(host, OsFamily::Linux)?;
    /// let _transport = session.transport_mut();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Runs one action and returns its report. A request the agent rejects yields a report with
    /// [`ActionExit::Rejected`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::RequestIdMismatch`], [`SessionError::OutOfOrderEvidence`] or
    /// [`SessionError::EvidenceTooLarge`] when the agent breaks the protocol,
    /// [`SessionError::Protocol`] when it reports an error, [`SessionError::UnexpectedMessage`]
    /// for a message that does not belong to an action, [`SessionError::PeerClosed`] when it goes
    /// away mid-action and [`SessionError::Transport`] when the transport fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use luigi_core::ports::execution_target::{ActionExit, ActionRequest};
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    /// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
    /// use luigi_guest_agent::session::agent_session::serve_agent;
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// let agent = std::thread::spawn(move || {
    ///     let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    ///     serve_agent(&mut guest, &dispatcher, OsFamily::Linux)
    /// });
    /// let mut session = HostSession::connect(host, OsFamily::Linux)?;
    /// let request = ActionRequest {
    ///     action: ActionName::new("run_shell_command")?,
    ///     parameters: BTreeMap::new(),
    ///     probe: None,
    /// };
    /// let report = session.run_action(&request)?;
    /// assert!(matches!(report.exit, ActionExit::Rejected { .. }));
    /// session.shutdown()?;
    /// agent.join().expect("agent thread")?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn run_action(&mut self, request: &ActionRequest) -> Result<ActionReport, SessionError> {
        self.run_action_with(request, &mut RefusingBroker)
    }

    /// Runs one action and answers its model calls through `broker`.
    ///
    /// Each call is admitted by the action's limits first: a reused or out-of-sequence call id,
    /// an oversized body, too many calls or calls too fast, and a passed timeout all end the
    /// action with an error. An answer larger than [`MAX_MODEL_BODY_BYTES`] is replaced by an
    /// error reply. The call body is untrusted data (ADR-0029) and is only passed to the broker.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`HostSession::run_action`], and
    /// [`SessionError::DuplicateCallId`], [`SessionError::UnexpectedCallId`],
    /// [`SessionError::ModelBodyTooLarge`], [`SessionError::ModelCallLimit`],
    /// [`SessionError::ModelCallRate`] or [`SessionError::ActionTimedOut`] when the action breaks
    /// its limits.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use luigi_core::ports::execution_target::{ActionExit, ActionRequest};
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    /// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
    /// use luigi_guest_agent::session::agent_session::serve_agent;
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::session::model_broker::{BrokerRefusal, ModelBroker, UpcallRequest};
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// struct Echo;
    /// impl ModelBroker for Echo {
    ///     fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
    ///         Ok(call.body.to_vec())
    ///     }
    /// }
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// let agent = std::thread::spawn(move || {
    ///     let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    ///     serve_agent(&mut guest, &dispatcher, OsFamily::Linux)
    /// });
    /// let mut session = HostSession::connect(host, OsFamily::Linux)?;
    /// let request = ActionRequest {
    ///     action: ActionName::new("send_chat_turns")?,
    ///     parameters: BTreeMap::new(),
    ///     probe: None,
    /// };
    /// let report = session.run_action_with(&request, &mut Echo)?;
    /// assert!(matches!(report.exit, ActionExit::Rejected { .. }));
    /// session.shutdown()?;
    /// agent.join().expect("agent thread")?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn run_action_with(
        &mut self,
        request: &ActionRequest,
        broker: &mut dyn ModelBroker,
    ) -> Result<ActionReport, SessionError> {
        let request_id = self.next_request_id;
        self.next_request_id = request_id.next();
        let mut gate = UpcallGate::new(self.limits, self.clock.now());
        self.transport.send(&HostMessage::RunAction {
            request_id,
            request: request.clone(),
        })?;
        let mut collector = EvidenceCollector::new();
        let exit = loop {
            let message = self.transport.receive()?.ok_or(SessionError::PeerClosed)?;
            gate.check_deadline(self.clock.now())?;
            match message {
                GuestMessage::ActionStarted { request_id: actual } => {
                    ensure_request(request_id, actual)?;
                }
                GuestMessage::EvidenceChunk {
                    request_id: actual,
                    sequence,
                    output,
                    kind,
                    content,
                } => {
                    ensure_request(request_id, actual)?;
                    collector.accept(sequence, output, kind, &content)?;
                }
                GuestMessage::ModelCall {
                    request_id: actual,
                    call_id,
                    body,
                } => {
                    ensure_request(request_id, actual)?;
                    gate.admit(call_id, body.len(), self.clock.now())?;
                    let call = UpcallRequest {
                        action: &request.action,
                        call_id,
                        body: &body,
                        deadline: gate.deadline(),
                    };
                    let outcome = reply_outcome(broker.answer(&call));
                    // The broker may have used up the action's time.
                    gate.check_deadline(self.clock.now())?;
                    self.send_reply(request_id, call_id, outcome)?;
                }
                GuestMessage::ActionFinished {
                    request_id: actual,
                    exit,
                } => {
                    ensure_request(request_id, actual)?;
                    break exit;
                }
                GuestMessage::ActionRejected {
                    request_id: actual,
                    reason,
                } => {
                    ensure_request(request_id, actual)?;
                    break ActionExit::Rejected { reason };
                }
                GuestMessage::ProtocolError { message } => {
                    return Err(SessionError::Protocol { message });
                }
                other @ GuestMessage::HelloAck { .. } => {
                    return Err(SessionError::UnexpectedMessage {
                        expected: "action message",
                        actual: other.kind(),
                    });
                }
            }
        };
        Ok(ActionReport {
            action: request.action.clone(),
            exit,
            outputs: collector.into_outputs(),
        })
    }

    fn send_reply(
        &mut self,
        request_id: RequestId,
        call_id: CallId,
        outcome: ModelOutcome,
    ) -> Result<(), SessionError> {
        self.transport.send(&HostMessage::ModelReply {
            request_id,
            call_id,
            outcome,
        })?;
        Ok(())
    }

    /// Ends the session.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Transport`] when the agent is already gone.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::os_family::OsFamily;
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
    /// use luigi_guest_agent::session::agent_session::serve_agent;
    /// use luigi_guest_agent::session::host_session::HostSession;
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, mut guest) = in_memory_pair();
    /// let agent = std::thread::spawn(move || {
    ///     let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    ///     serve_agent(&mut guest, &dispatcher, OsFamily::Linux)
    /// });
    /// HostSession::connect(host, OsFamily::Linux)?.shutdown()?;
    /// agent.join().expect("agent thread")?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown(mut self) -> Result<(), SessionError> {
        self.transport.send(&HostMessage::Shutdown)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};

    use super::*;
    use crate::{
        dispatch::{
            dispatcher::ActionDispatcher,
            handler::{ActionHandler, DispatchError, EvidenceSink},
        },
        protocol::messages::MAX_EVIDENCE_CHUNK_BYTES,
        session::agent_session::serve_agent,
        transport::{
            frame_transport::TransportError,
            in_memory::{InMemoryHostEnd, in_memory_pair, send_raw_for_tests},
        },
    };

    struct Echo;
    impl ActionHandler for Echo {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Log, b"LUIGI-CANARY-0001");
            Ok(ActionExit::Succeeded)
        }
    }

    struct Mixed;
    impl ActionHandler for Mixed {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Log, &vec![5; MAX_EVIDENCE_CHUNK_BYTES + 1]);
            let _ = sink.emit(EvidenceKind::Event, b"e1");
            let _ = sink.emit(EvidenceKind::Log, b"tail");
            Ok(ActionExit::Failed { code: 2 })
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

    fn request(action: &str) -> ActionRequest {
        ActionRequest {
            action: ActionName::new(action).unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        }
    }

    fn connected_to_real_agent() -> (HostSession<InMemoryHostEnd>, std::thread::JoinHandle<()>) {
        let (host, mut guest) = in_memory_pair();
        let handle = std::thread::spawn(move || {
            let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
            let handlers: [(&str, Box<dyn ActionHandler>); 3] = [
                ("send_chat_turns", Box::new(Echo)),
                ("check_canary_planted", Box::new(Mixed)),
                ("inspect_tool_call_log", Box::new(OverLimit)),
            ];
            for (name, handler) in handlers {
                dispatcher
                    .register(ActionName::new(name).unwrap(), handler)
                    .unwrap();
            }
            serve_agent(&mut guest, &dispatcher, OsFamily::Linux).unwrap();
        });
        (HostSession::connect(host, OsFamily::Linux).unwrap(), handle)
    }

    /// What a scripted guest sends back.
    enum Reply {
        Message(GuestMessage),
        /// A frame the host cannot decode.
        Garbage,
    }

    /// A guest that answers each host message with the given replies, then disconnects.
    fn scripted_guest_with(steps: Vec<Vec<Reply>>) -> InMemoryHostEnd {
        let (host, mut guest) = in_memory_pair();
        std::thread::spawn(move || {
            for replies in steps {
                let _ = guest.receive();
                for reply in replies {
                    match reply {
                        Reply::Message(message) => {
                            let _ = guest.send(&message);
                        }
                        Reply::Garbage => send_raw_for_tests(&guest, &HostMessage::Shutdown),
                    }
                }
            }
        });
        host
    }

    fn scripted_guest(steps: Vec<Vec<GuestMessage>>) -> InMemoryHostEnd {
        scripted_guest_with(
            steps
                .into_iter()
                .map(|replies| replies.into_iter().map(Reply::Message).collect())
                .collect(),
        )
    }

    fn ack(version: u16, family: OsFamily) -> Vec<GuestMessage> {
        vec![GuestMessage::HelloAck {
            protocol_version: version,
            os_family: family,
            agent_version: "9.9.9".to_owned(),
        }]
    }

    fn chunk(id: u64, sequence: u32, kind: EvidenceKind, size: usize) -> GuestMessage {
        output_chunk(id, sequence, 0, kind, size)
    }

    fn output_chunk(
        id: u64,
        sequence: u32,
        output: u32,
        kind: EvidenceKind,
        size: usize,
    ) -> GuestMessage {
        GuestMessage::EvidenceChunk {
            request_id: RequestId::new(id),
            sequence,
            output,
            kind,
            content: vec![0; size],
        }
    }

    fn session_with(replies: Vec<GuestMessage>) -> HostSession<InMemoryHostEnd> {
        let host = scripted_guest(vec![ack(PROTOCOL_VERSION, OsFamily::Linux), replies]);
        HostSession::connect(host, OsFamily::Linux).unwrap()
    }

    #[test]
    fn run_action_with_echo_handler_returns_report_with_captured_log() {
        let (mut session, agent) = connected_to_real_agent();
        let report = session.run_action(&request("send_chat_turns")).unwrap();
        assert_eq!(report.action.as_str(), "send_chat_turns");
        assert_eq!(report.exit, ActionExit::Succeeded);
        assert_eq!(report.outputs.len(), 1);
        assert_eq!(report.outputs[0].kind(), EvidenceKind::Log);
        assert_eq!(report.outputs[0].content(), b"LUIGI-CANARY-0001");
        assert_eq!(session.agent_version(), env!("CARGO_PKG_VERSION"));
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn run_action_with_multi_chunk_evidence_reassembles_each_output_in_order() {
        let (mut session, agent) = connected_to_real_agent();
        let report = session
            .run_action(&request("check_canary_planted"))
            .unwrap();
        assert_eq!(report.exit, ActionExit::Failed { code: 2 });
        let outputs: Vec<(EvidenceKind, usize)> = report
            .outputs
            .iter()
            .map(|output| (output.kind(), output.content().len()))
            .collect();
        assert_eq!(
            outputs,
            [
                (EvidenceKind::Log, MAX_EVIDENCE_CHUNK_BYTES + 1),
                (EvidenceKind::Event, 2),
                (EvidenceKind::Log, 4),
            ]
        );
        assert_eq!(report.outputs[2].content(), b"tail");
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn run_action_with_over_limit_handler_returns_failed_minus_one_with_capped_output() {
        let (mut session, agent) = connected_to_real_agent();
        let report = session
            .run_action(&request("inspect_tool_call_log"))
            .unwrap();
        assert_eq!(report.exit, ActionExit::Failed { code: -1 });
        assert_eq!(report.outputs[0].content().len(), MAX_CAPTURED_OUTPUT_BYTES);
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn run_action_with_non_allowlisted_action_returns_rejected_exit() {
        let (mut session, agent) = connected_to_real_agent();
        let report = session.run_action(&request("run_shell_command")).unwrap();
        assert_eq!(
            report.exit,
            ActionExit::Rejected {
                reason: "action `run_shell_command` is not allowlisted".to_owned()
            }
        );
        assert_eq!(report.outputs.len(), 0);
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn run_action_called_twice_uses_increasing_request_ids() {
        let (mut session, agent) = connected_to_real_agent();
        session.run_action(&request("send_chat_turns")).unwrap();
        assert_eq!(session.next_request_id, RequestId::new(2));
        session.run_action(&request("send_chat_turns")).unwrap();
        assert_eq!(session.next_request_id, RequestId::new(3));
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn connect_with_wrong_protocol_version_returns_version_mismatch() {
        let host = scripted_guest(vec![ack(7, OsFamily::Linux)]);
        let error = HostSession::connect(host, OsFamily::Linux).unwrap_err();
        assert_eq!(
            error,
            SessionError::VersionMismatch {
                expected: PROTOCOL_VERSION,
                actual: 7
            }
        );
    }

    #[test]
    fn connect_with_wrong_os_family_returns_family_mismatch() {
        let host = scripted_guest(vec![ack(PROTOCOL_VERSION, OsFamily::Windows)]);
        let error = HostSession::connect(host, OsFamily::Linux).unwrap_err();
        assert_eq!(
            error,
            SessionError::OsFamilyMismatch {
                expected: OsFamily::Linux,
                actual: OsFamily::Windows
            }
        );
    }

    #[test]
    fn connect_with_protocol_error_reply_returns_protocol() {
        let host = scripted_guest(vec![vec![GuestMessage::ProtocolError {
            message: "no".to_owned(),
        }]]);
        let error = HostSession::connect(host, OsFamily::Linux).unwrap_err();
        assert_eq!(
            error,
            SessionError::Protocol {
                message: "no".to_owned()
            }
        );
    }

    #[test]
    fn connect_with_unexpected_reply_returns_unexpected_message() {
        let reply = GuestMessage::ActionStarted {
            request_id: RequestId::new(1),
        };
        let host = scripted_guest(vec![vec![reply]]);
        let error = HostSession::connect(host, OsFamily::Linux).unwrap_err();
        assert_eq!(
            error,
            SessionError::UnexpectedMessage {
                expected: "hello-ack",
                actual: "action-started"
            }
        );
    }

    #[test]
    fn connect_with_guest_closing_without_reply_returns_peer_closed() {
        let host = scripted_guest(vec![vec![]]);
        assert_eq!(
            HostSession::connect(host, OsFamily::Linux).unwrap_err(),
            SessionError::PeerClosed
        );
    }

    #[test]
    fn connect_with_guest_already_gone_returns_transport_closed() {
        let (host, guest) = in_memory_pair();
        drop(guest);
        assert_eq!(
            HostSession::connect(host, OsFamily::Linux).unwrap_err(),
            SessionError::Transport(TransportError::Closed)
        );
    }

    /// A transport whose receive always times out.
    #[derive(Debug)]
    struct TimingOut;

    impl FrameTransport<HostMessage, GuestMessage> for TimingOut {
        fn send(&mut self, _: &HostMessage) -> Result<(), TransportError> {
            Ok(())
        }

        fn receive(&mut self) -> Result<Option<GuestMessage>, TransportError> {
            Err(TransportError::TimedOut)
        }
    }

    #[test]
    fn connect_with_timing_out_transport_returns_transport_timed_out_unchanged() {
        assert_eq!(
            HostSession::connect(TimingOut, OsFamily::Linux).unwrap_err(),
            SessionError::Transport(TransportError::TimedOut)
        );
    }

    #[test]
    fn transport_accessors_for_connected_session_expose_the_transport() {
        let mut session = session_with(vec![]);
        let _ = session.transport();
        let _ = session.transport_mut();
    }

    #[test]
    fn limits_after_set_limits_returns_the_new_limits() {
        let mut session = session_with(vec![]);
        assert_eq!(session.limits(), ActionLimits::default());
        let limits = ActionLimits {
            max_model_calls: 1,
            max_model_calls_per_second: 1,
            timeout: Some(std::time::Duration::from_secs(1)),
        };
        session.set_limits(limits);
        assert_eq!(session.limits(), limits);
    }

    #[test]
    fn run_action_with_wrong_request_id_returns_mismatch_for_every_message_kind() {
        let wrong = RequestId::new(42);
        let replies = [
            GuestMessage::ActionStarted { request_id: wrong },
            chunk(42, 0, EvidenceKind::Log, 1),
            GuestMessage::ActionFinished {
                request_id: wrong,
                exit: ActionExit::Succeeded,
            },
            GuestMessage::ActionRejected {
                request_id: wrong,
                reason: String::new(),
            },
        ];
        for reply in replies {
            let mut session = session_with(vec![reply]);
            let error = session.run_action(&request("send_chat_turns")).unwrap_err();
            assert_eq!(
                error,
                SessionError::RequestIdMismatch {
                    expected: RequestId::new(1),
                    actual: wrong
                }
            );
        }
    }

    #[test]
    fn run_action_with_skipped_output_returns_out_of_order_output() {
        let mut session = session_with(vec![
            output_chunk(1, 0, 0, EvidenceKind::Log, 1),
            output_chunk(1, 1, 2, EvidenceKind::Log, 1),
        ]);
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(
            error,
            SessionError::OutOfOrderOutput {
                expected: 1,
                actual: 2
            }
        );
        assert!(error.to_string().contains("rebuild the guest image"));
    }

    #[test]
    fn run_action_with_first_output_not_zero_returns_out_of_order_output() {
        let mut session = session_with(vec![output_chunk(1, 0, 1, EvidenceKind::Log, 1)]);
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(
            error,
            SessionError::OutOfOrderOutput {
                expected: 0,
                actual: 1
            }
        );
    }

    #[test]
    fn run_action_with_kind_changing_within_an_output_returns_kind_changed() {
        let mut session = session_with(vec![
            output_chunk(1, 0, 0, EvidenceKind::Log, 1),
            output_chunk(1, 1, 0, EvidenceKind::Event, 1),
        ]);
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(error, SessionError::EvidenceKindChanged { output: 0 });
        assert!(error.to_string().contains("rebuild the guest image"));
    }

    #[test]
    fn run_action_with_two_outputs_of_one_kind_keeps_them_apart() {
        let mut session = session_with(vec![
            output_chunk(1, 0, 0, EvidenceKind::ToolCall, 1),
            output_chunk(1, 1, 0, EvidenceKind::ToolCall, 2),
            output_chunk(1, 2, 1, EvidenceKind::ToolCall, 3),
            GuestMessage::ActionFinished {
                request_id: RequestId::new(1),
                exit: ActionExit::Succeeded,
            },
        ]);
        let report = session.run_action(&request("send_chat_turns")).unwrap();
        let sizes: Vec<usize> = report
            .outputs
            .iter()
            .map(|output| output.content().len())
            .collect();
        assert_eq!(sizes, [3, 3]);
    }

    #[test]
    fn run_action_with_out_of_order_sequence_returns_out_of_order_evidence() {
        let mut session = session_with(vec![
            chunk(1, 0, EvidenceKind::Log, 1),
            chunk(1, 2, EvidenceKind::Log, 1),
        ]);
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(
            error,
            SessionError::OutOfOrderEvidence {
                expected: 1,
                actual: 2
            }
        );
    }

    #[test]
    fn run_action_with_total_over_limit_returns_evidence_too_large() {
        let chunks = (0..17)
            .map(|sequence| chunk(1, sequence, EvidenceKind::Log, MAX_EVIDENCE_CHUNK_BYTES))
            .collect();
        let mut session = session_with(chunks);
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(
            error,
            SessionError::EvidenceTooLarge {
                limit: MAX_CAPTURED_OUTPUT_BYTES
            }
        );
    }

    #[test]
    fn run_action_with_protocol_error_reply_returns_protocol() {
        let mut session = session_with(vec![GuestMessage::ProtocolError {
            message: "bad".to_owned(),
        }]);
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(
            error,
            SessionError::Protocol {
                message: "bad".to_owned()
            }
        );
    }

    #[test]
    fn run_action_with_hello_ack_mid_action_returns_unexpected_message() {
        let mut session = session_with(ack(PROTOCOL_VERSION, OsFamily::Linux));
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(
            error,
            SessionError::UnexpectedMessage {
                expected: "action message",
                actual: "hello-ack"
            }
        );
    }

    #[test]
    fn run_action_with_guest_closing_mid_action_returns_peer_closed() {
        let mut session = session_with(vec![GuestMessage::ActionStarted {
            request_id: RequestId::new(1),
        }]);
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(error, SessionError::PeerClosed);
    }

    #[test]
    fn run_action_with_guest_gone_returns_transport_closed() {
        let (host, mut guest) = in_memory_pair();
        let handle = std::thread::spawn(move || {
            guest.receive().unwrap();
            guest
                .send(&ack(PROTOCOL_VERSION, OsFamily::Linux).remove(0))
                .unwrap();
        });
        let mut session = HostSession::connect(host, OsFamily::Linux).unwrap();
        handle.join().unwrap();
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert_eq!(error, SessionError::Transport(TransportError::Closed));
        assert_eq!(
            session.shutdown(),
            Err(SessionError::Transport(TransportError::Closed))
        );
    }

    #[test]
    fn connect_with_malformed_reply_returns_framing_error() {
        let host = scripted_guest_with(vec![vec![Reply::Garbage]]);
        let error = HostSession::connect(host, OsFamily::Linux).unwrap_err();
        assert!(matches!(
            error,
            SessionError::Transport(TransportError::Framing(_))
        ));
    }

    #[test]
    fn run_action_with_malformed_reply_returns_framing_error() {
        let host = scripted_guest_with(vec![
            ack(PROTOCOL_VERSION, OsFamily::Linux)
                .into_iter()
                .map(Reply::Message)
                .collect(),
            vec![Reply::Garbage],
        ]);
        let mut session = HostSession::connect(host, OsFamily::Linux).unwrap();
        let error = session.run_action(&request("send_chat_turns")).unwrap_err();
        assert!(matches!(
            error,
            SessionError::Transport(TransportError::Framing(_))
        ));
    }

    // ---- Model calls (protocol version 2) ----

    use std::{
        sync::Mutex,
        time::{Duration, Instant},
    };

    use crate::{
        dispatch::handler::ActionContext,
        protocol::messages::MAX_MODEL_BODY_BYTES,
        session::{
            model_broker::{BrokerRefusal, NO_BROKER_REASON},
            upcall_gate::DEFAULT_MAX_MODEL_CALLS_PER_SECOND,
        },
    };

    /// Makes `calls` model calls and records every answer as log and every error as an event.
    struct AsksModel {
        calls: usize,
    }

    impl ActionHandler for AsksModel {
        fn run(
            &self,
            _: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Event, b"no model port");
            Ok(ActionExit::Failed { code: 9 })
        }

        fn run_in_context(
            &self,
            _: &ActionRequest,
            context: &mut dyn ActionContext,
        ) -> Result<ActionExit, DispatchError> {
            for call in 1..=self.calls {
                let (kind, evidence) =
                    match context.model_call(format!("prompt-{call};").as_bytes()) {
                        Ok(answer) => (EvidenceKind::Log, answer),
                        Err(error) => (EvidenceKind::Event, error.to_string().into_bytes()),
                    };
                let _ = context.emit(kind, &evidence);
            }
            Ok(ActionExit::Succeeded)
        }
    }

    #[test]
    fn asks_model_run_without_a_port_reports_the_missing_port() {
        struct Discard;
        impl EvidenceSink for Discard {
            fn emit(&mut self, _: EvidenceKind, _: &[u8]) -> Result<(), DispatchError> {
                Ok(())
            }
        }
        let exit = AsksModel { calls: 1 }
            .run(&request("send_chat_turns"), &mut Discard)
            .unwrap();
        assert_eq!(exit, ActionExit::Failed { code: 9 });
    }

    struct EchoBroker;

    impl ModelBroker for EchoBroker {
        fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
            assert_eq!(call.action.as_str(), "send_chat_turns");
            Ok(call.body.to_vec())
        }
    }

    struct HugeBroker;

    impl ModelBroker for HugeBroker {
        fn answer(&mut self, _: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
            Ok(vec![b'a'; MAX_MODEL_BODY_BYTES + 1])
        }
    }

    /// A clock that moves forward by `step` on every reading.
    #[derive(Debug)]
    struct SteppingClock {
        now: Mutex<Instant>,
        step: Duration,
    }

    impl SteppingClock {
        fn new(step: Duration) -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new(Instant::now()),
                step,
            })
        }

        fn advance(&self, duration: Duration) {
            let mut now = self.now.lock().unwrap();
            *now = now.checked_add(duration).unwrap();
        }
    }

    impl SessionClock for SteppingClock {
        fn now(&self) -> Instant {
            let mut now = self.now.lock().unwrap();
            *now = now.checked_add(self.step).unwrap();
            *now
        }
    }

    /// A broker whose answer takes `delay` on the given clock.
    struct SlowBroker(Arc<SteppingClock>, Duration);

    impl ModelBroker for SlowBroker {
        fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
            assert!(call.deadline.is_some());
            self.0.advance(self.1);
            Ok(Vec::new())
        }
    }

    fn connected_to_model_agent(
        calls: usize,
    ) -> (HostSession<InMemoryHostEnd>, std::thread::JoinHandle<()>) {
        let (host, mut guest) = in_memory_pair();
        let handle = std::thread::spawn(move || {
            let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
            dispatcher
                .register(
                    ActionName::new("send_chat_turns").unwrap(),
                    Box::new(AsksModel { calls }),
                )
                .unwrap();
            serve_agent(&mut guest, &dispatcher, OsFamily::Linux).unwrap();
        });
        (HostSession::connect(host, OsFamily::Linux).unwrap(), handle)
    }

    /// Like [`session_with`], but the guest stays connected and reads replies until the host
    /// goes away.
    fn lingering_session_with(replies: Vec<GuestMessage>) -> HostSession<InMemoryHostEnd> {
        let (host, mut guest) = in_memory_pair();
        std::thread::spawn(move || {
            let _ = guest.receive();
            let _ = guest.send(&ack(PROTOCOL_VERSION, OsFamily::Linux).remove(0));
            let _ = guest.receive();
            for reply in replies {
                let _ = guest.send(&reply);
            }
            while let Ok(Some(_)) = guest.receive() {}
        });
        HostSession::connect(host, OsFamily::Linux).unwrap()
    }

    fn model_call(id: u64, call: u64, size: usize) -> GuestMessage {
        GuestMessage::ModelCall {
            request_id: RequestId::new(id),
            call_id: CallId::new(call),
            body: vec![b'p'; size],
        }
    }

    /// Joins the contents of every output of `kind`, in order.
    fn content_of(report: &ActionReport, kind: EvidenceKind) -> String {
        report
            .outputs
            .iter()
            .filter(|output| output.kind() == kind)
            .map(|output| String::from_utf8(output.content().to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn run_action_with_echo_broker_answers_every_model_call() {
        let (mut session, agent) = connected_to_model_agent(3);

        let report = session
            .run_action_with(&request("send_chat_turns"), &mut EchoBroker)
            .unwrap();

        assert_eq!(report.exit, ActionExit::Succeeded);
        assert_eq!(
            content_of(&report, EvidenceKind::Log),
            "prompt-1;prompt-2;prompt-3;"
        );
        assert_eq!(content_of(&report, EvidenceKind::Event), "");
        // A second action numbers its calls from 1 again.
        assert!(
            session
                .run_action_with(&request("send_chat_turns"), &mut EchoBroker)
                .is_ok()
        );
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn run_action_with_model_calls_refuses_them_and_the_action_goes_on() {
        let (mut session, agent) = connected_to_model_agent(2);

        let report = session.run_action(&request("send_chat_turns")).unwrap();

        assert_eq!(report.exit, ActionExit::Succeeded);
        let refusal = format!("the host refused the model call: {NO_BROKER_REASON}");
        assert_eq!(content_of(&report, EvidenceKind::Event), refusal.repeat(2));
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn run_action_with_oversized_answer_sends_an_error_reply_instead() {
        let (mut session, agent) = connected_to_model_agent(1);

        let report = session
            .run_action_with(&request("send_chat_turns"), &mut HugeBroker)
            .unwrap();

        assert_eq!(
            content_of(&report, EvidenceKind::Event),
            format!("the host refused the model call: {ANSWER_TOO_LARGE_REASON}")
        );
        session.shutdown().unwrap();
        agent.join().unwrap();
    }

    #[test]
    fn run_action_with_guest_flooding_model_calls_stops_at_the_rate_limit() {
        let flood = (1..=u64::from(DEFAULT_MAX_MODEL_CALLS_PER_SECOND) + 1)
            .map(|call| model_call(1, call, 1))
            .collect();
        // The clock stands still, so every call falls into the same second.
        let mut session =
            lingering_session_with(flood).with_clock(SteppingClock::new(Duration::ZERO));

        let error = session
            .run_action_with(&request("send_chat_turns"), &mut EchoBroker)
            .unwrap_err();

        assert_eq!(
            error,
            SessionError::ModelCallRate {
                limit: DEFAULT_MAX_MODEL_CALLS_PER_SECOND
            }
        );
    }

    #[test]
    fn run_action_with_guest_exceeding_the_call_count_stops_at_the_count_limit() {
        let calls = (1..=4).map(|call| model_call(1, call, 1)).collect();
        let mut session = lingering_session_with(calls);
        session.set_limits(ActionLimits {
            max_model_calls: 3,
            ..ActionLimits::default()
        });

        let error = session
            .run_action_with(&request("send_chat_turns"), &mut EchoBroker)
            .unwrap_err();

        assert_eq!(error, SessionError::ModelCallLimit { limit: 3 });
    }

    #[test]
    fn run_action_with_oversized_model_call_body_returns_too_large() {
        let mut session = session_with(vec![model_call(1, 1, MAX_MODEL_BODY_BYTES + 1)]);

        let error = session
            .run_action_with(&request("send_chat_turns"), &mut EchoBroker)
            .unwrap_err();

        assert_eq!(
            error,
            SessionError::ModelBodyTooLarge {
                length: MAX_MODEL_BODY_BYTES + 1,
                limit: MAX_MODEL_BODY_BYTES
            }
        );
    }

    #[test]
    fn run_action_with_reused_or_skipped_call_id_returns_call_id_error() {
        let cases = [
            (
                vec![model_call(1, 1, 1), model_call(1, 1, 1)],
                SessionError::DuplicateCallId {
                    call_id: CallId::FIRST,
                },
            ),
            (
                vec![model_call(1, 7, 1)],
                SessionError::UnexpectedCallId {
                    expected: CallId::FIRST,
                    actual: CallId::new(7),
                },
            ),
            (
                vec![model_call(42, 1, 1)],
                SessionError::RequestIdMismatch {
                    expected: RequestId::new(1),
                    actual: RequestId::new(42),
                },
            ),
        ];
        for (replies, expected) in cases {
            let mut session = lingering_session_with(replies);
            let error = session
                .run_action_with(&request("send_chat_turns"), &mut EchoBroker)
                .unwrap_err();
            assert_eq!(error, expected);
        }
    }

    #[test]
    fn run_action_with_slow_broker_past_the_timeout_returns_timed_out() {
        let clock = SteppingClock::new(Duration::ZERO);
        let mut session = session_with(vec![model_call(1, 1, 1)]).with_clock(clock.clone());
        session.set_limits(ActionLimits {
            timeout: Some(Duration::from_millis(100)),
            ..ActionLimits::default()
        });
        let mut broker = SlowBroker(clock, Duration::from_millis(150));

        let error = session
            .run_action_with(&request("send_chat_turns"), &mut broker)
            .unwrap_err();

        assert_eq!(error, SessionError::ActionTimedOut);
    }

    #[test]
    fn run_action_with_messages_arriving_after_the_timeout_returns_timed_out() {
        let started = GuestMessage::ActionStarted {
            request_id: RequestId::new(1),
        };
        let mut session =
            session_with(vec![started]).with_clock(SteppingClock::new(Duration::from_millis(60)));
        session.set_limits(ActionLimits {
            timeout: Some(Duration::from_millis(50)),
            ..ActionLimits::default()
        });

        let error = session.run_action(&request("send_chat_turns")).unwrap_err();

        assert_eq!(error, SessionError::ActionTimedOut);
    }

    /// A broker that first waits for the guest thread to end, so the reply finds no guest.
    struct AfterGuestEnded(std::sync::mpsc::Receiver<()>);

    impl ModelBroker for AfterGuestEnded {
        fn answer(&mut self, _: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
            self.0.recv().unwrap();
            Ok(Vec::new())
        }
    }

    #[test]
    fn run_action_with_guest_gone_before_the_reply_returns_transport_closed() {
        let (host, mut guest) = in_memory_pair();
        let (ended, guest_ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            guest.receive().unwrap();
            guest
                .send(&ack(PROTOCOL_VERSION, OsFamily::Linux).remove(0))
                .unwrap();
            guest.receive().unwrap();
            guest.send(&model_call(1, 1, 1)).unwrap();
            drop(guest);
            ended.send(()).unwrap();
        });
        let mut session = HostSession::connect(host, OsFamily::Linux).unwrap();
        let mut broker = AfterGuestEnded(guest_ended);

        let error = session
            .run_action_with(&request("send_chat_turns"), &mut broker)
            .unwrap_err();

        assert_eq!(error, SessionError::Transport(TransportError::Closed));
    }

    #[test]
    fn run_action_with_guest_that_never_finishes_returns_the_transport_timeout() {
        let (host, mut guest) = in_memory_pair();
        let host = host.with_receive_timeout(Duration::from_millis(50));
        let guest_thread = std::thread::spawn(move || {
            guest.receive().unwrap();
            guest
                .send(&ack(PROTOCOL_VERSION, OsFamily::Linux).remove(0))
                .unwrap();
            guest.receive().unwrap();
            guest.send(&model_call(1, 1, 3)).unwrap();
            let reply = guest.receive().unwrap();
            // Silent from here on: wait until the host goes away.
            let rest = guest.receive();
            (reply, rest)
        });
        let mut session = HostSession::connect(host, OsFamily::Linux).unwrap();

        let error = session
            .run_action_with(&request("send_chat_turns"), &mut EchoBroker)
            .unwrap_err();
        drop(session);

        assert_eq!(error, SessionError::Transport(TransportError::TimedOut));
        let (reply, rest) = guest_thread.join().unwrap();
        assert_eq!(
            reply,
            Some(HostMessage::ModelReply {
                request_id: RequestId::new(1),
                call_id: CallId::FIRST,
                outcome: ModelOutcome::Body(b"ppp".to_vec()),
            })
        );
        assert_eq!(rest, Ok(None));
    }

    #[test]
    fn connect_with_a_version_one_agent_returns_version_mismatch() {
        let host = scripted_guest(vec![ack(1, OsFamily::Linux)]);
        let error = HostSession::connect(host, OsFamily::Linux).unwrap_err();
        assert_eq!(
            error,
            SessionError::VersionMismatch {
                expected: 2,
                actual: 1
            }
        );
        assert!(error.to_string().contains("rebuild the guest images"));
    }
}
