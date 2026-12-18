//! A guest agent on the other end of a socket pair, for the tests of the session code.

use std::{
    io,
    os::unix::net::UnixStream,
    thread::{self, JoinHandle},
    time::Duration,
};

use luigi_core::{
    ports::{
        execution_target::{ActionExit, ActionRequest},
        os_family::OsFamily,
    },
    results::evidence::EvidenceKind,
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_guest_agent::{
    dispatch::{
        dispatcher::ActionDispatcher,
        handler::{ActionContext, ActionHandler, DispatchError, EvidenceSink, NoModelCalls},
    },
    session::agent_session::{AgentSummary, SessionError, serve_agent},
    transport::{
        hybrid_vsock::{HostVsockTransport, host_vsock_transport},
        stream_transport::StreamTransport,
    },
};

use crate::guest_session::guest_transport::SessionInterrupt;

/// A `send_chat_turns` handler that asks the host's model once and reports the answer.
struct AskingHandler;

impl ActionHandler for AskingHandler {
    fn run(
        &self,
        request: &ActionRequest,
        sink: &mut dyn EvidenceSink,
    ) -> Result<ActionExit, DispatchError> {
        self.run_in_context(request, &mut NoModelCalls::new(sink))
    }

    fn run_in_context(
        &self,
        _request: &ActionRequest,
        context: &mut dyn ActionContext,
    ) -> Result<ActionExit, DispatchError> {
        match context.model_call(b"ping") {
            Ok(answer) => context
                .emit(EvidenceKind::Event, &answer)
                .map(|()| ActionExit::Succeeded),
            Err(_refused) => Ok(ActionExit::Failed { code: 1 }),
        }
    }
}

/// A `send_chat_turns` handler that takes 400 ms.
struct SlowHandler;

impl ActionHandler for SlowHandler {
    fn run(
        &self,
        _request: &ActionRequest,
        _sink: &mut dyn EvidenceSink,
    ) -> Result<ActionExit, DispatchError> {
        thread::sleep(Duration::from_millis(400));
        Ok(ActionExit::Succeeded)
    }
}

/// The `send_chat_turns` request the test handlers serve.
pub(super) fn chat_request() -> ActionRequest {
    ActionRequest {
        action: ActionName::new("send_chat_turns").unwrap(),
        parameters: std::collections::BTreeMap::new(),
        probe: None,
    }
}

/// How the test agent answers `send_chat_turns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AgentKind {
    /// It asks the host's model once.
    Asking,
    /// It takes 400 ms.
    Slow,
}

/// Serves one session on `guest` in a background thread.
pub(super) fn serve(
    guest: UnixStream,
    kind: AgentKind,
) -> JoinHandle<Result<AgentSummary, SessionError>> {
    thread::spawn(move || {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        let handler: Box<dyn ActionHandler> = match kind {
            AgentKind::Asking => Box::new(AskingHandler),
            AgentKind::Slow => Box::new(SlowHandler),
        };
        dispatcher
            .register(ActionName::new("send_chat_turns").unwrap(), handler)
            .unwrap();
        let mut transport = StreamTransport::new(guest);
        serve_agent(&mut transport, &dispatcher, OsFamily::Linux)
    })
}

/// A host transport connected to a test agent.
pub(super) fn agent_pair(
    kind: AgentKind,
) -> (
    HostVsockTransport,
    JoinHandle<Result<AgentSummary, SessionError>>,
) {
    let (host, guest) = UnixStream::pair().unwrap();
    (host_vsock_transport(host), serve(guest, kind))
}

/// An interrupt that cannot be made.
pub(super) fn failing_interrupter() -> io::Result<Box<dyn SessionInterrupt>> {
    Err(io::Error::other("no descriptors"))
}

/// Throws evidence away.
struct Discard;

impl EvidenceSink for Discard {
    fn emit(&mut self, _kind: EvidenceKind, _content: &[u8]) -> Result<(), DispatchError> {
        Ok(())
    }
}

#[test]
fn asking_handler_without_a_model_fails_with_code_one() {
    let mut sink = Discard;

    let exit = AskingHandler.run(&chat_request(), &mut sink).unwrap();

    assert_eq!(exit, ActionExit::Failed { code: 1 });
    assert!(sink.emit(EvidenceKind::Log, b"kept nowhere").is_ok());
}
