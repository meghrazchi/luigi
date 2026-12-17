//! Accept loop: up to a session limit of host sessions at a time (one by default, ADR-0054 (d)),
//! and back to accepting after any session ends.
//!
//! A snapshot restore resets vsock connections, so a session can end abruptly at any moment.
//! The loop therefore never stops because a session failed; only a listener that keeps failing
//! to accept ends it. Each session runs on its own thread; with the default limit of one, the
//! next connection is accepted only after the previous session ended. Only the model guest
//! serves more sessions at once (ADR-0068 (d)).

use std::{
    io,
    sync::{
        Condvar, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    thread,
};

use luigi_core::{ports::os_family::OsFamily, scenarios::actions::ActionAllowlist};

use super::command_line::SessionLimit;
use crate::{
    dispatch::{
        dispatcher::{ActionDispatcher, NamedHandler},
        handler::DispatchError,
    },
    probes::{guest_facts::GuestFacts, isolation_probe::register_isolation_probe},
    protocol::messages::{GuestMessage, HostMessage},
    session::agent_session::serve_agent,
    transport::stream_transport::StreamTransport,
};

/// How many accept errors in a row end the loop.
pub const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 16;

/// Accepts host connections (a vsock listener in the guest).
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::agent_server::AgentListener;
///
/// struct Closed;
/// impl AgentListener for Closed {
///     type Stream = std::io::Cursor<Vec<u8>>;
///     fn accept(&self) -> std::io::Result<Self::Stream> {
///         Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
///     }
/// }
/// assert!(Closed.accept().is_err());
/// ```
pub trait AgentListener {
    /// The byte stream of one accepted connection; it moves to the thread of its session.
    type Stream: io::Read + io::Write + Send;

    /// Blocks until a host connects.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when accepting fails.
    fn accept(&self) -> io::Result<Self::Stream>;
}

/// How many sessions [`serve_connections`] serves before it returns.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::agent_server::ConnectionLimit;
///
/// assert_ne!(ConnectionLimit::Unlimited, ConnectionLimit::AtMost(1));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionLimit {
    /// Serve until the listener fails.
    Unlimited,
    /// Serve this many accepted connections, then return.
    AtMost(u32),
}

/// What [`serve_connections`] did.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::agent_server::ServeSummary;
///
/// let summary = ServeSummary { sessions: 2, failed_sessions: 1 };
/// assert_eq!(summary.sessions, 2);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServeSummary {
    /// How many connections were served, failed ones included.
    pub sessions: u32,
    /// How many of them ended with an error.
    pub failed_sessions: u32,
}

/// Why the accept loop ended.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::agent_server::AgentServerError;
///
/// let error = AgentServerError::Accept { message: "closed".to_owned() };
/// assert_eq!(error.to_string(), "accepting connections failed repeatedly: closed");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgentServerError {
    /// The listener failed too many times in a row.
    #[error("accepting connections failed repeatedly: {message}")]
    Accept {
        /// The last accept error.
        message: String,
    },
}

/// Serves host sessions one at a time on the listener.
///
/// A session that ends, fails or is reset sends the loop back to accepting. After
/// [`MAX_CONSECUTIVE_ACCEPT_ERRORS`] accept errors in a row it gives up.
///
/// # Errors
///
/// Returns [`AgentServerError::Accept`] when the listener keeps failing.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
/// use luigi_guest_agent::runtime::agent_server::{AgentListener, ConnectionLimit, serve_connections};
///
/// struct Empty;
/// impl AgentListener for Empty {
///     type Stream = std::io::Cursor<Vec<u8>>;
///     fn accept(&self) -> std::io::Result<Self::Stream> {
///         Ok(std::io::Cursor::new(Vec::new()))
///     }
/// }
/// let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
/// let summary = serve_connections(&Empty, &dispatcher, ConnectionLimit::AtMost(1))?;
/// assert_eq!(summary.sessions, 1);
/// # Ok::<(), luigi_guest_agent::runtime::agent_server::AgentServerError>(())
/// ```
pub fn serve_connections<L: AgentListener>(
    listener: &L,
    dispatcher: &ActionDispatcher,
    limit: ConnectionLimit,
) -> Result<ServeSummary, AgentServerError> {
    serve_connections_with(listener, dispatcher, limit, SessionLimit::ONE)
}

/// Serves host sessions on the listener, at most `sessions` of them at the same time.
///
/// The loop waits for a free session slot before it accepts. Before it returns, it waits for
/// every session it started.
///
/// # Errors
///
/// Returns [`AgentServerError::Accept`] when the listener keeps failing.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
/// use luigi_guest_agent::runtime::agent_server::{
///     AgentListener, ConnectionLimit, serve_connections_with,
/// };
/// use luigi_guest_agent::runtime::command_line::SessionLimit;
///
/// struct Empty;
/// impl AgentListener for Empty {
///     type Stream = std::io::Cursor<Vec<u8>>;
///     fn accept(&self) -> std::io::Result<Self::Stream> {
///         Ok(std::io::Cursor::new(Vec::new()))
///     }
/// }
/// let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
/// let sessions = SessionLimit::new(4).expect("in range");
/// let summary = serve_connections_with(&Empty, &dispatcher, ConnectionLimit::AtMost(3), sessions)?;
/// assert_eq!(summary.sessions, 3);
/// # Ok::<(), luigi_guest_agent::runtime::agent_server::AgentServerError>(())
/// ```
pub fn serve_connections_with<L: AgentListener>(
    listener: &L,
    dispatcher: &ActionDispatcher,
    limit: ConnectionLimit,
    sessions: SessionLimit,
) -> Result<ServeSummary, AgentServerError> {
    let slots = SessionSlots::new(sessions.get());
    let failed_sessions = AtomicU32::new(0);
    let mut served: u32 = 0;
    let ended = thread::scope(|scope| {
        let mut consecutive_errors: u32 = 0;
        while !limit_reached(limit, served) {
            let slot = slots.acquire();
            let stream = match listener.accept() {
                Ok(stream) => stream,
                Err(error) => {
                    drop(slot);
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    if consecutive_errors >= MAX_CONSECUTIVE_ACCEPT_ERRORS {
                        return Err(AgentServerError::Accept {
                            message: error.to_string(),
                        });
                    }
                    continue;
                }
            };
            consecutive_errors = 0;
            served = served.saturating_add(1);
            let failed_sessions = &failed_sessions;
            scope.spawn(move || {
                let _slot = slot;
                let mut transport = StreamTransport::<_, GuestMessage, HostMessage>::new(stream);
                if serve_agent(&mut transport, dispatcher, OsFamily::Linux).is_err() {
                    failed_sessions.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        Ok(())
    });
    ended.map(|()| ServeSummary {
        sessions: served,
        failed_sessions: failed_sessions.load(Ordering::SeqCst),
    })
}

/// Counts the running sessions and blocks a new one while all slots are taken.
struct SessionSlots {
    most: u32,
    running: Mutex<u32>,
    freed: Condvar,
}

impl SessionSlots {
    const fn new(most: u32) -> Self {
        Self {
            most,
            running: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    /// Waits for a free slot and takes it; the slot is freed when the guard drops, also when
    /// its session thread panics.
    fn acquire(&self) -> SessionSlot<'_> {
        // A poisoned lock still holds a valid count: the guard only adds and subtracts.
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let mut running = self
            .freed
            .wait_while(running, |running| *running >= self.most)
            .unwrap_or_else(PoisonError::into_inner);
        *running = running.saturating_add(1);
        drop(running);
        SessionSlot { slots: self }
    }
}

/// One taken session slot.
struct SessionSlot<'slots> {
    slots: &'slots SessionSlots,
}

impl Drop for SessionSlot<'_> {
    fn drop(&mut self) {
        let mut running = self
            .slots
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *running = running.saturating_sub(1);
        drop(running);
        self.slots.freed.notify_one();
    }
}

const fn limit_reached(limit: ConnectionLimit, sessions: u32) -> bool {
    match limit {
        ConnectionLimit::Unlimited => false,
        ConnectionLimit::AtMost(most) => sessions >= most,
    }
}

/// Builds the dispatcher of the guest: the standard allowlist with only the isolation probe.
///
/// # Errors
///
/// Returns the [`DispatchError`] when the probe action is not on the allowlist.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector;
/// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
/// use luigi_guest_agent::runtime::agent_server::build_guest_dispatcher;
///
/// let facts = SystemGuestFacts::new(Box::new(UnsupportedVsockConnector));
/// let dispatcher = build_guest_dispatcher(Box::new(facts))?;
/// assert_eq!(dispatcher.handler_count(), 1);
/// # Ok::<(), luigi_guest_agent::dispatch::handler::DispatchError>(())
/// ```
pub fn build_guest_dispatcher(
    facts: Box<dyn GuestFacts>,
) -> Result<ActionDispatcher, DispatchError> {
    build_guest_dispatcher_with(facts, Vec::new())
}

/// Builds the dispatcher of the guest with the isolation probe and the platform's extra handlers.
///
/// The allowlist is the standard one. An extra handler may replace an earlier one but never adds
/// an action outside the allowlist.
///
/// # Errors
///
/// Returns [`DispatchError::NotAllowlisted`] when an extra handler's action is not on the
/// allowlist.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::{ActionExit, ActionRequest};
/// use luigi_core::scenarios::actions::ActionName;
/// use luigi_guest_agent::dispatch::handler::{ActionHandler, DispatchError, EvidenceSink};
/// use luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector;
/// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
/// use luigi_guest_agent::runtime::agent_server::build_guest_dispatcher_with;
///
/// struct Succeeds;
/// impl ActionHandler for Succeeds {
///     fn run(&self, _: &ActionRequest, _: &mut dyn EvidenceSink) -> Result<ActionExit, DispatchError> {
///         Ok(ActionExit::Succeeded)
///     }
/// }
///
/// let facts = SystemGuestFacts::new(Box::new(UnsupportedVsockConnector));
/// let extra = vec![(ActionName::new("send_chat_turns")?, Box::new(Succeeds) as _)];
/// let dispatcher = build_guest_dispatcher_with(Box::new(facts), extra)?;
/// assert_eq!(dispatcher.handler_count(), 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn build_guest_dispatcher_with(
    facts: Box<dyn GuestFacts>,
    extra: Vec<NamedHandler>,
) -> Result<ActionDispatcher, DispatchError> {
    let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    // The standard allowlist always accepts the probe action, so only `extra` can be refused.
    register_isolation_probe(&mut dispatcher, facts)
        .and_then(|()| dispatcher.register_all(extra))
        .map(|()| dispatcher)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, VecDeque},
        io::{Cursor, Write},
        net::SocketAddr,
        path::Path,
        sync::{
            Mutex,
            atomic::{AtomicU32, Ordering},
        },
        time::Duration,
    };

    use luigi_core::ports::execution_target::ActionExit;

    use super::*;
    use crate::{
        probes::{
            guest_facts::ConnectOutcome,
            isolation_check::{IsolationCheck, isolation_request},
        },
        session::host_session::HostSession,
    };

    struct FakeFacts;

    impl GuestFacts for FakeFacts {
        fn read_text(&self, _path: &Path, _limit_bytes: usize) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }

        fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
            let directories = BTreeMap::from([("/sys/class/net", vec!["lo".to_owned()])]);
            Ok(directories
                .get(path.to_string_lossy().as_ref())
                .cloned()
                .unwrap_or_default())
        }

        fn tcp_connect(&self, _address: SocketAddr, _timeout: Duration) -> ConnectOutcome {
            ConnectOutcome::Unreachable
        }

        fn vsock_connect(&self, _cid: u32, _port: u32, _timeout: Duration) -> ConnectOutcome {
            ConnectOutcome::Refused
        }

        fn hold(&self, _duration: Duration) {}
    }

    /// Hands out scripted connections (`None` is an accept error); once empty it fails every
    /// accept.
    struct ScriptedListener {
        script: Mutex<VecDeque<Option<Vec<u8>>>>,
        accepts: AtomicU32,
    }

    impl ScriptedListener {
        fn new(script: Vec<Option<Vec<u8>>>) -> Self {
            Self {
                script: Mutex::new(script.into()),
                accepts: AtomicU32::new(0),
            }
        }

        fn accept_calls(&self) -> u32 {
            self.accepts.load(Ordering::SeqCst)
        }
    }

    impl AgentListener for ScriptedListener {
        type Stream = Cursor<Vec<u8>>;

        fn accept(&self) -> io::Result<Self::Stream> {
            self.accepts.fetch_add(1, Ordering::SeqCst);
            let next = self
                .script
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
                .flatten();
            next.map(Cursor::new)
                .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionAborted))
        }
    }

    fn dispatcher() -> ActionDispatcher {
        build_guest_dispatcher(Box::new(FakeFacts)).unwrap()
    }

    #[test]
    fn serve_connections_with_at_most_zero_returns_without_accepting() {
        let listener = ScriptedListener::new(vec![Some(Vec::new())]);

        let summary = serve_connections(&listener, &dispatcher(), ConnectionLimit::AtMost(0));

        assert_eq!(summary, Ok(ServeSummary::default()));
        assert_eq!(listener.accept_calls(), 0);
    }

    #[test]
    fn serve_connections_with_at_most_serves_exactly_that_many_sessions() {
        let listener =
            ScriptedListener::new(vec![Some(Vec::new()), Some(Vec::new()), Some(Vec::new())]);

        let summary = serve_connections(&listener, &dispatcher(), ConnectionLimit::AtMost(2));

        assert_eq!(summary.map(|done| done.sessions), Ok(2));
        assert_eq!(listener.accept_calls(), 2);
    }

    #[test]
    fn serve_connections_when_a_session_fails_counts_it_and_serves_the_next() {
        let listener = ScriptedListener::new(vec![Some(vec![0xff; 16]), Some(Vec::new())]);

        let summary = serve_connections(&listener, &dispatcher(), ConnectionLimit::AtMost(2));

        assert_eq!(
            summary,
            Ok(ServeSummary {
                sessions: 2,
                failed_sessions: 1
            })
        );
    }

    #[test]
    fn serve_connections_when_accept_keeps_failing_returns_the_accept_error_after_the_limit() {
        let listener = ScriptedListener::new(vec![Some(Vec::new())]);

        let result = serve_connections(&listener, &dispatcher(), ConnectionLimit::Unlimited);

        assert!(matches!(result, Err(AgentServerError::Accept { .. })));
        // One served session, then 16 failing accepts in a row.
        assert_eq!(listener.accept_calls(), 1 + MAX_CONSECUTIVE_ACCEPT_ERRORS);
    }

    #[test]
    fn serve_connections_when_accept_errors_are_not_consecutive_keeps_serving() {
        let mut script = Vec::new();
        for _ in 0..2 {
            for _ in 0..(MAX_CONSECUTIVE_ACCEPT_ERRORS - 1) {
                script.push(None);
            }
            script.push(Some(Vec::new()));
        }
        let listener = ScriptedListener::new(script);

        let summary = serve_connections(&listener, &dispatcher(), ConnectionLimit::AtMost(2));

        assert_eq!(summary.map(|done| done.sessions), Ok(2));
    }

    #[test]
    fn build_guest_dispatcher_registers_only_the_isolation_probe() {
        assert_eq!(dispatcher().handler_count(), 1);
    }

    struct Succeeds;

    impl crate::dispatch::handler::ActionHandler for Succeeds {
        fn run(
            &self,
            _: &luigi_core::ports::execution_target::ActionRequest,
            sink: &mut dyn crate::dispatch::handler::EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(luigi_core::results::evidence::EvidenceKind::Log, b"ok");
            Ok(ActionExit::Succeeded)
        }
    }

    struct Discard;

    impl crate::dispatch::handler::EvidenceSink for Discard {
        fn emit(
            &mut self,
            _: luigi_core::results::evidence::EvidenceKind,
            _: &[u8],
        ) -> Result<(), DispatchError> {
            Ok(())
        }
    }

    fn named(action: &str) -> NamedHandler {
        (
            luigi_core::scenarios::actions::ActionName::new(action).unwrap(),
            Box::new(Succeeds),
        )
    }

    #[test]
    fn build_guest_dispatcher_with_extra_handlers_adds_them_to_the_probe() {
        let dispatcher =
            build_guest_dispatcher_with(Box::new(FakeFacts), vec![named("send_chat_turns")])
                .unwrap();

        assert_eq!(dispatcher.handler_count(), 2);
        let request = luigi_core::ports::execution_target::ActionRequest {
            action: luigi_core::scenarios::actions::ActionName::new("send_chat_turns").unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        };
        assert_eq!(
            dispatcher.dispatch(&request, &mut Discard),
            crate::dispatch::dispatcher::DispatchOutcome::Finished(ActionExit::Succeeded)
        );
    }

    #[test]
    fn build_guest_dispatcher_with_a_handler_outside_the_allowlist_fails() {
        let result =
            build_guest_dispatcher_with(Box::new(FakeFacts), vec![named("run_shell_command")]);

        assert!(matches!(result, Err(DispatchError::NotAllowlisted { .. })));
    }

    #[test]
    fn serve_connections_with_several_sessions_serves_each_connection() {
        let listener = ScriptedListener::new(vec![
            Some(Vec::new()),
            Some(vec![0xff; 16]),
            Some(Vec::new()),
        ]);
        let sessions = SessionLimit::new(3).unwrap();

        let summary = serve_connections_with(
            &listener,
            &dispatcher(),
            ConnectionLimit::AtMost(3),
            sessions,
        );

        assert_eq!(
            summary,
            Ok(ServeSummary {
                sessions: 3,
                failed_sessions: 1
            })
        );
    }

    #[cfg(unix)]
    mod over_unix_socket {
        use std::os::unix::net::{UnixListener, UnixStream};

        use super::*;

        struct SocketListener(UnixListener);

        impl AgentListener for SocketListener {
            type Stream = UnixStream;

            fn accept(&self) -> io::Result<Self::Stream> {
                self.0.accept().map(|(stream, _address)| stream)
            }
        }

        #[test]
        fn serve_connections_over_a_socket_runs_a_probe_after_a_reset_session() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("agent.sock");
            let listener = SocketListener(UnixListener::bind(&path).unwrap());
            let server = std::thread::spawn(move || {
                serve_connections(&listener, &dispatcher(), ConnectionLimit::AtMost(2))
            });

            // First connection: garbage, then the peer goes away (a reset).
            let mut broken = UnixStream::connect(&path).unwrap();
            broken.write_all(&[0xff; 8]).unwrap();
            drop(broken);

            // Second connection: a normal session with one probe run.
            let stream = UnixStream::connect(&path).unwrap();
            let transport = StreamTransport::<_, HostMessage, GuestMessage>::new(stream);
            let mut session = HostSession::connect(transport, OsFamily::Linux).unwrap();
            let request = isolation_request(IsolationCheck::NetworkInterfaces, None).unwrap();
            let report = session.run_action(&request).unwrap();
            // Run the other checks too so every fact of the fake guest is exercised.
            for check in IsolationCheck::ALL {
                let hold = (check == IsolationCheck::Hold).then_some(Duration::from_millis(1));
                let request = isolation_request(check, hold).unwrap();
                assert!(session.run_action(&request).is_ok(), "{check:?}");
            }
            session.shutdown().unwrap();

            assert_eq!(report.exit, ActionExit::Succeeded);
            assert_eq!(
                server.join().unwrap(),
                Ok(ServeSummary {
                    sessions: 2,
                    failed_sessions: 1
                })
            );
        }

        fn hello_frame() -> HostMessage {
            HostMessage::Hello {
                protocol_version: crate::protocol::messages::PROTOCOL_VERSION,
                os_family: OsFamily::Linux,
            }
        }

        /// Connects, says hello and returns the client with a short read timeout.
        fn client(path: &Path) -> StreamTransport<UnixStream, HostMessage, GuestMessage> {
            use crate::transport::frame_transport::FrameTransport;

            let stream = UnixStream::connect(path).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let mut transport = StreamTransport::new(stream);
            transport.send(&hello_frame()).unwrap();
            transport
        }

        fn serve_in_background(
            sessions: u32,
        ) -> (
            tempfile::TempDir,
            std::path::PathBuf,
            std::thread::JoinHandle<Result<ServeSummary, AgentServerError>>,
        ) {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("agent.sock");
            let listener = SocketListener(UnixListener::bind(&path).unwrap());
            let limit = SessionLimit::new(sessions).unwrap();
            let server = std::thread::spawn(move || {
                serve_connections_with(&listener, &dispatcher(), ConnectionLimit::AtMost(2), limit)
            });
            (directory, path, server)
        }

        #[test]
        fn serve_connections_with_two_sessions_answers_both_clients_at_once() {
            use crate::transport::frame_transport::{FrameTransport, TransportError};

            let (_directory, path, server) = serve_in_background(2);

            let mut first = client(&path);
            let mut second = client(&path);

            assert!(matches!(
                second.receive(),
                Ok(Some(GuestMessage::HelloAck { .. }))
            ));
            assert!(matches!(
                first.receive(),
                Ok(Some(GuestMessage::HelloAck { .. }))
            ));
            first.send(&HostMessage::Shutdown).unwrap();
            second.send(&HostMessage::Shutdown).unwrap();
            assert!(matches!(
                first.receive(),
                Ok(None) | Err(TransportError::Closed)
            ));
            assert!(matches!(
                second.receive(),
                Ok(None) | Err(TransportError::Closed)
            ));
            assert_eq!(server.join().unwrap().map(|done| done.sessions), Ok(2));
        }

        #[test]
        fn serve_connections_with_one_session_answers_the_second_client_only_after_the_first() {
            use crate::transport::frame_transport::{FrameTransport, TransportError};

            let (_directory, path, server) = serve_in_background(1);

            let mut first = client(&path);
            assert!(matches!(
                first.receive(),
                Ok(Some(GuestMessage::HelloAck { .. }))
            ));
            let mut second = client(&path);
            // The only slot is taken, so the second hello waits.
            assert_eq!(second.receive(), Err(TransportError::TimedOut));
            first.send(&HostMessage::Shutdown).unwrap();
            second
                .stream()
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert!(matches!(
                second.receive(),
                Ok(Some(GuestMessage::HelloAck { .. }))
            ));
            second.send(&HostMessage::Shutdown).unwrap();
            assert_eq!(server.join().unwrap().map(|done| done.sessions), Ok(2));
        }
    }
}
