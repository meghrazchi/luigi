//! Fake hybrid-vsock Unix socket that speaks the agent protocol.
//!
//! It plays Firecracker's `v.sock` and the guest agent behind it: each connection sends
//! `CONNECT <port>`, and in the serving behaviour the real `serve_agent` loop answers.

use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use luigi_core::{ports::os_family::OsFamily, scenarios::actions::ActionAllowlist};
use luigi_guest_agent::{
    dispatch::dispatcher::ActionDispatcher,
    probes::isolation_probe::register_isolation_probe,
    session::agent_session::serve_agent,
    transport::{
        hybrid_vsock::{CONNECT_REPLY_MAX_BYTES, connect_request},
        stream_transport::StreamTransport,
    },
};

use super::fake_guest_facts::FakeGuestFacts;

/// The reply to a good `CONNECT` line, as Firecracker sends it.
const CONNECT_OK: &[u8] = b"OK 1073741824\n";

/// How long a client may take to send its `CONNECT` line.
const CONNECT_LINE_TIMEOUT: Duration = Duration::from_secs(5);

/// How often a held connection checks the stop flag.
const HOLD_POLL: Duration = Duration::from_millis(10);

/// How the fake answers a connection.
///
/// # Examples
///
/// ```
/// use luigi_test_support::fakes::hybrid_vsock_agent::FakeAgentBehaviour;
///
/// assert_ne!(FakeAgentBehaviour::Serve, FakeAgentBehaviour::RejectPort);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeAgentBehaviour {
    /// Reply `OK` and run the real agent loop, then accept the next connection.
    Serve,
    /// Read the `CONNECT` line and never reply, so the host times out.
    IgnoreConnect,
    /// Close the connection without a reply, as Firecracker does when nothing listens.
    RejectPort,
    /// Reply `OK` and never answer the `Hello`.
    HangAfterConnect,
}

/// Builds the dispatcher of each served session.
type MakeDispatcher = Box<dyn Fn() -> ActionDispatcher + Send + Sync>;

struct Shared {
    stop: AtomicBool,
    sessions: AtomicU32,
    active: Mutex<Option<UnixStream>>,
}

/// A fake Firecracker `v.sock` with a guest agent behind it.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_guest_agent::session::host_session::HostSession;
/// use luigi_guest_agent::transport::hybrid_vsock::{connect_hybrid_vsock, host_vsock_transport};
/// use luigi_test_support::fakes::{
///     fake_guest_facts::FakeGuestFacts,
///     hybrid_vsock_agent::{FakeAgentBehaviour, FakeHybridVsockAgent},
/// };
///
/// let socket = std::env::temp_dir().join(format!("lg{}-hy1.vsock", std::process::id()));
/// let agent = FakeHybridVsockAgent::start(
///     &socket,
///     10_052,
///     FakeAgentBehaviour::Serve,
///     Box::new(|| FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated())),
/// )?;
/// let stream = connect_hybrid_vsock(&socket, 10_052, Duration::from_secs(5))?;
/// let session = HostSession::connect(host_vsock_transport(stream), OsFamily::Linux)?;
/// session.shutdown()?;
/// # let _ = agent.sessions_served();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FakeHybridVsockAgent {
    socket_path: PathBuf,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

impl FakeHybridVsockAgent {
    /// Binds `uds_path` and serves connections for `guest_port` on a background thread.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the socket cannot be bound or the thread cannot start.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::{
    ///     fake_guest_facts::FakeGuestFacts,
    ///     hybrid_vsock_agent::{FakeAgentBehaviour, FakeHybridVsockAgent},
    /// };
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-hy2.vsock", std::process::id()));
    /// let agent = FakeHybridVsockAgent::start(
    ///     &socket,
    ///     10_052,
    ///     FakeAgentBehaviour::RejectPort,
    ///     Box::new(|| FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated())),
    /// )?;
    /// assert_eq!(agent.sessions_served(), 0);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn start(
        uds_path: &Path,
        guest_port: u32,
        behaviour: FakeAgentBehaviour,
        make_dispatcher: Box<dyn Fn() -> ActionDispatcher + Send + Sync>,
    ) -> std::io::Result<Self> {
        let listener = UnixListener::bind(uds_path)?;
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            sessions: AtomicU32::new(0),
            active: Mutex::new(None),
        });
        let worker_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("fake-hybrid-vsock-agent".to_owned())
            .spawn(move || {
                serve(
                    &listener,
                    &worker_shared,
                    guest_port,
                    behaviour,
                    &make_dispatcher,
                );
            })
            .map(|worker| Self {
                socket_path: uds_path.to_path_buf(),
                shared,
                worker: Some(worker),
            })
    }

    /// How many sessions started (a good `CONNECT` was answered with `OK` in the serving
    /// behaviour) so far.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::{
    ///     fake_guest_facts::FakeGuestFacts,
    ///     hybrid_vsock_agent::{FakeAgentBehaviour, FakeHybridVsockAgent},
    /// };
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-hy3.vsock", std::process::id()));
    /// let agent = FakeHybridVsockAgent::start(
    ///     &socket,
    ///     1,
    ///     FakeAgentBehaviour::Serve,
    ///     Box::new(|| FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated())),
    /// )?;
    /// assert_eq!(agent.sessions_served(), 0);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn sessions_served(&self) -> u32 {
        self.shared.sessions.load(Ordering::SeqCst)
    }

    /// A dispatcher with the isolation probe registered over `facts`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::{
    ///     fake_guest_facts::FakeGuestFacts, hybrid_vsock_agent::FakeHybridVsockAgent,
    /// };
    ///
    /// let dispatcher = FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated());
    /// assert_eq!(dispatcher.handler_count(), 1);
    /// ```
    #[must_use]
    pub fn standard_probe_dispatcher(facts: FakeGuestFacts) -> ActionDispatcher {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        // The probe is on the standard allowlist; a test asserts the handler count.
        let _registered = register_isolation_probe(&mut dispatcher, Box::new(facts));
        dispatcher
    }
}

impl Drop for FakeHybridVsockAgent {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        let active = self
            .shared
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(stream) = active {
            // Unblocks a session that waits for the host.
            let _shut = stream.shutdown(std::net::Shutdown::Both);
        }
        // Unblocks `accept`; the connection carries nothing.
        let _unblock = UnixStream::connect(&self.socket_path);
        let _joined = self.worker.take().map(JoinHandle::join);
        let _removed = std::fs::remove_file(&self.socket_path);
    }
}

fn serve(
    listener: &UnixListener,
    shared: &Shared,
    guest_port: u32,
    behaviour: FakeAgentBehaviour,
    make_dispatcher: &MakeDispatcher,
) {
    let expected = connect_request(guest_port);
    for mut stream in listener.incoming().flatten() {
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        if stream.set_read_timeout(Some(CONNECT_LINE_TIMEOUT)).is_err()
            || read_connect_line(&mut stream) != expected.as_bytes()
        {
            continue;
        }
        match behaviour {
            FakeAgentBehaviour::Serve => serve_session(stream, shared, make_dispatcher),
            FakeAgentBehaviour::IgnoreConnect => hold_until_stopped(stream, shared),
            FakeAgentBehaviour::RejectPort => {}
            FakeAgentBehaviour::HangAfterConnect => {
                // A failed write means the client left; holding is still harmless.
                let _replied = stream.write_all(CONNECT_OK);
                hold_until_stopped(stream, shared);
            }
        }
    }
}

/// Reads up to the newline, at most [`CONNECT_REPLY_MAX_BYTES`] bytes; a closed or stalled
/// connection ends the line early.
fn read_connect_line(stream: &mut UnixStream) -> Vec<u8> {
    let mut line = Vec::with_capacity(CONNECT_REPLY_MAX_BYTES);
    let mut byte = [0_u8; 1];
    while line.len() < CONNECT_REPLY_MAX_BYTES {
        if !matches!(stream.read(&mut byte), Ok(1)) {
            break;
        }
        line.extend_from_slice(&byte);
        if byte == *b"\n" {
            break;
        }
    }
    line
}

/// Keeps the connection open until the fake is dropped.
fn hold_until_stopped(stream: UnixStream, shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        std::thread::sleep(HOLD_POLL);
    }
    drop(stream);
}

fn serve_session(mut stream: UnixStream, shared: &Shared, make_dispatcher: &MakeDispatcher) {
    // Failures below mean the host left; the agent loop then ends on its first read.
    let _replied = stream.write_all(CONNECT_OK);
    let _blocking = stream.set_read_timeout(None);
    *shared.active.lock().unwrap_or_else(PoisonError::into_inner) = stream.try_clone().ok();
    shared.sessions.fetch_add(1, Ordering::SeqCst);
    let dispatcher = make_dispatcher();
    let mut transport: StreamTransport<
        UnixStream,
        luigi_guest_agent::protocol::messages::GuestMessage,
        luigi_guest_agent::protocol::messages::HostMessage,
    > = StreamTransport::new(stream);
    let _summary = serve_agent(&mut transport, &dispatcher, OsFamily::Linux);
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::execution_target::ActionExit;
    use luigi_guest_agent::{
        probes::isolation_check::{IsolationCheck, isolation_request},
        session::host_session::HostSession,
        transport::hybrid_vsock::{HybridVsockError, connect_hybrid_vsock, host_vsock_transport},
    };

    use super::*;

    const PORT: u32 = 10_052;
    const WRONG_PORT: u32 = 10_053;
    const TIMEOUT: Duration = Duration::from_millis(400);

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// A unique socket path that is removed with the guard.
    struct SocketGuard(PathBuf);

    impl SocketGuard {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "lg{}-{}.vsock",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            )))
        }
    }

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            let _removed = std::fs::remove_file(&self.0);
        }
    }

    fn isolated_dispatcher() -> ActionDispatcher {
        FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated())
    }

    fn start(
        guard: &SocketGuard,
        behaviour: FakeAgentBehaviour,
        facts: &FakeGuestFacts,
    ) -> FakeHybridVsockAgent {
        let facts = facts.clone();
        FakeHybridVsockAgent::start(
            &guard.0,
            PORT,
            behaviour,
            Box::new(move || FakeHybridVsockAgent::standard_probe_dispatcher(facts.clone())),
        )
        .unwrap()
    }

    fn open_session(
        path: &Path,
    ) -> HostSession<luigi_guest_agent::transport::hybrid_vsock::HostVsockTransport> {
        let stream = connect_hybrid_vsock(path, PORT, Duration::from_secs(5)).unwrap();
        HostSession::connect(host_vsock_transport(stream), OsFamily::Linux).unwrap()
    }

    #[test]
    fn serve_runs_a_probe_through_the_real_host_session() {
        let guard = SocketGuard::new();
        let agent = start(
            &guard,
            FakeAgentBehaviour::Serve,
            &FakeGuestFacts::isolated(),
        );

        let mut session = open_session(&guard.0);
        let request = isolation_request(IsolationCheck::EgressTcp, None).unwrap();
        let report = session.run_action(&request).unwrap();
        session.shutdown().unwrap();

        assert_eq!(report.exit, ActionExit::Succeeded);
        assert_eq!(agent.sessions_served(), 1);
    }

    #[test]
    fn serve_with_a_breached_guest_reports_a_failed_probe() {
        let guard = SocketGuard::new();
        let facts = FakeGuestFacts::with_breach(IsolationCheck::EgressTcp);
        let _agent = start(&guard, FakeAgentBehaviour::Serve, &facts);

        let mut session = open_session(&guard.0);
        let request = isolation_request(IsolationCheck::EgressTcp, None).unwrap();
        let report = session.run_action(&request).unwrap();

        assert_eq!(report.exit, ActionExit::Failed { code: 1 });
    }

    #[test]
    fn serve_accepts_a_second_session_after_the_first_ends() {
        let guard = SocketGuard::new();
        let facts = FakeGuestFacts::isolated();
        let agent = start(&guard, FakeAgentBehaviour::Serve, &facts);

        open_session(&guard.0).shutdown().unwrap();
        let mut second = open_session(&guard.0);
        let hold = isolation_request(IsolationCheck::Hold, Some(Duration::from_millis(3)));
        second.run_action(&hold.unwrap()).unwrap();
        second.shutdown().unwrap();

        assert_eq!(agent.sessions_served(), 2);
        assert_eq!(facts.holds(), [Duration::from_millis(3)]);
    }

    #[test]
    fn serve_with_wrong_port_closes_the_connection() {
        let guard = SocketGuard::new();
        let agent = start(
            &guard,
            FakeAgentBehaviour::Serve,
            &FakeGuestFacts::isolated(),
        );

        let result = connect_hybrid_vsock(&guard.0, WRONG_PORT, TIMEOUT);

        assert!(matches!(result, Err(HybridVsockError::Handshake { .. })));
        assert_eq!(agent.sessions_served(), 0);
    }

    #[test]
    fn serve_with_an_overlong_connect_line_closes_the_connection() {
        let guard = SocketGuard::new();
        let agent = start(
            &guard,
            FakeAgentBehaviour::Serve,
            &FakeGuestFacts::isolated(),
        );
        let mut stream = UnixStream::connect(&guard.0).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        stream.write_all(&[b'X'; 40]).unwrap();
        let mut reply = Vec::new();
        // Unread bytes make Linux reset the connection; either way no reply arrives.
        let _closed = stream.read_to_end(&mut reply);

        assert_eq!(reply, Vec::<u8>::new());
        assert_eq!(agent.sessions_served(), 0);
    }

    #[test]
    fn serve_with_a_connect_line_cut_short_closes_the_connection() {
        let guard = SocketGuard::new();
        let agent = start(
            &guard,
            FakeAgentBehaviour::Serve,
            &FakeGuestFacts::isolated(),
        );
        let mut stream = UnixStream::connect(&guard.0).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        stream.write_all(b"CONN").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        let read = stream.read_to_end(&mut reply).unwrap();

        assert_eq!(read, 0);
        assert_eq!(agent.sessions_served(), 0);
    }

    #[test]
    fn reject_port_closes_without_a_reply() {
        let guard = SocketGuard::new();
        let _agent = start(
            &guard,
            FakeAgentBehaviour::RejectPort,
            &FakeGuestFacts::isolated(),
        );

        let result = connect_hybrid_vsock(&guard.0, PORT, TIMEOUT);

        assert!(matches!(result, Err(HybridVsockError::Handshake { .. })));
    }

    #[test]
    fn ignore_connect_never_replies_so_the_host_times_out() {
        let guard = SocketGuard::new();
        let agent = start(
            &guard,
            FakeAgentBehaviour::IgnoreConnect,
            &FakeGuestFacts::isolated(),
        );

        let result = connect_hybrid_vsock(&guard.0, PORT, Duration::from_millis(100));

        assert_eq!(result.unwrap_err(), HybridVsockError::TimedOut);
        drop(agent);
    }

    #[test]
    fn hang_after_connect_replies_ok_but_never_answers_hello() {
        let guard = SocketGuard::new();
        let _agent = start(
            &guard,
            FakeAgentBehaviour::HangAfterConnect,
            &FakeGuestFacts::isolated(),
        );

        let stream = connect_hybrid_vsock(&guard.0, PORT, Duration::from_millis(100)).unwrap();
        let result = HostSession::connect(host_vsock_transport(stream), OsFamily::Linux);

        assert!(result.is_err());
    }

    #[test]
    fn start_when_socket_path_is_unusable_returns_an_error() {
        let result = FakeHybridVsockAgent::start(
            Path::new("/nonexistent-directory/v.sock"),
            PORT,
            FakeAgentBehaviour::Serve,
            Box::new(isolated_dispatcher),
        );

        assert!(result.is_err());
    }

    #[test]
    fn standard_probe_dispatcher_registers_the_isolation_probe() {
        let dispatcher = isolated_dispatcher();

        assert_eq!(dispatcher.handler_count(), 1);
    }

    #[test]
    fn drop_while_a_session_waits_for_the_host_stops_the_thread_and_removes_the_socket() {
        let guard = SocketGuard::new();
        let agent = start(
            &guard,
            FakeAgentBehaviour::Serve,
            &FakeGuestFacts::isolated(),
        );
        let session = open_session(&guard.0);

        drop(agent);

        assert!(!guard.0.exists());
        drop(session);
    }

    #[test]
    fn drop_with_nothing_connected_removes_the_socket() {
        let guard = SocketGuard::new();
        let agent = start(
            &guard,
            FakeAgentBehaviour::Serve,
            &FakeGuestFacts::isolated(),
        );

        drop(agent);

        assert!(!guard.0.exists());
    }
}
