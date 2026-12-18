//! The host's link to the guest agent over hybrid vsock, with retries (ADR-0054 (c)).
//!
//! The guest agent may not be listening yet when the VM has just started or just been restored,
//! so the host retries the `CONNECT` handshake with a short back-off until a deadline. The clock
//! and the sleeper are injectable, so the retry logic is tested without real waiting.
//!
//! Error values carry fixed text only: bytes that came from the guest are untrusted (ADR-0029) and
//! never appear in a message.

use std::{
    os::unix::net::UnixStream,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use luigi_guest_agent::transport::hybrid_vsock::{
    HostVsockTransport, connect_hybrid_vsock, host_vsock_transport,
};

/// The wait before the second attempt. It doubles up to [`MAX_BACKOFF`].
pub const FIRST_BACKOFF: Duration = Duration::from_millis(5);

/// The longest wait between two attempts.
pub const MAX_BACKOFF: Duration = Duration::from_millis(50);

/// The shortest I/O timeout given to one attempt, so a spent deadline never means "no timeout".
pub const MIN_IO_TIMEOUT: Duration = Duration::from_millis(1);

/// A source of time and sleeping.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox::firecracker::agent_link::{Clock, SystemClock};
///
/// SystemClock.sleep(Duration::from_millis(1));
/// let _now = SystemClock.now();
/// ```
pub trait Clock {
    /// The current instant.
    fn now(&self) -> Instant;
    /// Waits for `duration`.
    fn sleep(&self, duration: Duration);
}

/// The real clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: Duration) {
        thread::sleep(duration);
    }
}

/// How one connection attempt ended when it did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptError {
    /// The agent is not ready; try again until the deadline.
    Retry,
    /// Trying again cannot help. The text is fixed and never contains guest bytes.
    Fatal(&'static str),
}

/// Why the agent link could not be made.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::agent_link::AgentLinkError;
///
/// assert!(AgentLinkError::TimedOut.to_string().contains("in time"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgentLinkError {
    /// The deadline passed before the agent answered.
    #[error("the guest agent did not answer in time")]
    TimedOut,
    /// The agent answered, but not as expected.
    #[error("{0}")]
    Failed(&'static str),
}

/// Retries `attempt` with a back-off from 5 ms to 50 ms until `deadline`.
///
/// `attempt` always runs at least once and receives the time left as its I/O timeout (at least
/// 1 ms). It ends the loop by succeeding or by failing for good.
///
/// # Errors
///
/// Returns [`AgentLinkError::TimedOut`] when the deadline passes and [`AgentLinkError::Failed`]
/// for a fatal attempt error.
///
/// # Examples
///
/// ```
/// use std::{os::unix::net::UnixStream, time::{Duration, Instant}};
/// use luigi_sandbox::firecracker::agent_link::{retry_until, SystemClock};
///
/// let deadline = Instant::now() + Duration::from_secs(1);
/// let (left, _right) = UnixStream::pair()?;
/// let mut stream = Some(left);
/// let result = retry_until(&SystemClock, deadline, &mut |_| {
///     stream.take().ok_or(luigi_sandbox::firecracker::agent_link::AttemptError::Retry)
/// });
/// assert!(result.is_ok());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn retry_until(
    clock: &dyn Clock,
    deadline: Instant,
    attempt: &mut dyn FnMut(Duration) -> Result<UnixStream, AttemptError>,
) -> Result<UnixStream, AgentLinkError> {
    let mut backoff = FIRST_BACKOFF;
    loop {
        let io_timeout = deadline
            .saturating_duration_since(clock.now())
            .max(MIN_IO_TIMEOUT);
        match attempt(io_timeout) {
            Ok(stream) => return Ok(stream),
            Err(AttemptError::Fatal(reason)) => return Err(AgentLinkError::Failed(reason)),
            Err(AttemptError::Retry) => {}
        }
        let now = clock.now();
        if now >= deadline {
            return Err(AgentLinkError::TimedOut);
        }
        clock.sleep(backoff.min(deadline.saturating_duration_since(now)));
        backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
    }
}

/// Connects to the agent at `vsock_socket` on `port`, retrying until `deadline`. The protocol
/// hello comes next, in the shared guest session.
///
/// # Errors
///
/// Returns [`AgentLinkError::TimedOut`] when no handshake succeeds before `deadline`.
///
/// # Examples
///
/// ```
/// use std::time::{Duration, Instant};
/// use luigi_sandbox::firecracker::agent_link::connect_agent_transport;
///
/// let deadline = Instant::now() + Duration::from_millis(20);
/// let socket = std::path::Path::new("/definitely/not/here.vsock");
/// assert!(connect_agent_transport(socket, 10_052, deadline).is_err());
/// ```
pub fn connect_agent_transport(
    vsock_socket: &Path,
    port: u32,
    deadline: Instant,
) -> Result<HostVsockTransport, AgentLinkError> {
    let stream = retry_until(&SystemClock, deadline, &mut |io_timeout| {
        connect_hybrid_vsock(vsock_socket, port, io_timeout).map_err(|_| AttemptError::Retry)
    })?;
    Ok(host_vsock_transport(stream))
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, sync::Mutex};

    use luigi_core::ports::os_family::OsFamily;
    use luigi_guest_agent::{
        session::{agent_session::SessionError, host_session::HostSession},
        transport::frame_transport::TransportError,
    };
    use luigi_test_support::fakes::{
        fake_guest_facts::FakeGuestFacts,
        hybrid_vsock_agent::{FakeAgentBehaviour, FakeHybridVsockAgent},
    };

    use super::*;

    /// A clock that only moves when something sleeps.
    fn after(base: Instant, duration: Duration) -> Instant {
        base.checked_add(duration).unwrap()
    }

    struct ManualClock {
        now: Cell<Instant>,
        sleeps: Mutex<Vec<Duration>>,
    }

    impl ManualClock {
        fn new() -> Self {
            Self {
                now: Cell::new(Instant::now()),
                sleeps: Mutex::new(Vec::new()),
            }
        }

        fn recorded(&self) -> Vec<Duration> {
            self.sleeps.lock().unwrap().clone()
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> Instant {
            self.now.get()
        }

        fn sleep(&self, duration: Duration) {
            self.sleeps.lock().unwrap().push(duration);
            self.now.set(after(self.now.get(), duration));
        }
    }

    fn socket_pair_stream() -> UnixStream {
        UnixStream::pair().unwrap().0
    }

    #[test]
    fn retry_until_when_first_attempt_succeeds_never_sleeps() {
        let clock = ManualClock::new();
        let deadline = after(clock.now(), Duration::from_secs(1));

        let result = retry_until(&clock, deadline, &mut |_| Ok(socket_pair_stream()));

        assert!(result.is_ok());
        assert_eq!(clock.recorded().len(), 0);
    }

    #[test]
    fn retry_until_when_attempts_fail_backs_off_from_5_to_50_ms() {
        let clock = ManualClock::new();
        let deadline = after(clock.now(), Duration::from_secs(1));
        let mut remaining_failures: u32 = 7;

        let result = retry_until(&clock, deadline, &mut |_| {
            if remaining_failures == 0 {
                Ok(socket_pair_stream())
            } else {
                remaining_failures = remaining_failures.saturating_sub(1);
                Err(AttemptError::Retry)
            }
        });

        assert!(result.is_ok());
        let expected: Vec<Duration> = [5, 10, 20, 40, 50, 50, 50]
            .into_iter()
            .map(Duration::from_millis)
            .collect();
        assert_eq!(clock.recorded(), expected);
    }

    #[test]
    fn retry_until_when_deadline_passes_returns_timed_out_with_a_capped_last_sleep() {
        let clock = ManualClock::new();
        let deadline = after(clock.now(), Duration::from_millis(12));

        let result = retry_until(&clock, deadline, &mut |_| Err(AttemptError::Retry));

        assert_eq!(result.unwrap_err(), AgentLinkError::TimedOut);
        let expected: Vec<Duration> = [5, 7].into_iter().map(Duration::from_millis).collect();
        assert_eq!(clock.recorded(), expected);
    }

    #[test]
    fn retry_until_when_deadline_already_passed_tries_once_with_the_minimum_timeout() {
        let clock = ManualClock::new();
        let deadline = clock.now();
        let mut seen = Vec::new();

        let result = retry_until(&clock, deadline, &mut |io_timeout| {
            seen.push(io_timeout);
            Err(AttemptError::Retry)
        });

        assert_eq!(result.unwrap_err(), AgentLinkError::TimedOut);
        assert_eq!(seen, vec![MIN_IO_TIMEOUT]);
        assert_eq!(clock.recorded().len(), 0);
    }

    #[test]
    fn retry_until_when_attempt_is_fatal_stops_at_once() {
        let clock = ManualClock::new();
        let deadline = after(clock.now(), Duration::from_secs(1));

        let result = retry_until(&clock, deadline, &mut |_| Err(AttemptError::Fatal("nope")));

        assert_eq!(result.unwrap_err(), AgentLinkError::Failed("nope"));
        assert_eq!(clock.recorded().len(), 0);
    }

    #[test]
    fn system_clock_sleep_waits_and_now_moves_forward() {
        let before = SystemClock.now();
        SystemClock.sleep(Duration::from_millis(2));
        assert!(SystemClock.now() > before);
    }

    fn start_agent(
        behaviour: FakeAgentBehaviour,
        name: &str,
    ) -> (tempfile::TempDir, std::path::PathBuf, FakeHybridVsockAgent) {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join(name);
        let agent = FakeHybridVsockAgent::start(
            &socket,
            10_052,
            behaviour,
            Box::new(
                || FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated()),
            ),
        )
        .unwrap();
        (directory, socket, agent)
    }

    #[test]
    fn connect_agent_transport_when_agent_serves_opens_a_session() {
        let (_directory, socket, _agent) = start_agent(FakeAgentBehaviour::Serve, "v.sock");
        let deadline = after(Instant::now(), Duration::from_secs(5));

        let transport = connect_agent_transport(&socket, 10_052, deadline).unwrap();
        let session = HostSession::connect(transport, OsFamily::Linux).unwrap();

        assert_ne!(session.agent_version(), "");
    }

    #[test]
    fn connect_agent_transport_when_agent_rejects_the_port_times_out() {
        let (_directory, socket, _agent) = start_agent(FakeAgentBehaviour::RejectPort, "v.sock");
        let deadline = after(Instant::now(), Duration::from_millis(150));

        let error = connect_agent_transport(&socket, 10_052, deadline).unwrap_err();

        assert_eq!(error, AgentLinkError::TimedOut);
    }

    #[test]
    fn connect_agent_transport_when_agent_never_answers_the_connect_times_out() {
        let (_directory, socket, _agent) = start_agent(FakeAgentBehaviour::IgnoreConnect, "v.sock");
        let deadline = after(Instant::now(), Duration::from_millis(150));

        let error = connect_agent_transport(&socket, 10_052, deadline).unwrap_err();

        assert_eq!(error, AgentLinkError::TimedOut);
    }

    #[test]
    fn hello_over_a_connected_transport_whose_agent_hangs_times_out() {
        let (_directory, socket, _agent) =
            start_agent(FakeAgentBehaviour::HangAfterConnect, "v.sock");
        let deadline = after(Instant::now(), Duration::from_millis(150));

        let transport = connect_agent_transport(&socket, 10_052, deadline).unwrap();
        let error = HostSession::connect(transport, OsFamily::Linux)
            .err()
            .unwrap();

        assert!(matches!(
            error,
            SessionError::Transport(TransportError::TimedOut)
        ));
    }
}
