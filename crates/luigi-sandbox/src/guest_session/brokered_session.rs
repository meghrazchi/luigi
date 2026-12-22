//! An open agent session with its model broker and the hard action limit (ADR-0068 d, f).
//!
//! Every action runs through [`luigi_guest_agent::session::host_session::HostSession::run_action_with`]
//! with the guest's broker, inside a watchdog that cuts the connection off when the action's
//! budget is spent, so a guest that drips bytes cannot hold the host. The broker also sees the
//! action's deadline. The hello, every action and the goodbye read guest frames on a confined
//! [`guest_io_thread`](super::guest_io_thread) thread (ADR-0076); the broker answers on the
//! calling thread. Nothing here depends on the backend.

use std::time::Duration;

use luigi_core::ports::{
    execution_target::{ActionReport, ActionRequest},
    os_family::OsFamily,
};
use luigi_guest_agent::session::{
    host_session::HostSession, model_broker::ModelBroker, upcall_gate::ActionLimits,
};

use super::{
    action_watchdog::ActionWatchdog,
    guest_io_thread::{on_guest_io_thread, run_relayed_action},
    guest_transport::GuestTransport,
    step_error::StepError,
};

/// A connected agent session that answers model calls through its broker.
///
/// # Examples
///
/// ```
/// use std::{os::unix::net::UnixStream, thread, time::Duration};
/// use luigi_core::{ports::{execution_target::ActionExit, os_family::OsFamily}, scenarios::actions::ActionAllowlist};
/// use luigi_guest_agent::{
///     dispatch::dispatcher::ActionDispatcher,
///     probes::isolation_check::{IsolationCheck, isolation_request},
///     session::{agent_session::serve_agent, model_broker::RefusingBroker},
///     transport::{hybrid_vsock::host_vsock_transport, stream_transport::StreamTransport},
/// };
/// use luigi_sandbox::guest_session::brokered_session::BrokeredSession;
///
/// let (host, guest) = UnixStream::pair()?;
/// let agent = thread::spawn(move || {
///     let mut transport = StreamTransport::new(guest);
///     let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
///     serve_agent(&mut transport, &dispatcher, OsFamily::Linux)
/// });
/// let mut session = BrokeredSession::open(host_vsock_transport(host), OsFamily::Linux, Box::new(RefusingBroker))?;
/// let request = isolation_request(IsolationCheck::NetworkInterfaces, None)?;
/// let report = session.run_action(&request, Duration::from_secs(5))?;
/// assert!(matches!(report.exit, ActionExit::Rejected { .. }));
/// session.end();
/// agent.join().expect("agent thread")?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct BrokeredSession<T> {
    session: HostSession<T>,
    broker: Box<dyn ModelBroker + Send>,
}

impl<T: GuestTransport> BrokeredSession<T> {
    /// Says hello over `transport` and keeps `broker` for the session's model calls.
    ///
    /// # Errors
    ///
    /// Returns [`StepError`] with fixed text when the hello fails or the guest-I/O thread cannot
    /// be confined, or a timeout.
    ///
    /// # Examples
    ///
    /// See [`BrokeredSession`].
    pub fn open(
        transport: T,
        os_family: OsFamily,
        broker: Box<dyn ModelBroker + Send>,
    ) -> Result<Self, StepError> {
        let session = on_guest_io_thread(move || HostSession::connect(transport, os_family))
            .and_then(|connected| connected.map_err(StepError::from))?;
        Ok(Self { session, broker })
    }

    /// Runs one action within `budget`. A zero budget times out at once.
    ///
    /// # Errors
    ///
    /// Returns [`StepError::TimedOut`] when the budget is spent (the connection is then cut off,
    /// and the backend must stop the guest), and [`StepError::Failed`] with fixed text when the
    /// session breaks, the watchdog cannot be armed or the guest-I/O thread cannot be confined.
    ///
    /// # Examples
    ///
    /// See [`BrokeredSession`].
    pub fn run_action(
        &mut self,
        request: &ActionRequest,
        budget: Duration,
    ) -> Result<ActionReport, StepError> {
        if budget.is_zero() {
            return Err(StepError::TimedOut);
        }
        self.session.set_limits(ActionLimits {
            timeout: Some(budget),
            ..ActionLimits::default()
        });
        let transport = self.session.transport();
        transport.limit_io(budget);
        // The watchdog is the hard limit for the whole action: socket timeouts only limit a
        // single read, so a guest that drips bytes could otherwise run past the budget.
        ActionWatchdog::arm(transport.interrupter(), budget).and_then(|watchdog| {
            let outcome = run_relayed_action(&mut self.session, request, self.broker.as_mut());
            if watchdog.disarm() {
                Err(StepError::TimedOut)
            } else {
                outcome
            }
        })
    }

    /// Ends the session politely, so the agent goes back to accepting connections. Best effort.
    ///
    /// # Examples
    ///
    /// See [`BrokeredSession`].
    pub fn end(self) {
        let session = self.session;
        let _ended = on_guest_io_thread(move || session.shutdown());
    }
}

#[cfg(test)]
mod tests {
    use std::{io, time::Duration};

    use luigi_core::{ports::execution_target::ActionExit, results::evidence::EvidenceKind};
    use luigi_guest_agent::{
        protocol::messages::{GuestMessage, HostMessage},
        session::model_broker::{BrokerRefusal, RefusingBroker, UpcallRequest},
        transport::frame_transport::{FrameTransport, TransportError},
    };

    use super::*;
    use crate::guest_session::{
        guest_transport::SessionInterrupt,
        testing::{AgentKind, agent_pair, chat_request, failing_interrupter},
    };

    /// Answers every call with "pong" and records whether it saw a deadline.
    struct Pong {
        saw_deadline: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl ModelBroker for Pong {
        fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
            self.saw_deadline
                .store(call.deadline.is_some(), std::sync::atomic::Ordering::SeqCst);
            Ok(b"pong".to_vec())
        }
    }

    #[test]
    fn run_action_with_a_broker_answers_the_guest_model_call() {
        let (transport, agent) = agent_pair(AgentKind::Asking);
        let saw_deadline = std::sync::Arc::default();
        let broker = Pong {
            saw_deadline: std::sync::Arc::clone(&saw_deadline),
        };
        let mut session =
            BrokeredSession::open(transport, OsFamily::Linux, Box::new(broker)).unwrap();

        let report = session
            .run_action(&chat_request(), Duration::from_secs(5))
            .unwrap();

        assert_eq!(report.exit, ActionExit::Succeeded);
        assert_eq!(report.outputs[0].kind(), EvidenceKind::Event);
        assert_eq!(report.outputs[0].content(), b"pong");
        assert!(saw_deadline.load(std::sync::atomic::Ordering::SeqCst));
        session.end();
        assert_eq!(agent.join().unwrap().unwrap().actions_run, 1);
    }

    #[test]
    fn run_action_with_the_refusing_broker_lets_the_guest_see_the_refusal() {
        let (transport, agent) = agent_pair(AgentKind::Asking);
        let mut session =
            BrokeredSession::open(transport, OsFamily::Linux, Box::new(RefusingBroker)).unwrap();

        let report = session
            .run_action(&chat_request(), Duration::from_secs(5))
            .unwrap();

        assert_eq!(report.exit, ActionExit::Failed { code: 1 });
        session.end();
        agent.join().unwrap().unwrap();
    }

    #[test]
    fn run_action_when_the_connect_left_a_short_read_timeout_waits_for_the_whole_budget() {
        // Arrange: the connect to a guest leaves its handshake timeout on the stream (about
        // 30 s for the model guest). A reply that took longer broke the session in the middle
        // of a healthy action, and the call was refused (MVP gate run 50442916209).
        let (transport, agent) = agent_pair(AgentKind::Slow);
        transport
            .stream()
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut session =
            BrokeredSession::open(transport, OsFamily::Linux, Box::new(RefusingBroker)).unwrap();

        // Act: the agent takes 400 ms, far past the connect's read timeout.
        let report = session
            .run_action(&chat_request(), Duration::from_secs(5))
            .unwrap();

        // Assert
        assert_eq!(report.exit, ActionExit::Succeeded);
        session.end();
        assert_eq!(agent.join().unwrap().unwrap().actions_run, 1);
    }

    #[test]
    fn run_action_with_a_zero_budget_times_out_before_sending() {
        let (transport, agent) = agent_pair(AgentKind::Asking);
        let mut session =
            BrokeredSession::open(transport, OsFamily::Linux, Box::new(RefusingBroker)).unwrap();

        let error = session
            .run_action(&chat_request(), Duration::ZERO)
            .unwrap_err();

        assert_eq!(error, StepError::TimedOut);
        session.end();
        assert_eq!(agent.join().unwrap().unwrap().actions_run, 0);
    }

    #[test]
    fn run_action_that_outlives_its_budget_is_cut_off_and_times_out() {
        let (transport, agent) = agent_pair(AgentKind::Slow);
        let mut session =
            BrokeredSession::open(transport, OsFamily::Linux, Box::new(RefusingBroker)).unwrap();

        let error = session
            .run_action(&chat_request(), Duration::from_millis(100))
            .unwrap_err();

        assert_eq!(error, StepError::TimedOut);
        drop(session);
        let _ended = agent.join().unwrap();
    }

    #[test]
    fn run_action_when_the_agent_is_gone_fails_with_fixed_text() {
        let (transport, agent) = agent_pair(AgentKind::Asking);
        let mut session =
            BrokeredSession::open(transport, OsFamily::Linux, Box::new(RefusingBroker)).unwrap();
        session
            .session
            .transport()
            .interrupter()
            .unwrap()
            .interrupt();

        let error = session
            .run_action(&chat_request(), Duration::from_secs(5))
            .unwrap_err();

        assert_eq!(
            error,
            StepError::Failed("the connection to the guest agent failed".to_owned())
        );
        let _ended = agent.join().unwrap();
    }

    /// A transport whose interrupt cannot be made.
    struct NoInterrupt;

    impl FrameTransport<HostMessage, GuestMessage> for NoInterrupt {
        fn send(&mut self, _message: &HostMessage) -> Result<(), TransportError> {
            Ok(())
        }

        fn receive(&mut self) -> Result<Option<GuestMessage>, TransportError> {
            Ok(Some(GuestMessage::HelloAck {
                protocol_version: luigi_guest_agent::protocol::messages::PROTOCOL_VERSION,
                os_family: OsFamily::Linux,
                agent_version: "test".to_owned(),
            }))
        }
    }

    impl GuestTransport for NoInterrupt {
        fn interrupter(&self) -> io::Result<Box<dyn SessionInterrupt>> {
            failing_interrupter()
        }

        fn limit_io(&self, _budget: Duration) {}
    }

    #[test]
    fn run_action_when_the_watchdog_cannot_be_armed_never_runs_the_action() {
        let mut session =
            BrokeredSession::open(NoInterrupt, OsFamily::Linux, Box::new(RefusingBroker)).unwrap();

        let error = session
            .run_action(&chat_request(), Duration::from_secs(5))
            .unwrap_err();

        assert_eq!(
            error,
            StepError::Failed("could not arm the action time limit: no descriptors".to_owned())
        );
        session.end();
    }

    #[test]
    fn open_when_the_agent_closes_at_once_fails_with_fixed_text() {
        let (host, guest) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(guest);

        let error = BrokeredSession::open(
            luigi_guest_agent::transport::hybrid_vsock::host_vsock_transport(host),
            OsFamily::Linux,
            Box::new(RefusingBroker),
        )
        .err()
        .unwrap();

        assert!(matches!(error, StepError::Failed(_)));
    }
}
