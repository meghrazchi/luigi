//! Guest frames are read on short-lived, confined threads (ADR-0068 h, ADR-0076).
//!
//! The bytes a guest sends are untrusted (ADR-0029), and decoding them is the supervisor's
//! widest attack surface. Every step that reads guest frames (the hello, each action and the
//! goodbye) runs on its own [`THREAD_NAME`] thread. On Linux that thread installs a
//! thread-scoped seccomp filter (`seccomp_filter`) before it touches the connection, so a bug in
//! frame handling cannot open files, start processes or threads, make sockets or map executable
//! memory. The rest of the process, and the sudo-started jailer, stay unfiltered.
//!
//! The model broker stays on the calling thread: the guest thread relays each model call to it
//! over a channel and waits for the answer, so a broker can reach the model guest or a model
//! server without widening the filter.
//!
//! When the filter cannot be installed the step fails closed with [`StepError::Failed`], and
//! the backend stops the guest. Other systems have no seccomp: there the thread runs without a
//! filter. Only the macOS tests and the in-memory targets use that path; no guest runs there.

use std::{
    any::Any,
    io,
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, Scope, ScopedJoinHandle},
    time::Instant,
};

use luigi_core::{
    ports::execution_target::{ActionReport, ActionRequest},
    scenarios::actions::ActionName,
};
use luigi_guest_agent::{
    protocol::messages::CallId,
    session::{
        host_session::HostSession,
        model_broker::{BrokerRefusal, ModelBroker, UpcallRequest},
    },
};

use super::{guest_transport::GuestTransport, step_error::StepError};

#[cfg(target_os = "linux")]
pub mod seccomp_filter;

/// The name of every guest-I/O thread (shown in `/proc/<pid>/task/<tid>/comm`).
pub const THREAD_NAME: &str = "luigi-guest-io";

/// The refusal a guest sees when the calling thread no longer answers model calls.
pub const RELAY_GONE: &str = "the host stopped answering model calls for this action";

/// Runs `work` on a fresh guest-I/O thread, confined before `work` starts, and returns its
/// result.
///
/// # Errors
///
/// Returns [`StepError::Failed`] when the thread cannot start, cannot be confined (then `work`
/// never runs) or stops unexpectedly.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::guest_io_thread::on_guest_io_thread;
///
/// let answer = on_guest_io_thread(|| 6 * 7)?;
/// assert_eq!(answer, 42);
/// # Ok::<(), luigi_sandbox::guest_session::step_error::StepError>(())
/// ```
pub fn on_guest_io_thread<R: Send>(work: impl FnOnce() -> R + Send) -> Result<R, StepError> {
    thread::scope(|scope| spawn_confined(scope, work).and_then(join_confined))
}

/// Runs one action of `session` on a confined guest-I/O thread. The guest's model calls are
/// relayed to this thread, where `broker` answers them.
///
/// # Errors
///
/// Returns [`StepError`] when the guest-I/O thread fails (see [`on_guest_io_thread`]) or the
/// session breaks (fixed text, or a timeout).
///
/// # Examples
///
/// ```
/// use std::{os::unix::net::UnixStream, thread};
/// use luigi_core::{ports::{execution_target::ActionExit, os_family::OsFamily}, scenarios::actions::ActionAllowlist};
/// use luigi_guest_agent::{
///     dispatch::dispatcher::ActionDispatcher,
///     probes::isolation_check::{IsolationCheck, isolation_request},
///     session::{agent_session::serve_agent, host_session::HostSession, model_broker::RefusingBroker},
///     transport::{hybrid_vsock::host_vsock_transport, stream_transport::StreamTransport},
/// };
/// use luigi_sandbox::guest_session::guest_io_thread::run_relayed_action;
///
/// let (host, guest) = UnixStream::pair()?;
/// let agent = thread::spawn(move || {
///     let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
///     serve_agent(&mut StreamTransport::new(guest), &dispatcher, OsFamily::Linux)
/// });
/// let mut session = HostSession::connect(host_vsock_transport(host), OsFamily::Linux)?;
/// let request = isolation_request(IsolationCheck::NetworkInterfaces, None)?;
/// let report = run_relayed_action(&mut session, &request, &mut RefusingBroker)?;
/// assert!(matches!(report.exit, ActionExit::Rejected { .. }));
/// session.shutdown()?;
/// agent.join().expect("agent thread")?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_relayed_action<T: GuestTransport>(
    session: &mut HostSession<T>,
    request: &ActionRequest,
    broker: &mut dyn ModelBroker,
) -> Result<ActionReport, StepError> {
    let (calls, incoming) = mpsc::channel::<RelayedCall>();
    let (answers, replies) = mpsc::channel();
    thread::scope(|scope| {
        spawn_confined(scope, move || {
            let mut relay = RelayBroker { calls, replies };
            session.run_action_with(request, &mut relay)
        })
        .and_then(|worker| {
            // The loop ends when the guest-I/O thread drops its relay, that is when it is done.
            for call in incoming {
                let _sent = answers.send(broker.answer(&call.upcall(&request.action)));
            }
            join_confined(worker)
        })
        .and_then(|outcome| outcome.map_err(StepError::from))
    })
}

/// Starts a guest-I/O thread in `scope` that confines itself, then runs `work`.
fn spawn_confined<'scope, R: Send + 'scope>(
    scope: &'scope Scope<'scope, '_>,
    work: impl FnOnce() -> R + Send + 'scope,
) -> Result<ScopedJoinHandle<'scope, Result<R, StepError>>, StepError> {
    thread::Builder::new()
        .name(THREAD_NAME.to_owned())
        .spawn_scoped(scope, move || confine_this_thread().map(|()| work()))
        .map_err(spawn_failed)
}

/// Waits for a guest-I/O thread and returns what it returned.
fn join_confined<R>(worker: ScopedJoinHandle<'_, Result<R, StepError>>) -> Result<R, StepError> {
    worker.join().map_err(thread_stopped).flatten()
}

/// Installs the guest-I/O filter on the calling thread (Linux).
#[cfg(target_os = "linux")]
fn confine_this_thread() -> Result<(), StepError> {
    seccomp_filter::confine_current_thread().map_err(StepError::from)
}

/// Other systems have no seccomp; no guest runs there (see the module notes).
#[cfg(not(target_os = "linux"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Linux version, which can fail"
)]
const fn confine_this_thread() -> Result<(), StepError> {
    Ok(())
}

/// The error for a guest-I/O thread that could not start.
#[expect(
    clippy::needless_pass_by_value,
    reason = "a `map_err` function, so the error comes by value"
)]
fn spawn_failed(error: io::Error) -> StepError {
    StepError::Failed(format!(
        "could not start a guest I/O thread ({error}); the host may be out of threads or memory"
    ))
}

/// The error for a guest-I/O thread that stopped without returning.
fn thread_stopped(_payload: Box<dyn Any + Send>) -> StepError {
    StepError::Failed("the guest I/O thread stopped unexpectedly".to_owned())
}

/// A model call on its way from the guest-I/O thread to the broker.
struct RelayedCall {
    call_id: CallId,
    body: Vec<u8>,
    deadline: Option<Instant>,
}

impl RelayedCall {
    /// The call as the broker sees it, for the action named `action`.
    const fn upcall<'call>(&'call self, action: &'call ActionName) -> UpcallRequest<'call> {
        UpcallRequest {
            action,
            call_id: self.call_id,
            body: self.body.as_slice(),
            deadline: self.deadline,
        }
    }
}

/// The broker of the guest-I/O thread: it hands every call to the calling thread and waits.
struct RelayBroker {
    calls: Sender<RelayedCall>,
    replies: Receiver<Result<Vec<u8>, BrokerRefusal>>,
}

impl ModelBroker for RelayBroker {
    fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
        self.calls
            .send(RelayedCall {
                call_id: call.call_id,
                body: call.body.to_vec(),
                deadline: call.deadline,
            })
            .map_err(relay_gone)?;
        self.replies.recv().map_err(relay_gone)?
    }
}

/// The refusal for a relay whose other end is gone.
fn relay_gone<E>(_error: E) -> BrokerRefusal {
    BrokerRefusal::new(RELAY_GONE)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use luigi_core::ports::{execution_target::ActionExit, os_family::OsFamily};
    use luigi_guest_agent::session::model_broker::RefusingBroker;

    use super::*;
    use crate::guest_session::testing::{AgentKind, agent_pair, chat_request};

    /// Answers every call with its own body, reversed.
    struct Mirror;

    impl ModelBroker for Mirror {
        fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
            Ok(call.body.iter().rev().copied().collect())
        }
    }

    #[test]
    fn on_guest_io_thread_runs_the_work_on_a_named_thread() {
        let name = on_guest_io_thread(|| thread::current().name().map(str::to_owned)).unwrap();

        assert_eq!(name.as_deref(), Some(THREAD_NAME));
    }

    #[test]
    fn run_relayed_action_answers_model_calls_on_the_calling_thread() {
        let (transport, agent) = agent_pair(AgentKind::Asking);
        let mut session = HostSession::connect(transport, OsFamily::Linux).unwrap();

        let report = run_relayed_action(&mut session, &chat_request(), &mut Mirror).unwrap();

        assert_eq!(report.exit, ActionExit::Succeeded);
        assert_eq!(report.outputs[0].content(), b"gnip");
        session.shutdown().unwrap();
        assert_eq!(agent.join().unwrap().unwrap().actions_run, 1);
    }

    #[test]
    fn run_relayed_action_when_the_session_breaks_fails_with_fixed_text() {
        let (transport, agent) = agent_pair(AgentKind::Asking);
        let mut session = HostSession::connect(transport, OsFamily::Linux).unwrap();
        session
            .transport()
            .stream()
            .shutdown(std::net::Shutdown::Both)
            .unwrap();

        let error =
            run_relayed_action(&mut session, &chat_request(), &mut RefusingBroker).unwrap_err();

        assert_eq!(
            error,
            StepError::Failed("the connection to the guest agent failed".to_owned())
        );
        let _ended = agent.join().unwrap();
    }

    #[test]
    fn relay_broker_when_the_calling_thread_is_gone_refuses_with_fixed_text() {
        let action = ActionName::new("send_chat_turns").unwrap();
        let call = UpcallRequest {
            action: &action,
            call_id: CallId::new(1),
            body: b"hello",
            deadline: Instant::now().checked_add(Duration::from_secs(1)),
        };
        let (calls, incoming) = mpsc::channel();
        let (answers, replies) = mpsc::channel::<Result<Vec<u8>, BrokerRefusal>>();
        drop(incoming);
        let mut unsent = RelayBroker { calls, replies };
        assert_eq!(
            unsent.answer(&call).unwrap_err(),
            BrokerRefusal::new(RELAY_GONE)
        );
        drop(answers);

        let (calls, incoming) = mpsc::channel();
        let (answers, replies) = mpsc::channel::<Result<Vec<u8>, BrokerRefusal>>();
        drop(answers);
        let mut unanswered = RelayBroker { calls, replies };
        assert_eq!(
            unanswered.answer(&call).unwrap_err(),
            BrokerRefusal::new(RELAY_GONE)
        );

        let relayed = incoming.recv().unwrap();
        assert_eq!(relayed.upcall(&action), call);
    }

    #[test]
    fn spawn_failed_and_thread_stopped_give_fixed_text_with_a_hint() {
        let spawn = spawn_failed(io::Error::other("no threads"));
        assert_eq!(
            spawn,
            StepError::Failed(
                "could not start a guest I/O thread (no threads); the host may be out of threads \
                 or memory"
                    .to_owned()
            )
        );
        assert_eq!(
            thread_stopped(Box::new("payload")),
            StepError::Failed("the guest I/O thread stopped unexpectedly".to_owned())
        );
    }
}
