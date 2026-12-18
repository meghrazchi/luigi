//! Tests of the model guest pool and the local-model brokers over an in-process fake backend.

use std::{
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use luigi_core::{
    ports::execution_target::{CapturedOutput, TargetSpec},
    primitives::ids::{TargetId, TargetInstanceId},
    scenarios::actions::ActionName,
};
use luigi_guest_agent::{
    protocol::messages::{CallId, MAX_MODEL_BODY_BYTES},
    session::model_broker::{NO_BROKER_REASON, UpcallRequest},
    transport::hybrid_vsock::{HostVsockTransport, host_vsock_transport},
};

use super::*;
use crate::guest_session::testing::{ModelAnswer, serve_model};

/// What the fake model machine does.
#[derive(Clone, Copy, Debug)]
struct Plan {
    answer: ModelAnswer,
    /// How many transports open before every further open fails.
    opens_before_failing: usize,
    boot_fails: bool,
    prepare_fails: bool,
    budget: Duration,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            answer: ModelAnswer::Echo,
            opens_before_failing: usize::MAX,
            boot_fails: false,
            prepare_fails: false,
            budget: Duration::from_secs(5),
        }
    }
}

type Log = Arc<Mutex<Vec<String>>>;

struct FakeBackend {
    plan: Plan,
    log: Log,
}

struct FakeMachine {
    plan: Plan,
    log: Log,
    opened: usize,
}

impl FakeMachine {
    fn note(&self, call: &str) {
        self.log.lock().unwrap().push(call.to_owned());
    }
}

impl GuestMachine for FakeMachine {
    type Transport = HostVsockTransport;

    fn boot(&mut self) -> Result<(), StepError> {
        self.note("boot");
        if self.plan.boot_fails {
            Err(StepError::Failed("the VMM did not start".to_owned()))
        } else {
            Ok(())
        }
    }

    fn connect_timeout(&self) -> Duration {
        Duration::from_secs(1)
    }

    fn open_transport(&mut self, deadline: Instant) -> Result<Self::Transport, StepError> {
        self.note("open");
        assert!(deadline > Instant::now());
        if self.opened >= self.plan.opens_before_failing {
            return Err(StepError::TimedOut);
        }
        self.opened = self.opened.saturating_add(1);
        let (host, guest) = UnixStream::pair().unwrap();
        let _agent = serve_model(guest, self.plan.answer);
        Ok(host_vsock_transport(host))
    }

    fn record_start(&mut self, _elapsed: Duration) {}

    fn action_budget(&self) -> Duration {
        self.plan.budget
    }

    fn halt(&mut self) {}

    fn outputs(&self) -> Vec<CapturedOutput> {
        Vec::new()
    }

    fn keep_failure_evidence(&self) {
        self.note("keep");
    }

    fn teardown(&mut self) -> Result<(), StepError> {
        self.note("teardown");
        Ok(())
    }
}

impl GuestBackend for FakeBackend {
    type Machine = FakeMachine;

    fn supported_os_families(&self) -> &[OsFamily] {
        &[OsFamily::Linux]
    }

    fn prepare(
        &self,
        _instance_id: TargetInstanceId,
        spec: &TargetSpec,
    ) -> Result<FakeMachine, StepError> {
        self.log.lock().unwrap().push(format!(
            "prepare {} {}",
            spec.target_id, spec.sandbox_profile
        ));
        if self.plan.prepare_fails {
            return Err(StepError::Failed("no model image".to_owned()));
        }
        Ok(FakeMachine {
            plan: self.plan,
            log: Arc::clone(&self.log),
            opened: 0,
        })
    }
}

fn instance() -> TargetInstanceId {
    TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 1))
}

fn start(plan: Plan, sessions: u8) -> (Result<ModelGuest<FakeMachine>, ModelGuestError>, Log) {
    let log = Log::default();
    let backend = FakeBackend {
        plan,
        log: Arc::clone(&log),
    };
    (ModelGuest::start(&backend, instance(), sessions), log)
}

fn brokers(plan: Plan, sessions: u8) -> (LocalModelBrokers<FakeMachine>, Log) {
    let (guest, log) = start(plan, sessions);
    (LocalModelBrokers::new(guest.unwrap()), log)
}

fn local() -> TargetId {
    TargetId::new("fixture-chatbot.local").unwrap()
}

fn ask(
    broker: &mut dyn ModelBroker,
    body: &[u8],
    deadline: Option<Instant>,
) -> Result<Vec<u8>, BrokerRefusal> {
    let action = ActionName::new("send_chat_turns").unwrap();
    broker.answer(&UpcallRequest {
        action: &action,
        call_id: CallId::FIRST,
        body,
        deadline,
    })
}

fn soon() -> Option<Instant> {
    Instant::now().checked_add(Duration::from_secs(5))
}

fn entries(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

#[test]
fn start_boots_the_model_server_target_and_opens_every_session() {
    let (guest, log) = start(Plan::default(), 3);

    let guest = guest.unwrap();

    assert_eq!(guest.sessions(), 3);
    assert_eq!(
        entries(&log),
        [
            "prepare model-server model-server",
            "boot",
            "open",
            "open",
            "open"
        ]
    );
    drop(guest);
    assert_eq!(entries(&log).last().map(String::as_str), Some("teardown"));
}

#[test]
fn start_with_zero_sessions_is_refused_before_booting() {
    let (guest, log) = start(Plan::default(), 0);

    assert_eq!(guest.err(), Some(ModelGuestError::NoSessions));
    assert_eq!(entries(&log), Vec::<String>::new());
}

#[test]
fn start_when_a_step_fails_keeps_the_evidence_and_tears_the_guest_down() {
    let failing_plans = [
        Plan {
            boot_fails: true,
            ..Plan::default()
        },
        Plan {
            opens_before_failing: 1,
            ..Plan::default()
        },
    ];
    for plan in failing_plans {
        let (guest, log) = start(plan, 2);

        let error = guest.err().unwrap();

        assert!(matches!(error, ModelGuestError::Start(_)));
        assert!(error.to_string().contains("luigi doctor"));
        let log = entries(&log);
        assert_eq!(log[log.len() - 2..], ["keep", "teardown"]);
    }
}

#[test]
fn start_when_prepare_fails_reports_it() {
    let (guest, log) = start(
        Plan {
            prepare_fails: true,
            ..Plan::default()
        },
        1,
    );

    assert_eq!(
        guest.err(),
        Some(ModelGuestError::Start(StepError::Failed(
            "no model image".to_owned()
        )))
    );
    assert_eq!(entries(&log), ["prepare model-server model-server"]);
}

#[test]
fn broker_for_a_local_fixture_relays_the_call_and_returns_the_reply() {
    let (brokers, _log) = brokers(Plan::default(), 1);
    let mut broker = brokers.broker_for(&local());

    let first = ask(broker.as_mut(), br#"{"messages":[]}"#, soon());
    let second = ask(broker.as_mut(), b"{}", None);

    assert_eq!(first, Ok(br#"reply:{"messages":[]}"#.to_vec()));
    assert_eq!(second, Ok(b"reply:{}".to_vec()));
    assert_eq!(brokers.sessions(), 1);
}

#[test]
fn broker_for_a_mock_fixture_or_another_target_refuses_every_call() {
    let (brokers, _log) = brokers(Plan::default(), 1);

    for target in ["fixture-chatbot", "linux-guest", "model-server"] {
        let mut broker = brokers.broker_for(&TargetId::new(target).unwrap());

        let refusal = ask(broker.as_mut(), b"{}", soon()).unwrap_err();

        assert_eq!(refusal.reason, NO_BROKER_REASON, "{target}");
    }
}

#[test]
fn answer_with_a_body_over_the_limit_is_refused_without_a_session() {
    let (brokers, _log) = brokers(Plan::default(), 1);
    let mut broker = brokers.broker_for(&local());

    let refusal = ask(
        broker.as_mut(),
        &vec![b'a'; MAX_MODEL_BODY_BYTES + 1],
        soon(),
    );

    assert_eq!(refusal, Err(BrokerRefusal::new(refusals::NOT_SENT)));
}

#[test]
fn answer_when_the_model_guest_fails_the_action_refuses_with_fixed_text_and_keeps_the_session() {
    let (brokers, log) = brokers(
        Plan {
            answer: ModelAnswer::Fails,
            ..Plan::default()
        },
        1,
    );
    let mut broker = brokers.broker_for(&local());

    let first = ask(broker.as_mut(), b"{}", soon()).unwrap_err();
    let second = ask(broker.as_mut(), b"{}", soon()).unwrap_err();

    assert!(first.reason.contains("did not answer the call"));
    assert_eq!(first, second);
    // The session stayed usable, so nothing was opened again.
    assert_eq!(
        entries(&log).iter().filter(|line| *line == "open").count(),
        1
    );
}

#[test]
fn answer_with_no_time_left_refuses_without_running() {
    let (brokers, _log) = brokers(Plan::default(), 1);
    let mut broker = brokers.broker_for(&local());

    let refusal = ask(broker.as_mut(), b"{}", Some(Instant::now()));
    let next = ask(broker.as_mut(), b"{}", soon());

    assert_eq!(refusal, Err(BrokerRefusal::new(refusals::NO_ANSWER)));
    // The session was given back unused.
    assert_eq!(next, Ok(b"reply:{}".to_vec()));
}

#[test]
fn answer_when_the_session_is_busy_waits_for_it() {
    let (brokers, _log) = brokers(
        Plan {
            answer: ModelAnswer::Slow,
            ..Plan::default()
        },
        1,
    );
    let mut first = brokers.broker_for(&local());
    let mut second = brokers.broker_for(&local());

    let answers = thread::scope(|scope| {
        let early = scope.spawn(move || ask(first.as_mut(), b"one", soon()));
        thread::sleep(Duration::from_millis(100));
        let late = ask(second.as_mut(), b"two", soon());
        (early.join().unwrap(), late)
    });

    assert_eq!(answers.0, Ok(b"reply:one".to_vec()));
    assert_eq!(answers.1, Ok(b"reply:two".to_vec()));
}

#[test]
fn answer_when_every_session_stays_busy_past_the_deadline_is_refused_as_busy() {
    let (brokers, _log) = brokers(
        Plan {
            answer: ModelAnswer::Slow,
            ..Plan::default()
        },
        1,
    );
    let mut first = brokers.broker_for(&local());
    let mut second = brokers.broker_for(&local());

    let late = thread::scope(|scope| {
        let early = scope.spawn(move || ask(first.as_mut(), b"one", soon()));
        thread::sleep(Duration::from_millis(100));
        let late = ask(
            second.as_mut(),
            b"two",
            Instant::now().checked_add(Duration::from_millis(50)),
        );
        early.join().unwrap().unwrap();
        late
    });

    assert_eq!(late, Err(BrokerRefusal::new(refusals::BUSY)));
}

#[test]
fn answer_that_outlives_the_budget_drops_the_session_and_the_next_call_reopens_it() {
    let (brokers, log) = brokers(
        Plan {
            answer: ModelAnswer::Slow,
            budget: Duration::from_millis(100),
            ..Plan::default()
        },
        1,
    );
    let mut broker = brokers.broker_for(&local());

    let cut_off = ask(broker.as_mut(), b"{}", soon());
    let reopened = ask(
        broker.as_mut(),
        b"{}",
        Instant::now().checked_add(Duration::from_millis(80)),
    );

    assert_eq!(cut_off, Err(BrokerRefusal::new(refusals::NO_ANSWER)));
    assert_eq!(reopened, Err(BrokerRefusal::new(refusals::NO_ANSWER)));
    assert_eq!(
        entries(&log).iter().filter(|line| *line == "open").count(),
        2
    );
}

#[test]
fn answer_when_a_broken_session_cannot_be_reopened_is_unavailable_and_stays_missing() {
    let (brokers, log) = brokers(
        Plan {
            answer: ModelAnswer::Slow,
            budget: Duration::from_millis(100),
            opens_before_failing: 1,
            ..Plan::default()
        },
        1,
    );
    let mut broker = brokers.broker_for(&local());

    let cut_off = ask(broker.as_mut(), b"{}", soon());
    let first_retry = ask(broker.as_mut(), b"{}", soon());
    let second_retry = ask(broker.as_mut(), b"{}", soon());

    assert_eq!(cut_off, Err(BrokerRefusal::new(refusals::NO_ANSWER)));
    assert_eq!(first_retry, Err(BrokerRefusal::new(refusals::UNAVAILABLE)));
    assert_eq!(second_retry, Err(BrokerRefusal::new(refusals::UNAVAILABLE)));
    assert_eq!(
        entries(&log).iter().filter(|line| *line == "open").count(),
        3
    );
}

#[test]
fn model_guest_error_messages_say_what_to_do() {
    assert!(ModelGuestError::NoSessions.to_string().contains("rebuild"));
    assert!(
        ModelGuestError::Start(StepError::TimedOut)
            .to_string()
            .contains("the step timed out")
    );
}
