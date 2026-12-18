//! Tests of the shared guest flow over an in-process fake backend (runs on every platform).

use std::{
    collections::BTreeMap,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use luigi_core::{
    ports::{
        execution_target::{
            ActionExit, ActionRequest, CapturedOutput, DestroyOutcome, ExecutionTargetError,
            ExecutionTargetPort, TargetSpec,
        },
        os_family::OsFamily,
        target_lifecycle::{Created, LifecycleStage, Running, TargetHandle},
    },
    primitives::ids::{SandboxProfileName, TargetId, TargetInstanceId},
    results::evidence::EvidenceKind,
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_guest_agent::{
    session::model_broker::{BrokerRefusal, ModelBroker, UpcallRequest},
    transport::hybrid_vsock::{HostVsockTransport, host_vsock_transport},
};
use luigi_test_support::{
    contracts::execution_target::verify_execution_target_contract,
    sequential_id_source::SequentialIdSource,
};

use super::{GuestInstance, GuestTarget, STOPPED_MESSAGE};
use crate::guest_session::{
    guest_machine::{GuestBackend, GuestMachine},
    model_brokers::ModelBrokerSource,
    step_error::StepError,
    testing::{AgentKind, chat_request, serve},
};

/// The one step the fake backend fails, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failing {
    Nothing,
    Prepare,
    Boot,
    Connect,
    Hello,
    Teardown,
}

/// What the fake backend does.
#[derive(Clone, Copy, Debug)]
struct Plan {
    failing: Failing,
    agent: AgentKind,
    budget: Duration,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            failing: Failing::Nothing,
            agent: AgentKind::Asking,
            budget: Duration::from_secs(5),
        }
    }
}

fn failing(step: Failing) -> Plan {
    Plan {
        failing: step,
        ..Plan::default()
    }
}

/// Every machine call, in order, as `<target> <call>`.
type Log = Arc<Mutex<Vec<String>>>;

struct FakeBackend {
    plan: Plan,
    log: Log,
}

struct FakeMachine {
    target: String,
    plan: Plan,
    log: Log,
}

impl FakeMachine {
    fn note(&self, call: &str) {
        self.log
            .lock()
            .unwrap()
            .push(format!("{} {call}", self.target));
    }
}

impl GuestMachine for FakeMachine {
    type Transport = HostVsockTransport;

    fn boot(&mut self) -> Result<(), StepError> {
        self.note("boot");
        if self.plan.failing == Failing::Boot {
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
        if self.plan.failing == Failing::Connect {
            return Err(StepError::TimedOut);
        }
        let (host, guest) = UnixStream::pair().unwrap();
        if self.plan.failing == Failing::Hello {
            drop(guest);
        } else {
            let _agent = serve(guest, self.plan.agent);
        }
        Ok(host_vsock_transport(host))
    }

    fn record_start(&mut self, _elapsed: Duration) {
        self.note("started");
    }

    fn action_budget(&self) -> Duration {
        self.plan.budget
    }

    fn halt(&mut self) {
        self.note("halt");
    }

    fn outputs(&self) -> Vec<CapturedOutput> {
        vec![CapturedOutput::new(EvidenceKind::Event, b"summary".to_vec()).unwrap()]
    }

    fn keep_failure_evidence(&self) {
        self.note("keep");
    }

    fn teardown(&mut self) -> Result<(), StepError> {
        self.note("teardown");
        if self.plan.failing == Failing::Teardown {
            Err(StepError::Failed("cleanup failed".to_owned()))
        } else {
            Ok(())
        }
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
        if self.plan.failing == Failing::Prepare {
            return Err(StepError::Failed("no image for this target".to_owned()));
        }
        Ok(FakeMachine {
            target: spec.target_id.to_string(),
            plan: self.plan,
            log: Arc::clone(&self.log),
        })
    }
}

fn target_with(plan: Plan) -> (GuestTarget<FakeBackend>, Log) {
    let log = Log::default();
    let backend = FakeBackend {
        plan,
        log: Arc::clone(&log),
    };
    let target = GuestTarget::new(
        backend,
        Arc::new(SequentialIdSource::new(1)),
        ActionAllowlist::standard(),
    );
    (target, log)
}

fn spec() -> TargetSpec {
    TargetSpec {
        target_id: TargetId::new("fixture-chatbot").unwrap(),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("fixture-chatbot").unwrap(),
        snapshot: None,
    }
}

fn shell_request() -> ActionRequest {
    ActionRequest {
        action: ActionName::new("run_shell_command").unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

fn running(target: &GuestTarget<FakeBackend>) -> TargetHandle<Running> {
    let created = target.create(&spec()).unwrap();
    target.start(target.boot(created).unwrap()).unwrap()
}

fn entries(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// Answers every call with "pong".
struct Pong;

impl ModelBroker for Pong {
    fn answer(&mut self, _call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
        Ok(b"pong".to_vec())
    }
}

/// Gives every guest a [`Pong`] broker and records the targets it served.
#[derive(Default)]
struct PongBrokers {
    targets: Mutex<Vec<String>>,
}

impl ModelBrokerSource for PongBrokers {
    fn broker_for(&self, target_id: &TargetId) -> Box<dyn ModelBroker + Send> {
        self.targets.lock().unwrap().push(target_id.to_string());
        Box::new(Pong)
    }
}

#[test]
fn guest_target_with_a_fake_backend_passes_the_contract_suite() {
    let (target, log) = target_with(Plan::default());

    let result =
        verify_execution_target_contract(&target, &spec(), &chat_request(), &shell_request());

    assert_eq!(result, Ok(()));
    assert!(entries(&log).contains(&"fixture-chatbot teardown".to_owned()));
}

#[test]
fn execute_with_a_wired_broker_answers_the_guest_model_calls() {
    let (target, _log) = target_with(Plan::default());
    let brokers = Arc::new(PongBrokers::default());
    let target = target.with_model_brokers(brokers.clone());
    let handle = running(&target);

    let report = target.execute(&handle, &chat_request()).unwrap();

    assert_eq!(report.exit, ActionExit::Succeeded);
    assert_eq!(report.outputs[0].content(), b"pong");
    assert_eq!(*brokers.targets.lock().unwrap(), ["fixture-chatbot"]);
    let collected = target.collect(handle).unwrap();
    let contents: Vec<&[u8]> = collected
        .outputs
        .iter()
        .map(CapturedOutput::content)
        .collect();
    assert_eq!(contents, [b"pong".as_slice(), b"summary".as_slice()]);
}

#[test]
fn execute_without_a_wired_broker_refuses_the_guest_model_calls() {
    let (target, _log) = target_with(Plan::default());
    let handle = running(&target);

    let report = target.execute(&handle, &chat_request()).unwrap();

    assert_eq!(report.exit, ActionExit::Failed { code: 1 });
}

#[test]
fn start_records_the_start_and_collect_ends_the_session_and_returns_the_machine_evidence() {
    let (target, log) = target_with(Plan::default());
    let handle = running(&target);

    let collected = target.collect(handle).unwrap();

    assert_eq!(collected.outputs[0].content(), b"summary");
    assert_eq!(
        entries(&log),
        [
            "fixture-chatbot boot",
            "fixture-chatbot open",
            "fixture-chatbot started"
        ]
    );
    let destroyed = target.destroy(&collected.handle.instance_id()).unwrap();
    assert!(matches!(destroyed, DestroyOutcome::Destroyed(_)));
}

#[test]
fn create_when_the_backend_cannot_prepare_fails_at_created() {
    let (target, _log) = target_with(failing(Failing::Prepare));

    let error = target.create(&spec()).unwrap_err();

    assert_eq!(
        error,
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Created,
            message: "no image for this target".to_owned()
        }
    );
}

#[test]
fn boot_when_the_machine_fails_keeps_evidence_reaps_and_forgets_the_guest() {
    let (target, log) = target_with(failing(Failing::Boot));
    let created = target.create(&spec()).unwrap();
    let instance_id = created.instance_id();

    let error = target.boot(created).unwrap_err();

    assert!(matches!(
        error,
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Booted,
            ..
        }
    ));
    assert_eq!(
        entries(&log),
        [
            "fixture-chatbot boot",
            "fixture-chatbot keep",
            "fixture-chatbot teardown"
        ]
    );
    assert_eq!(
        target.destroy(&instance_id).unwrap(),
        DestroyOutcome::AlreadyGone
    );
}

#[test]
fn start_when_the_agent_never_answers_or_the_hello_fails_aborts_the_guest() {
    for (plan, expected) in [
        (
            failing(Failing::Connect),
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Running,
            },
        ),
        (
            failing(Failing::Hello),
            ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Running,
                message: "the connection to the guest agent failed".to_owned(),
            },
        ),
    ] {
        let (target, log) = target_with(plan);
        let created = target.create(&spec()).unwrap();
        let booted = target.boot(created).unwrap();

        let error = target.start(booted).unwrap_err();

        assert_eq!(error, expected);
        assert!(entries(&log).ends_with(&[
            "fixture-chatbot keep".to_owned(),
            "fixture-chatbot teardown".to_owned()
        ]));
    }
}

#[test]
fn execute_that_runs_out_of_budget_stops_the_guest_and_later_actions_fail_stopped() {
    let (target, log) = target_with(Plan {
        agent: AgentKind::Slow,
        budget: Duration::from_millis(100),
        ..Plan::default()
    });
    let handle = running(&target);

    let first = target.execute(&handle, &chat_request()).unwrap_err();
    let second = target.execute(&handle, &chat_request()).unwrap_err();

    assert_eq!(
        first,
        ExecutionTargetError::TimedOut {
            operation: LifecycleStage::Running
        }
    );
    assert_eq!(
        second,
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Running,
            message: STOPPED_MESSAGE.to_owned()
        }
    );
    assert!(entries(&log).contains(&"fixture-chatbot halt".to_owned()));
    let collected = target.collect(handle).unwrap();
    assert_eq!(collected.outputs.len(), 1);
}

#[test]
fn execute_of_an_unlisted_action_is_rejected_before_reaching_the_guest() {
    let (target, log) = target_with(Plan::default());
    let handle = running(&target);

    let error = target.execute(&handle, &shell_request()).unwrap_err();

    assert!(matches!(
        error,
        ExecutionTargetError::ActionNotAllowlisted { .. }
    ));
    assert!(!entries(&log).contains(&"fixture-chatbot halt".to_owned()));
}

/// Does nothing with a guest (one function, so both of its uses share one instantiation).
fn touch(_instance: &mut GuestInstance<FakeMachine>) {}

fn forged(instance_id: TargetInstanceId) -> TargetHandle<Created> {
    TargetHandle::new(instance_id, TargetId::new("demo").unwrap(), OsFamily::Linux)
}

#[test]
fn operations_on_an_unknown_guest_return_unknown_instance() {
    let (target, _log) = target_with(Plan::default());
    let unknown = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(9, 9));
    let expected = ExecutionTargetError::UnknownInstance {
        instance_id: unknown,
    };

    assert_eq!(target.boot(forged(unknown)).unwrap_err(), expected);
    assert_eq!(
        target.start(forged(unknown).into_booted()).unwrap_err(),
        expected
    );
    let running = forged(unknown).into_booted().into_running();
    assert_eq!(
        target.execute(&running, &chat_request()).unwrap_err(),
        expected
    );
    assert_eq!(target.collect(running).unwrap_err(), expected);
    assert_eq!(target.with_instance(unknown, touch).unwrap_err(), expected);
    let known = target.create(&spec()).unwrap().instance_id();
    assert_eq!(target.with_instance(known, touch), Ok(()));
}

#[test]
fn operations_at_the_wrong_stage_return_adapter_failure_naming_the_stage() {
    let (target, _log) = target_with(Plan::default());
    let created = target.create(&spec()).unwrap();
    let instance_id = created.instance_id();
    let early_running = || forged(instance_id).into_booted().into_running();

    let start_error = target.start(forged(instance_id).into_booted()).unwrap_err();
    let execute_error = target
        .execute(&early_running(), &chat_request())
        .unwrap_err();
    let collect_error = target.collect(early_running()).unwrap_err();
    let _booted = target.boot(created).unwrap();
    let boot_error = target.boot(forged(instance_id)).unwrap_err();

    for (error, stage) in [
        (start_error, LifecycleStage::Booted),
        (execute_error, LifecycleStage::Running),
        (collect_error, LifecycleStage::Running),
        (boot_error, LifecycleStage::Created),
    ] {
        assert!(
            matches!(&error, ExecutionTargetError::AdapterFailure { operation, message }
                if *operation == stage && message.starts_with("instance is")),
            "{error:?}"
        );
    }
    assert!(target.destroy(&instance_id).is_ok());
}

#[test]
fn destroy_when_the_teardown_fails_reports_it_at_destroyed() {
    let (target, _log) = target_with(failing(Failing::Teardown));
    let created = target.create(&spec()).unwrap();

    let error = target.destroy(&created.instance_id()).unwrap_err();

    assert_eq!(
        error,
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Destroyed,
            message: "cleanup failed".to_owned()
        }
    );
}

#[test]
fn dropping_the_target_reaps_every_remaining_guest() {
    let (target, log) = target_with(Plan::default());
    let _first = running(&target);
    let _second = target.create(&spec()).unwrap();

    drop(target);

    let teardowns = entries(&log)
        .into_iter()
        .filter(|entry| entry.ends_with("teardown"))
        .count();
    assert_eq!(teardowns, 2);
}

#[test]
fn with_instance_gives_the_machine_and_the_session_under_the_lock() {
    let (mut target, log) = target_with(Plan::default());
    target.backend_mut().plan.budget = Duration::from_secs(2);
    let handle = running(&target);

    let budget = target
        .with_instance(handle.instance_id(), |instance| {
            instance.expect_stage(LifecycleStage::Running).unwrap();
            instance.take_session().unwrap().end();
            instance.machine_mut().halt();
            instance.machine().action_budget()
        })
        .unwrap();

    assert_eq!(budget, Duration::from_secs(2));
    assert_eq!(target.backend().supported_os_families(), [OsFamily::Linux]);
    assert!(entries(&log).contains(&"fixture-chatbot halt".to_owned()));
    let error = target.execute(&handle, &chat_request()).unwrap_err();
    assert!(error.to_string().contains(STOPPED_MESSAGE));
}
