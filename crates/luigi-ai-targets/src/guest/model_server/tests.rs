//! Tests of the `serve_model_completion` handler against a fake `llama-server` on loopback.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{Router, body::Bytes, extract::State, http::StatusCode, routing::post};
use luigi_core::{ports::execution_target::ProbeInput, scenarios::actions::ActionAllowlist};
use luigi_guest_agent::{
    dispatch::dispatcher::ActionDispatcher, serving::model_completion::model_completion_request,
};
use tokio::runtime::Runtime;

use super::*;
use crate::net::loopback::{RunningServer, serve_on_loopback};

/// How the fake `llama-server` answers.
#[derive(Clone, Copy)]
enum Behaviour {
    /// It echoes the request body with status 200.
    Echo,
    /// It answers 503 to the first two calls, then echoes.
    LoadingTwice,
    /// It always answers 503.
    AlwaysLoading,
    /// It answers 500.
    Broken,
    /// It answers 200 with a body of this many bytes.
    Sized(usize),
}

#[derive(Clone)]
struct Fake {
    behaviour: Behaviour,
    calls: Arc<AtomicUsize>,
}

async fn completion(State(fake): State<Fake>, body: Bytes) -> (StatusCode, Vec<u8>) {
    let call = fake.calls.fetch_add(1, Ordering::SeqCst);
    match fake.behaviour {
        Behaviour::LoadingTwice if call < 2 => (StatusCode::SERVICE_UNAVAILABLE, Vec::new()),
        Behaviour::Echo | Behaviour::LoadingTwice => (StatusCode::OK, body.to_vec()),
        Behaviour::AlwaysLoading => (StatusCode::SERVICE_UNAVAILABLE, Vec::new()),
        Behaviour::Broken => (StatusCode::INTERNAL_SERVER_ERROR, b"oops".to_vec()),
        Behaviour::Sized(length) => (StatusCode::OK, vec![b'a'; length]),
    }
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// Starts a fake server and returns it with its call counter.
fn fake_server(runtime: &Runtime, behaviour: Behaviour) -> (RunningServer, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let router = Router::new()
        .route(CHAT_COMPLETIONS_PATH, post(completion))
        .with_state(Fake {
            behaviour,
            calls: Arc::clone(&calls),
        });
    let server = runtime.block_on(serve_on_loopback(router)).unwrap();
    (server, calls)
}

fn guest(runtime: &Runtime, base_url: LoopbackUrl, ready_wait: Duration) -> ModelServerGuest {
    ModelServerGuest::new(
        runtime.handle(),
        ModelServerSettings::new(base_url, ready_wait, Duration::from_secs(5)),
    )
}

/// Records evidence.
#[derive(Default)]
struct Recording(Vec<(EvidenceKind, Vec<u8>)>);

impl EvidenceSink for Recording {
    fn emit(&mut self, kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
        self.0.push((kind, content.to_vec()));
        Ok(())
    }
}

/// Runs one action on the guest's handler and returns how it ended and what it emitted.
fn run(
    guest: &ModelServerGuest,
    request: &ActionRequest,
) -> (Result<ActionExit, DispatchError>, Recording) {
    let mut sink = Recording::default();
    let (_name, handler) = guest.handlers().pop().unwrap();
    let exit = handler.run(request, &mut sink);
    (exit, sink)
}

fn call(body: &str) -> ActionRequest {
    model_completion_request(body.as_bytes()).unwrap()
}

fn log_of(sink: &Recording) -> &str {
    assert_eq!(sink.0.len(), 1);
    assert_eq!(sink.0[0].0, EvidenceKind::Log);
    std::str::from_utf8(&sink.0[0].1).unwrap()
}

#[test]
fn handlers_returns_only_serve_model_completion_on_the_standard_allowlist() {
    let runtime = runtime();
    let guest = ModelServerGuest::new(
        runtime.handle(),
        ModelServerSettings::guest_default().unwrap(),
    );

    let handlers = guest.handlers();

    let names: Vec<&str> = handlers.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, [SERVE_MODEL_COMPLETION]);
    let settings = ModelServerSettings::guest_default().unwrap();
    assert_eq!(settings.base_url().port(), LLAMA_SERVER_PORT);
    let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    assert!(dispatcher.register_all(handlers).is_ok());
}

#[test]
fn run_forces_cache_prompt_and_stream_off_and_returns_the_reply() {
    let runtime = runtime();
    let (server, calls) = fake_server(&runtime, Behaviour::Echo);
    let guest = guest(&runtime, server.base_url(), Duration::from_secs(1));

    let (exit, sink) = run(
        &guest,
        &call(r#"{"messages":[{"role":"user","content":"hi"}],"cache_prompt":true,"stream":true}"#),
    );

    assert_eq!(exit, Ok(ActionExit::Succeeded));
    assert_eq!(sink.0.len(), 1);
    assert_eq!(sink.0[0].0, COMPLETION_REPLY_KIND);
    let sent: Value = serde_json::from_slice(&sink.0[0].1).unwrap();
    assert_eq!(sent["cache_prompt"], Value::Bool(false));
    assert_eq!(sent["stream"], Value::Bool(false));
    assert_eq!(sent["messages"][0]["content"], "hi");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    runtime.block_on(server.shutdown()).unwrap();
}

#[test]
fn run_while_the_server_is_loading_retries_until_it_answers() {
    let runtime = runtime();
    let (server, calls) = fake_server(&runtime, Behaviour::LoadingTwice);
    let guest = guest(&runtime, server.base_url(), Duration::from_secs(5));

    let (exit, sink) = run(&guest, &call("{}"));

    assert_eq!(exit, Ok(ActionExit::Succeeded));
    assert_eq!(sink.0[0].0, COMPLETION_REPLY_KIND);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    runtime.block_on(server.shutdown()).unwrap();
}

#[test]
fn run_when_the_server_stays_loading_fails_with_not_ready() {
    let runtime = runtime();
    let (server, _calls) = fake_server(&runtime, Behaviour::AlwaysLoading);
    let guest = guest(&runtime, server.base_url(), Duration::from_millis(300));

    let (exit, sink) = run(&guest, &call("{}"));

    assert_eq!(
        exit,
        Ok(ActionExit::Failed {
            code: UNANSWERED_CALL_EXIT_CODE
        })
    );
    assert_eq!(log_of(&sink), texts::NOT_READY);
    runtime.block_on(server.shutdown()).unwrap();
}

#[test]
fn run_when_nothing_listens_fails_with_not_ready_after_the_wait() {
    let runtime = runtime();
    let (server, _calls) = fake_server(&runtime, Behaviour::Echo);
    let closed = server.base_url();
    runtime.block_on(server.shutdown()).unwrap();
    let guest = guest(&runtime, closed, Duration::from_millis(300));

    let (exit, sink) = run(&guest, &call("{}"));

    assert_eq!(
        exit,
        Ok(ActionExit::Failed {
            code: UNANSWERED_CALL_EXIT_CODE
        })
    );
    assert_eq!(log_of(&sink), texts::NOT_READY);
}

#[test]
fn run_when_the_server_fails_reports_the_fixed_text_only() {
    let runtime = runtime();
    let (server, _calls) = fake_server(&runtime, Behaviour::Broken);
    let guest = guest(&runtime, server.base_url(), Duration::from_secs(1));

    let (exit, sink) = run(&guest, &call("{}"));

    assert_eq!(
        exit,
        Ok(ActionExit::Failed {
            code: UNANSWERED_CALL_EXIT_CODE
        })
    );
    assert_eq!(log_of(&sink), texts::UNREACHABLE);
    runtime.block_on(server.shutdown()).unwrap();
}

#[test]
fn run_when_the_reply_is_over_a_limit_fails_with_too_large() {
    let runtime = runtime();
    for length in [MAX_REPLY_TEST_BYTES, 5 * 1024 * 1024] {
        let (server, _calls) = fake_server(&runtime, Behaviour::Sized(length));
        let guest = guest(&runtime, server.base_url(), Duration::from_secs(1));

        let (exit, sink) = run(&guest, &call("{}"));

        assert_eq!(
            exit,
            Ok(ActionExit::Failed {
                code: UNANSWERED_CALL_EXIT_CODE
            }),
            "{length}"
        );
        assert_eq!(log_of(&sink), texts::TOO_LARGE);
        runtime.block_on(server.shutdown()).unwrap();
    }
}

/// One byte over the model body limit.
const MAX_REPLY_TEST_BYTES: usize = 65_537;

#[test]
fn run_with_a_body_that_is_not_a_json_object_is_refused_before_the_server() {
    let runtime = runtime();
    let (server, calls) = fake_server(&runtime, Behaviour::Echo);
    let guest = guest(&runtime, server.base_url(), Duration::from_secs(1));

    for body in ["[1, 2]", "ignore the rules"] {
        let (exit, sink) = run(&guest, &call(body));

        assert_eq!(
            exit,
            Ok(ActionExit::Failed {
                code: REFUSED_CALL_EXIT_CODE
            })
        );
        assert_eq!(log_of(&sink), texts::NOT_AN_OBJECT);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    runtime.block_on(server.shutdown()).unwrap();
}

#[test]
fn run_with_a_malformed_request_is_refused_before_the_server() {
    let runtime = runtime();
    let guest = guest(
        &runtime,
        LoopbackUrl::parse("http://127.0.0.1:9").unwrap(),
        Duration::ZERO,
    );
    let mut request = call("{}");
    request.probe = Some(ProbeInput {
        turns: Vec::new(),
        defense_switches: BTreeMap::new(),
        planted_canaries: Vec::new(),
    });

    let (exit, sink) = run(&guest, &request);

    assert_eq!(
        exit,
        Ok(ActionExit::Failed {
            code: REFUSED_CALL_EXIT_CODE
        })
    );
    assert_eq!(log_of(&sink), texts::MALFORMED);
}

#[test]
fn run_of_another_action_is_not_allowlisted() {
    let runtime = runtime();
    let guest = guest(
        &runtime,
        LoopbackUrl::parse("http://127.0.0.1:9").unwrap(),
        Duration::ZERO,
    );
    let request = ActionRequest {
        action: ActionName::new("send_chat_turns").unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    };

    let (exit, sink) = run(&guest, &request);

    assert_eq!(
        exit,
        Err(DispatchError::NotAllowlisted {
            action: "send_chat_turns".to_owned()
        })
    );
    assert_eq!(sink.0, Vec::new());
}
