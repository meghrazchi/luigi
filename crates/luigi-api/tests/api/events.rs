//! The event stream of a run: snapshot first, attempts as they finish, resume with
//! `Last-Event-ID`, the end of the run, the stream limit and the errors (ADR-0065).

use std::{sync::Arc, time::Duration};

use axum::http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use luigi_core::ports::run_repository::RunRepositoryPort;
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
use serde_json::Value;
use tower::ServiceExt;

use crate::{
    FakeStores, SECOND_RUN, Script, app, get, quick_timing, request, run_id, send, state,
    stored_app,
};

/// One server-sent event: its id, name and data.
#[derive(Debug, PartialEq)]
struct Received {
    id: Option<String>,
    name: String,
    data: Value,
}

/// The events of a stream's text.
fn parse(text: &str) -> Vec<Received> {
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .filter_map(|block| {
            let mut id = None;
            let mut name = String::new();
            let mut payload = String::new();
            for line in block.lines() {
                if let Some(value) = line.strip_prefix("id: ") {
                    id = Some(value.to_owned());
                } else if let Some(value) = line.strip_prefix("event: ") {
                    value.clone_into(&mut name);
                } else if let Some(value) = line.strip_prefix("data: ") {
                    payload.push_str(value);
                }
            }
            (!name.is_empty()).then(|| Received {
                id,
                name,
                data: serde_json::from_str(&payload).unwrap(),
            })
        })
        .collect()
}

/// The names of `events`.
fn names(events: &[Received]) -> Vec<&str> {
    events.iter().map(|event| event.name.as_str()).collect()
}

/// The path of the stream of `run`.
fn events_path(run: u64) -> String {
    format!("/api/v1/runs/{}/events", run_id(run))
}

#[tokio::test]
async fn events_when_the_run_is_finished_send_a_snapshot_and_the_completion_then_end() {
    // Act
    let answer = get(&stored_app().await, &events_path(SECOND_RUN)).await;

    // Assert
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.headers[header::CONTENT_TYPE], "text/event-stream");
    let events = parse(&answer.text());
    assert_eq!(names(&events), ["snapshot", "completed"]);
    assert_eq!(events[0].data["event"], "snapshot");
    assert_eq!(events[0].data["progress"]["finished"], 2);
    assert_eq!(events[1].data["status"], "completed");
    assert!(events[1].id.is_some());
    assert!(!answer.text().contains(crate::TARGET_REPLY));
}

#[tokio::test]
async fn events_when_attempts_finish_while_watched_send_each_one_and_resume_after_an_id() {
    // Arrange
    let repository = InMemoryStatsRepository::new();
    let mut script = Script::start(SECOND_RUN, 2, "10:00:00");
    repository.append_events(script.events()).await.unwrap();
    let stores = FakeStores::holding(repository.clone());
    let app = app(state(stores).with_streams(quick_timing(), 4));
    let response = app
        .clone()
        .oneshot(request(Method::GET, &events_path(SECOND_RUN), None))
        .await
        .unwrap();
    let mut body = response.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();

    // Act
    let known = u64::try_from(script.events.len()).unwrap();
    script.attempt(1, "filters-off", None);
    script.attempt(2, "filters-on", None);
    let all = script.finish();
    let fresh: Vec<_> = all
        .iter()
        .filter(|event| event.sequence().get() > known)
        .cloned()
        .collect();
    repository.append_events(fresh).await.unwrap();
    let rest = body.collect().await.unwrap().to_bytes();
    let resumed = send(&app, {
        let mut resume = request(Method::GET, &events_path(SECOND_RUN), None);
        resume
            .headers_mut()
            .insert("last-event-id", (known + 3).to_string().parse().unwrap());
        resume
    })
    .await;

    // Assert
    let first = parse(std::str::from_utf8(&first).unwrap());
    assert_eq!(names(&first), ["snapshot"]);
    let rest = parse(std::str::from_utf8(&rest).unwrap());
    assert_eq!(
        names(&rest),
        [
            "attempt-finished",
            "attempt-finished",
            "snapshot",
            "completed"
        ]
    );
    assert_eq!(rest[0].data["outcome"], "ControlHeld");
    let resumed = parse(&resumed.text());
    assert_eq!(names(&resumed)[0], "attempt-finished");
    assert_eq!(names(&resumed).len(), 3);
}

#[tokio::test]
async fn events_when_the_stream_limit_is_reached_refuse_one_more_with_429() {
    // Arrange
    let repository = InMemoryStatsRepository::new();
    let script = Script::start(SECOND_RUN, 1, "10:00:00");
    repository.append_events(script.events()).await.unwrap();
    let app = app(state(FakeStores::holding(repository)).with_streams(quick_timing(), 1));
    let open = app
        .clone()
        .oneshot(request(Method::GET, &events_path(SECOND_RUN), None))
        .await
        .unwrap();

    // Act
    let refused = get(&app, &events_path(SECOND_RUN)).await;
    drop(open);
    let after_close = app
        .clone()
        .oneshot(request(Method::GET, &events_path(SECOND_RUN), None))
        .await
        .unwrap();

    // Assert
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.problem(), "too-many-streams");
    assert_eq!(after_close.status(), StatusCode::OK);
}

#[tokio::test]
async fn events_when_the_id_or_run_is_bad_or_the_log_fails_answer_a_problem_or_end() {
    // Arrange
    let repository = InMemoryStatsRepository::new();
    let script = Script::start(SECOND_RUN, 1, "10:00:00");
    repository.append_events(script.events()).await.unwrap();
    let app = app(state(FakeStores::holding(repository.clone())).with_streams(quick_timing(), 4));
    let mut bad_id = request(Method::GET, &events_path(SECOND_RUN), None);
    bad_id
        .headers_mut()
        .insert("last-event-id", "yesterday".parse().unwrap());

    // Act
    let refused = send(&app, bad_id).await;
    let unknown = get(&app, &events_path(99)).await;
    let open = app
        .clone()
        .oneshot(request(Method::GET, &events_path(SECOND_RUN), None))
        .await
        .unwrap();
    repository.run_repository().fail_next_calls(1);
    let text = open.into_body().collect().await.unwrap().to_bytes();

    // Assert
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
        refused.json()["detail"]
            .as_str()
            .unwrap()
            .contains("Last-Event-ID")
    );
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let events = parse(std::str::from_utf8(&text).unwrap());
    assert_eq!(names(&events), ["stream-error"]);
    assert_eq!(events[0].data["status"], 503);
}

#[tokio::test]
async fn events_when_the_server_stops_mid_stream_end_without_more_events() {
    // Arrange
    let repository = InMemoryStatsRepository::new();
    let script = Script::start(SECOND_RUN, 1, "10:00:00");
    repository.append_events(script.events()).await.unwrap();
    let slow_polls = luigi_api::state::Timing {
        poll_interval: Duration::from_secs(3600),
        ..quick_timing()
    };
    let state = Arc::new(state(FakeStores::holding(repository)).with_streams(slow_polls, 4));
    let app = luigi_api::server::router(
        Arc::clone(&state),
        luigi_api::server::RouterParts {
            token: Arc::new(crate::token()),
            origins: Arc::new(luigi_api::security::LocalOrigins::for_port(crate::PORT)),
            ui: crate::no_ui,
        },
    );
    let open = app
        .oneshot(request(Method::GET, &events_path(SECOND_RUN), None))
        .await
        .unwrap();
    let mut body = open.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();

    let waiting = tokio::spawn(body.collect());
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Act
    state.stopping.cancel();
    let rest = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .to_bytes();

    // Assert
    assert_eq!(
        names(&parse(std::str::from_utf8(&first).unwrap())),
        ["snapshot"]
    );
    assert_eq!(rest.len(), 0);
}

#[tokio::test]
async fn events_when_the_server_is_stopping_before_the_next_read_end_at_once() {
    // Arrange
    let repository = InMemoryStatsRepository::new();
    let script = Script::start(SECOND_RUN, 1, "10:00:00");
    repository.append_events(script.events()).await.unwrap();
    let state = state(FakeStores::holding(repository));
    state.stopping.cancel();
    let app = app(state);

    // Act
    let answer = tokio::time::timeout(
        Duration::from_secs(5),
        send(&app, request(Method::GET, &events_path(SECOND_RUN), None)),
    )
    .await
    .unwrap();

    // Assert
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.text(), "");
}

#[tokio::test]
async fn events_when_the_database_goes_away_mid_stream_send_a_stream_error() {
    // Arrange
    let repository = InMemoryStatsRepository::new();
    let script = Script::start(SECOND_RUN, 1, "10:00:00");
    repository.append_events(script.events()).await.unwrap();
    let stores = FakeStores::holding(repository);
    let is_down = Arc::clone(&stores.is_down);
    let app = app(state(stores).with_streams(quick_timing(), 4));

    // Act
    let open = app
        .oneshot(request(Method::GET, &events_path(SECOND_RUN), None))
        .await
        .unwrap();
    is_down.store(true, std::sync::atomic::Ordering::SeqCst);
    let text = open.into_body().collect().await.unwrap().to_bytes();

    // Assert
    let events = parse(std::str::from_utf8(&text).unwrap());
    assert_eq!(names(&events), ["stream-error"]);
    assert_eq!(events[0].data["status"], 503);
}
