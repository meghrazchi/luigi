//! Starting and resuming runs for real: a run that stopped without finishing plans a resume,
//! and a start or resume reaches the run supervisor, which answers how the run ended
//! (ADR-0065).

use std::{num::NonZeroU32, sync::Arc};

use axum::http::StatusCode;
use luigi_app::{
    planning::{LOOPBACK_PROFILE, PlanSelection, RunIdentity, build_run_plan},
    running::load_sources,
    stores::SharedEnvironment,
};
use luigi_core::{
    execution::{
        events::{payload::RunEventPayload, sequencer::RunEventSequencer},
        run::{Run, RunTrigger},
    },
    ports::run_repository::RunRepositoryPort,
    primitives::{
        ids::{CategoryId, EventId, RunId, ScenarioId},
        shuffle::ShuffleSeed,
    },
    results::audit_chain::AuditActor,
};
use luigi_test_support::{
    fakes::stats_repository::InMemoryStatsRepository, sequential_id_source::SequentialIdSource,
};
use serde_json::json;
use ulid::Ulid;

use crate::{FakeStores, app, post, real_sources};

/// The category of the stopped run.
const CATEGORY: &str = "21-ai-ml-llm";

/// An environment whose database URL points at a closed port.
fn closed_database() -> SharedEnvironment {
    Arc::new(|name: &str| match name {
        "USER" => Some("alice".to_owned()),
        "LUIGI_DATABASE_URL" => Some("postgres://luigi@127.0.0.1:9/luigi".to_owned()),
        _ => None,
    })
}

/// A run of one real scenario that started and recorded its scenario, then stopped.
async fn stopped_run() -> (RunId, InMemoryStatsRepository) {
    let category = CategoryId::new(CATEGORY).unwrap();
    let (catalog, manifests) = load_sources(&real_sources(), &category).unwrap();
    let selection = PlanSelection {
        scenarios: vec![ScenarioId::new("setup-code-extraction").unwrap()],
        trials: Some(NonZeroU32::new(1).unwrap()),
        ..PlanSelection::category(category)
    };
    let identity = RunIdentity {
        run_id: RunId::from_ulid(Ulid::from_parts(7, 7)),
        seed: ShuffleSeed::new(42),
        started_at: "2026-12-15T10:00:00Z".parse().unwrap(),
        profile: LOOPBACK_PROFILE,
        trigger: RunTrigger::WebUi,
        actor: AuditActor::CliUser {
            user: "alice".to_owned(),
        },
    };
    let plan = build_run_plan(
        &manifests,
        &catalog,
        &selection,
        identity,
        &SequentialIdSource::new(9),
    )
    .unwrap();
    let run_id = plan.start.run_id;
    let mut sequencer = RunEventSequencer::new(run_id);
    let payloads = [
        RunEventPayload::RunStarted {
            run: Run::start(plan.start.clone()).unwrap(),
        },
        RunEventPayload::ScenarioRecorded {
            scenario: plan.resources.scenarios[0].facts.clone(),
        },
    ];
    let events = payloads
        .into_iter()
        .zip(1_u128..)
        .map(|(payload, number)| {
            sequencer
                .seal(
                    EventId::from_ulid(Ulid::from_parts(5, number)),
                    None,
                    plan.start.started_at,
                    payload,
                )
                .unwrap()
        })
        .collect();
    let repository = InMemoryStatsRepository::new();
    repository.append_events(events).await.unwrap();
    (run_id, repository)
}

#[tokio::test]
async fn resume_plan_when_the_run_stopped_counts_the_attempts_without_writing() {
    // Arrange
    let (run_id, repository) = stopped_run().await;
    let app = app(crate::state(FakeStores::holding(repository)));

    // Act
    let planned = post(
        &app,
        &format!("/api/v1/runs/{run_id}/resume/plan"),
        &json!({ "parallel": 2 }),
    )
    .await;

    // Assert
    assert_eq!(planned.status, StatusCode::OK, "{}", planned.text());
    let body = planned.json();
    assert_eq!(body["run_id"], run_id.to_string());
    assert_eq!(body["status"], "running");
    assert_eq!(body["scenarios"], json!(["setup-code-extraction"]));
    assert_eq!(body["kept_attempts"], 0);
    assert_eq!(body["parallel_attempts"], 2);
    assert_eq!(body["sandbox_backend"], "loopback");
}

#[tokio::test]
async fn start_and_resume_when_the_database_is_closed_answer_how_the_run_ended() {
    // Arrange
    let (run_id, repository) = stopped_run().await;
    let state = luigi_api::state::ApiState::new(
        FakeStores::holding(repository),
        real_sources(),
        closed_database(),
    );
    let app = app(state);

    // Act
    let started = post(
        &app,
        "/api/v1/runs",
        &json!({ "category": CATEGORY, "scenarios": ["setup-code-extraction"], "trials": 1 }),
    )
    .await;
    let resumed = post(&app, &format!("/api/v1/runs/{run_id}/resume"), &json!({})).await;

    // Assert
    assert_eq!(
        started.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        started.text()
    );
    assert!(
        started.json()["detail"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1:9")
    );
    assert_eq!(
        resumed.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        resumed.text()
    );
    assert!(
        resumed.json()["detail"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1:9")
    );
}

/// An environment that names the gVisor backend, which the test host cannot run (no pinned
/// `runsc`, or no Linux).
fn gvisor_backend() -> SharedEnvironment {
    Arc::new(|name: &str| match name {
        "LUIGI_SANDBOX_BACKEND" => Some("gvisor".to_owned()),
        "USER" => Some("alice".to_owned()),
        _ => None,
    })
}

#[tokio::test]
async fn plans_starts_and_resumes_when_an_unavailable_backend_is_named_are_refused_without_fallback()
 {
    // Arrange
    let (run_id, repository) = stopped_run().await;
    let state = luigi_api::state::ApiState::new(
        FakeStores::holding(repository),
        real_sources(),
        gvisor_backend(),
    );
    let app = app(state);
    let body = json!({ "category": CATEGORY, "scenarios": ["setup-code-extraction"], "trials": 1 });

    // Act
    let answers = [
        post(&app, "/api/v1/runs/plan", &body).await,
        post(&app, "/api/v1/runs", &body).await,
        post(
            &app,
            &format!("/api/v1/runs/{run_id}/resume/plan"),
            &json!({}),
        )
        .await,
        post(&app, &format!("/api/v1/runs/{run_id}/resume"), &json!({})).await,
    ];

    // Assert
    for answer in answers {
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.text()
        );
        assert!(
            answer.json()["detail"]
                .as_str()
                .unwrap()
                .contains("gVisor sandbox backend is not available on this host"),
            "{}",
            answer.text()
        );
    }
}

#[tokio::test]
async fn plans_and_starts_with_the_local_model_off_firecracker_are_refused_with_a_hint() {
    // Arrange
    let (_run_id, repository) = stopped_run().await;
    let loopback: SharedEnvironment = Arc::new(|name: &str| match name {
        "LUIGI_SANDBOX_BACKEND" => Some("loopback".to_owned()),
        "USER" => Some("alice".to_owned()),
        _ => None,
    });
    let state =
        luigi_api::state::ApiState::new(FakeStores::holding(repository), real_sources(), loopback);
    let app = app(state);
    let body = json!({ "category": CATEGORY, "trials": 1, "model": "local" });

    // Act
    let answers = [
        post(&app, "/api/v1/runs/plan", &body).await,
        post(&app, "/api/v1/runs", &body).await,
    ];

    // Assert
    for answer in answers {
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.text()
        );
        assert!(
            answer.json()["detail"]
                .as_str()
                .unwrap()
                .contains("--model local needs the Firecracker sandbox backend"),
            "{}",
            answer.text()
        );
    }
}
