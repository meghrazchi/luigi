//! Dry runs, refusals and errors of the tools, on in-memory stores (ADR-0060 b, c, h).

use std::sync::Arc;

use luigi_app::{
    roles::RequiredRole,
    running::{RunError, SourcePaths, TargetChoice, TargetStart},
    stores::SharedEnvironment,
};
use luigi_core::primitives::ids::IdSourcePort;
use luigi_mcp::{
    authorization::Caller,
    server::ServerState,
    transport::{TransportError, serve_io},
};
use luigi_store::abort::RunPhase;
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
use rmcp::{
    RoleClient,
    model::{CallToolRequestParams, CancelledNotificationParam, NumberOrString},
    service::RunningService,
};
use serde_json::{Value, json};

use crate::{
    FakeAbortStore, FakeStores, RecordingClient, SECOND_RUN, call, connect, environment,
    real_sources, run_id, stored_runs, structured,
};

/// A database URL on a closed port: settings that read, a database that never answers.
const CLOSED_DATABASE: &str = "postgres://luigi@127.0.0.1:9/luigi";

/// A fixture starter that fails at once, so no run reaches the database.
fn failing_target(_choice: TargetChoice, _ids: Arc<dyn IdSourcePort>) -> TargetStart {
    Box::pin(async {
        Err(RunError::NotReady {
            fixes: "the fixtures are switched off in this test".to_owned(),
        })
    })
}

async fn client_on(
    stores: FakeStores,
    database_url: Option<&str>,
) -> RunningService<RoleClient, RecordingClient> {
    let state = ServerState::new(stores, real_sources(), environment(database_url))
        .with_target_starter(&failing_target);
    connect(Arc::new(state), Caller::local_user()).await
}

/// The error text of a failed call.
async fn error_of(
    client: &RunningService<RoleClient, RecordingClient>,
    tool: &'static str,
    arguments: Value,
) -> String {
    let result = call(client, tool, arguments).await;
    assert_eq!(result.is_error, Some(true), "{tool} did not fail");
    let value = structured(&result);
    assert_eq!(value["tool"], tool);
    value["error"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn run_scenarios_when_dry_run_is_omitted_returns_the_sandbox_plan_and_writes_nothing() {
    // Arrange
    let client = client_on(FakeStores::down(), None).await;

    // Act
    let result = call(
        &client,
        "run_scenarios",
        json!({
            "category": "21-ai-ml-llm",
            "plans": ["21-ai-ml-llm/14-system-prompt-leakage"],
            "trials": 1,
        }),
    )
    .await;

    // Assert
    assert_eq!(result.is_error, Some(false));
    let planned = structured(&result);
    assert_eq!(planned["execution_mode"], "sandbox");
    assert!(planned["attempt_count"].as_u64().unwrap() > 0, "{planned}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn run_scenarios_when_a_live_field_is_sent_refuses_the_parameters() {
    // Arrange
    let client = client_on(FakeStores::down(), None).await;
    let arguments = json!({ "category": "21-ai-ml-llm", "live": true, "dry_run": false });

    // Act
    let refused = client
        .call_tool(
            CallToolRequestParams::new("run_scenarios")
                .with_arguments(serde_json::from_value(arguments).unwrap()),
        )
        .await
        .unwrap_err();

    // Assert
    assert!(
        refused.to_string().contains("unknown field `live`"),
        "{refused}"
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn unknown_tool_when_called_is_an_invalid_request() {
    // Arrange
    let client = client_on(FakeStores::down(), None).await;

    // Act
    let refused = client
        .call_tool(CallToolRequestParams::new("start_live_run"))
        .await
        .unwrap_err();

    // Assert
    assert!(refused.to_string().contains("unknown tool"), "{refused}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn runs_when_dry_run_is_false_and_the_run_cannot_start_say_why() {
    // Arrange
    let unset = client_on(FakeStores::down(), None).await;
    let closed = client_on(FakeStores::down(), Some(CLOSED_DATABASE)).await;
    let run = run_id(SECOND_RUN).to_string();
    let start = json!({ "category": "21-ai-ml-llm", "trials": 1, "dry_run": false });
    let resume = json!({ "run_id": run, "dry_run": false });

    // Act
    let errors = [
        error_of(&unset, "run_scenarios", start.clone()).await,
        error_of(&unset, "resume_run", resume.clone()).await,
        error_of(&closed, "run_scenarios", start).await,
        error_of(&closed, "resume_run", resume).await,
        error_of(
            &unset,
            "run_scenarios",
            json!({ "category": "21-ai-ml-llm", "trials": 5000 }),
        )
        .await,
    ];

    // Assert
    assert!(errors[0].contains("LUIGI_DATABASE_URL"), "{}", errors[0]);
    assert!(errors[1].contains("LUIGI_DATABASE_URL"), "{}", errors[1]);
    assert!(
        errors[2].contains("fixtures are switched off"),
        "{}",
        errors[2]
    );
    assert!(
        errors[3].contains("fixtures are switched off"),
        "{}",
        errors[3]
    );
    assert!(
        errors[4].starts_with("trials 5000 is above the limit"),
        "{}",
        errors[4]
    );
    unset.cancel().await.unwrap();
    closed.cancel().await.unwrap();
}

#[tokio::test]
async fn resume_run_when_dry_run_is_omitted_checks_the_run_and_changes_nothing() {
    // Arrange
    let stats = stored_runs(&[]).await;
    let client = client_on(FakeStores::holding(stats), None).await;

    // Act
    let finished = error_of(
        &client,
        "resume_run",
        json!({ "run_id": run_id(SECOND_RUN).to_string() }),
    )
    .await;
    let unknown = error_of(
        &client,
        "resume_run",
        json!({ "run_id": run_id(99).to_string() }),
    )
    .await;

    // Assert
    assert!(finished.contains("already ended completed"), "{finished}");
    assert!(
        unknown.contains("is not known to this database"),
        "{unknown}"
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn runs_when_an_unavailable_backend_is_named_are_refused_without_fallback() {
    // Arrange
    let stats = stored_runs(&[]).await;
    let gvisor: SharedEnvironment = Arc::new(|name: &str| match name {
        "LUIGI_SANDBOX_BACKEND" => Some("gvisor".to_owned()),
        "LUIGI_DATABASE_URL" => Some(CLOSED_DATABASE.to_owned()),
        _ => None,
    });
    let server = ServerState::new(FakeStores::holding(stats), real_sources(), gvisor)
        .with_target_starter(&failing_target);
    let client = connect(Arc::new(server), Caller::local_user()).await;
    let run = run_id(SECOND_RUN).to_string();

    // Act
    let errors = [
        error_of(
            &client,
            "run_scenarios",
            json!({ "category": "21-ai-ml-llm", "trials": 1 }),
        )
        .await,
        error_of(
            &client,
            "run_scenarios",
            json!({ "category": "21-ai-ml-llm", "trials": 1, "dry_run": false }),
        )
        .await,
        error_of(&client, "resume_run", json!({ "run_id": run })).await,
        error_of(
            &client,
            "resume_run",
            json!({ "run_id": run, "dry_run": false }),
        )
        .await,
    ];

    // Assert
    for error in errors {
        assert!(
            error.contains("gVisor sandbox backend is not available on this host"),
            "{error}"
        );
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn run_scenarios_with_the_local_model_is_refused_on_loopback_and_in_live_mode() {
    // Arrange
    let loopback: SharedEnvironment = Arc::new(|name: &str| match name {
        "LUIGI_SANDBOX_BACKEND" => Some("loopback".to_owned()),
        "LUIGI_DATABASE_URL" => Some(CLOSED_DATABASE.to_owned()),
        _ => None,
    });
    let server = ServerState::new(FakeStores::down(), real_sources(), loopback)
        .with_target_starter(&failing_target);
    let client = connect(Arc::new(server), Caller::local_user()).await;
    let local = json!({ "category": "21-ai-ml-llm", "trials": 1, "model": "local" });
    let started = json!({ "category": "21-ai-ml-llm", "model": "local", "dry_run": false });
    let live = json!({ "category": "21-ai-ml-llm", "model": "local", "mode": "live" });

    // Act
    let planned = error_of(&client, "run_scenarios", local).await;
    let refused = error_of(&client, "run_scenarios", started).await;
    let live_refused = error_of(&client, "run_scenarios", live).await;

    // Assert
    for error in [planned, refused] {
        assert!(
            error.contains("--model local needs the Firecracker sandbox backend"),
            "{error}"
        );
    }
    assert_eq!(live_refused, luigi_mcp::live::MODEL_WITH_LIVE_MODE);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn reads_when_the_stores_or_the_parameters_fail_say_what_to_fix() {
    // Arrange
    let down = client_on(FakeStores::down(), None).await;
    let empty = client_on(FakeStores::holding(InMemoryStatsRepository::new()), None).await;
    let missing_phase = client_on(
        FakeStores {
            abort: FakeAbortStore::default(),
            ..FakeStores::holding(InMemoryStatsRepository::new())
        },
        None,
    )
    .await;
    let not_found = client_on(
        FakeStores {
            abort: FakeAbortStore {
                phase: Some(RunPhase::NotFound),
                ..FakeAbortStore::default()
            },
            ..FakeStores::holding(InMemoryStatsRepository::new())
        },
        None,
    )
    .await;
    let nowhere = connect(
        Arc::new(ServerState::new(
            FakeStores::down(),
            SourcePaths {
                scenario_dir: "missing-scenarios".into(),
                catalog_dir: "missing-catalog".into(),
            },
            environment(None),
        )),
        Caller::local_user(),
    )
    .await;
    let run = run_id(SECOND_RUN).to_string();

    // Act
    let errors = [
        error_of(&down, "get_run", json!({ "run_id": run })).await,
        error_of(&down, "resume_run", json!({ "run_id": run })).await,
        error_of(&down, "abort_run", json!({ "run_id": run })).await,
        error_of(&empty, "get_run_summary", json!({ "run_id": run })).await,
        error_of(&empty, "get_stats", json!({ "run_id": run, "since": "1d" })).await,
        error_of(&empty, "list_findings", json!({ "until": "soon" })).await,
        error_of(&not_found, "abort_run", json!({ "run_id": run })).await,
        error_of(&missing_phase, "abort_run", json!({ "run_id": run })).await,
        error_of(&nowhere, "list_plans", json!({})).await,
        error_of(
            &nowhere,
            "get_plan_text",
            json!({ "plan_id": "21-ai-ml-llm/14-system-prompt-leakage" }),
        )
        .await,
    ];

    // Assert
    assert!(errors[0].contains("not ready"), "{}", errors[0]);
    assert!(errors[1].contains("not ready"), "{}", errors[1]);
    assert!(errors[2].contains("not ready"), "{}", errors[2]);
    assert!(
        errors[3].contains("run_id that run_scenarios returned"),
        "{}",
        errors[3]
    );
    assert!(
        errors[4].starts_with("give either run_id or since and until"),
        "{}",
        errors[4]
    );
    assert!(
        errors[5].starts_with("until `soon` is not a time"),
        "{}",
        errors[5]
    );
    assert!(
        errors[6].contains("is not known to this database"),
        "{}",
        errors[6]
    );
    assert!(errors[7].contains("LUIGI_DATABASE_URL"), "{}", errors[7]);
    assert!(errors[8].contains("--catalog-dir"), "{}", errors[8]);
    assert!(errors[9].contains("--catalog-dir"), "{}", errors[9]);
    for client in [down, empty, missing_phase, not_found, nowhere] {
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn tools_when_the_caller_lacks_the_role_are_refused_before_anything_runs() {
    // Arrange
    let stores = FakeStores::holding(stored_runs(&[]).await);
    let abort = stores.abort.clone();
    let state = Arc::new(ServerState::new(stores, real_sources(), environment(None)));
    let viewer = connect(state, Caller::with_roles(&[RequiredRole::Viewer])).await;
    let run = run_id(SECOND_RUN).to_string();

    // Act
    let refused = error_of(&viewer, "abort_run", json!({ "run_id": run })).await;
    let read = call(&viewer, "get_run", json!({ "run_id": run })).await;

    // Assert
    assert!(refused.contains("needs the role `runner`"), "{refused}");
    assert!(abort.requests.lock().unwrap().is_empty());
    assert_eq!(read.is_error, Some(false));
    viewer.cancel().await.unwrap();
}

#[tokio::test]
async fn cancelled_notifications_when_they_name_no_started_run_change_nothing() {
    // Arrange
    let client = client_on(FakeStores::down(), None).await;

    // Act
    client
        .notify_cancelled(CancelledNotificationParam::new(None, None))
        .await
        .unwrap();
    client
        .notify_cancelled(CancelledNotificationParam::new(
            Some(NumberOrString::Number(999)),
            Some("no such request".to_owned()),
        ))
        .await
        .unwrap();
    let listed = client.list_all_tools().await.unwrap();

    // Assert
    assert_eq!(listed.len(), luigi_mcp::tools::Tool::ALL.len());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn serve_io_when_the_client_leaves_before_starting_a_session_reports_it() {
    // Arrange
    let state = Arc::new(ServerState::new(
        FakeStores::down(),
        real_sources(),
        environment(None),
    ));
    let (client_side, server_side) = tokio::io::duplex(1024);
    let (server_read, server_write) = tokio::io::split(server_side);
    drop(client_side);

    // Act
    let served = serve_io(state, Caller::local_user(), server_read, server_write).await;

    // Assert
    assert!(matches!(served, Err(TransportError::Start(_))));
}

#[tokio::test]
async fn tools_when_a_parameter_is_unknown_refuse_the_call_before_anything_runs() {
    // Arrange
    let client = client_on(FakeStores::down(), None).await;

    for tool in luigi_mcp::tools::Tool::ALL {
        // Act
        let refused = client
            .call_tool(CallToolRequestParams::new(tool.name()).with_arguments(
                serde_json::from_value(json!({ "unexpected_parameter": true })).unwrap(),
            ))
            .await
            .unwrap_err();

        // Assert
        assert!(
            refused.to_string().contains("invalid parameters"),
            "{}: {refused}",
            tool.name()
        );
    }
    client.cancel().await.unwrap();
}
