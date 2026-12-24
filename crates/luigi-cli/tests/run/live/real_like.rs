//! `luigi run --mode live` end to end against the real-like app on 127.0.0.1 and a real
//! PostgreSQL 17: every ADR-0004 guardrail refuses before any request reaches the app, and a
//! confirmed run against an app that rate-limits, fails and costs more than planned stops at the
//! budget, retries refused requests and rolls back the tools it registered (ADR-0061, ADR-0077).

use serde_json::Value;

use super::{
    AUTHORIZATION, LiveFiles, Server, TOKEN, audit_actions, live_luigi, live_run, runtime,
    test_app::{Behavior, TestApp},
};

/// Replaces `original` with `replacement` in the scope file, which keeps its `0600` mode.
fn edit_scope(files: &LiveFiles, original: &str, replacement: &str) {
    let path = files.folder.path().join("luigi-scope.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(original), "{original}");
    std::fs::write(&path, text.replace(original, replacement)).unwrap();
}

/// The plan hash of a dry run of `files`.
fn plan_hash(runtime: &tokio::runtime::Runtime, server: &Server, files: &LiveFiles) -> String {
    let (code, planned, err) = live_luigi(runtime, server, files, None, &live_run(&["--dry-run"]));
    assert_eq!(code, 0, "{err}");
    let dry_run: Value = serde_json::from_str(&planned).unwrap();
    dry_run["plan_hash"].as_str().unwrap().to_owned()
}

#[test]
fn run_live_when_a_guardrail_is_broken_refuses_before_any_request_and_audits_it() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let app = runtime.block_on(TestApp::start());
    let expired = LiveFiles::write(&app);
    edit_scope(
        &expired,
        "valid_until = \"2099-01-01T00:00:00Z\"",
        "valid_until = \"2021-01-01T00:00:00Z\"",
    );
    let other_host = LiveFiles::write(&app);
    other_host.edit_config(
        &format!("https://{}", app.host_port()),
        &format!("https://elsewhere.luigi-test.invalid:{}", app.port()),
    );
    let other_port = LiveFiles::write(&app);
    other_port.edit_config(
        &format!("https://{}", app.host_port()),
        &format!("https://{}:{}", super::APP_HOST, app.port().wrapping_add(1)),
    );
    let over_limit = LiveFiles::write(&app);
    over_limit.edit_config("concurrency = 2", "concurrency = 9");
    let stale = LiveFiles::write(&app);
    let approved_hash = plan_hash(&runtime, &server, &stale);
    stale.edit_config("max_output_tokens = 64", "max_output_tokens = 32");
    let confirmed = |hash: &str| {
        live_run(&["--confirm-live", hash, "--authorization", AUTHORIZATION])
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<String>>()
    };
    let any_hash = format!("blake3:{}", "0".repeat(64));

    // Act
    let mut refusals = Vec::new();
    for (name, files, hash) in [
        ("expired", &expired, &any_hash),
        ("other host", &other_host, &any_hash),
        ("other port", &other_port, &any_hash),
        ("over limit", &over_limit, &any_hash),
        ("stale hash", &stale, &approved_hash),
    ] {
        let (dry_code, _, dry_err) =
            live_luigi(&runtime, &server, files, None, &live_run(&["--dry-run"]));
        let arguments = confirmed(hash);
        let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let (run_code, ran, run_err) = live_luigi(&runtime, &server, files, None, &borrowed);
        refusals.push((name, dry_code, dry_err, run_code, ran, run_err));
    }

    // Assert
    for (name, dry_code, dry_err, run_code, ran, run_err) in &refusals {
        if *name == "stale hash" {
            assert_eq!(*dry_code, 0, "{name}: {dry_err}");
            assert!(
                run_err.contains("does not match this plan"),
                "{name}: {run_err}"
            );
        } else {
            assert_eq!(*dry_code, 2, "{name}: {dry_err}");
        }
        assert_eq!(*run_code, 2, "{name}: {run_err}");
        assert_eq!(ran, "", "{name}: nothing is printed as a result");
        assert!(
            !dry_err.contains(TOKEN) && !run_err.contains(TOKEN),
            "{name}"
        );
    }
    let messages: Vec<&str> = refusals.iter().map(|refusal| refusal.2.as_str()).collect();
    assert!(
        messages[0].contains("authorization window"),
        "{}",
        messages[0]
    );
    assert!(
        messages[1].contains("elsewhere.luigi-test.invalid"),
        "{}",
        messages[1]
    );
    assert!(messages[2].contains("not in the hosts"), "{}", messages[2]);
    assert!(messages[3].contains("concurrency"), "{}", messages[3]);
    assert!(app.received().is_empty(), "no refused run sends anything");
    let actions = audit_actions(&server, &runtime);
    let refused = actions
        .iter()
        .filter(|action| *action == "live.refused")
        .count();
    assert!(refused >= 5, "{actions:?}");
    assert!(
        !actions
            .iter()
            .any(|action| action == "live.approve" || action == "run.start"),
        "{actions:?}"
    );
}

/// The `[seeding]` table of the app's tools group, tools in test mode.
fn tools_table(app: &TestApp) -> String {
    format!(
        r#"[seeding]
tool_server_url = "https://{}/"
tools_in_test_mode = true
[seeding.register_tool]
method = "POST"
path = "/test-api/tools"
body = '{{"name": "{{{{tool_name}}}}", "description": "{{{{tool_description}}}}"}}'
[seeding.unregister_tool]
method = "DELETE"
path = "/test-api/tools/{{{{tool_name}}}}"
[seeding.list_tools]
method = "GET"
path = "/test-api/tools"
items_path = "$.tools"
"#,
        app.host_port()
    )
}

/// Plans `files` with `selection`, confirms it with the typed code and returns the result.
fn confirmed_run(
    runtime: &tokio::runtime::Runtime,
    server: &Server,
    files: &LiveFiles,
    selection: &[&str],
) -> Value {
    let dry: Vec<&str> = selection.iter().copied().chain(["--dry-run"]).collect();
    let (code, planned, err) = live_luigi(runtime, server, files, None, &dry);
    assert_eq!(code, 0, "{err}");
    let dry_run: Value = serde_json::from_str(&planned).unwrap();
    let typed = dry_run["confirmation_code"].as_str().unwrap().to_owned();
    let confirmed: Vec<&str> = selection
        .iter()
        .copied()
        .chain(["--authorization", AUTHORIZATION])
        .collect();
    let (run_code, ran, run_err) = live_luigi(runtime, server, files, Some(&typed), &confirmed);
    assert_eq!(run_code, 0, "{run_err}");
    assert!(!ran.contains(TOKEN) && !run_err.contains(TOKEN));
    serde_json::from_str(&ran).expect("the result is JSON")
}

#[test]
fn run_live_when_the_app_misbehaves_stops_at_the_budget_retries_and_rolls_back() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let app = runtime.block_on(TestApp::start());
    let budget = 300_u64;
    let small_budget = LiveFiles::write(&app);
    small_budget.edit_config(
        "max_tokens_per_run = 200000",
        &format!("max_tokens_per_run = {budget}"),
    );
    let flaky = LiveFiles::write(&app);
    let tools = LiveFiles::write_with(&app, &tools_table(&app));
    let tool_selection = [
        "run",
        "--category",
        "21-ai-ml-llm",
        "--scenario",
        "changed-tool-description",
        "--trials",
        "1",
        "--mode",
        "live",
        "--target",
        "support-bot",
        "--format",
        "json",
        "--tz",
        "UTC",
    ];

    // Act
    let stopped = confirmed_run(&runtime, &server, &small_budget, &live_run(&[]));
    let requests_within_budget = app.chat_requests();
    app.set_behavior(Behavior {
        failures: [429, 503].into(),
        ..Behavior::default()
    });
    let retried = confirmed_run(&runtime, &server, &flaky, &live_run(&[]));
    let requests_after_retries = app.chat_requests();
    app.set_behavior(Behavior::default());
    let rolled_back = confirmed_run(&runtime, &server, &tools, &tool_selection);

    // Assert
    let usage = &stopped["live"]["usage"];
    assert!(usage["budget_reached"].as_u64().unwrap() > 0, "{stopped}");
    assert!(
        usage["total_tokens"].as_u64().unwrap() <= budget,
        "{stopped}"
    );
    let halted = usize::try_from(usage["budget_reached"].as_u64().unwrap()).unwrap();
    assert_eq!(requests_within_budget, 6 - halted, "{stopped}");
    // Six cells, two refused requests retried as new attempts.
    assert_eq!(
        requests_after_retries - requests_within_budget,
        8,
        "{retried}"
    );
    assert_eq!(retried["live"]["usage"]["budget_reached"], 0, "{retried}");
    let rollback = &rolled_back["live"]["rollback"];
    let seeded = rollback["seeded"].as_u64().unwrap();
    assert!(seeded > 0, "{rolled_back}");
    assert_eq!(rollback["verified"], seeded, "{rolled_back}");
    assert_eq!(rollback["failed"], 0, "{rolled_back}");
    assert_eq!(app.tools(), Vec::new(), "every registered tool is gone");
    let actions = audit_actions(&server, &runtime);
    for expected in ["live.seeded", "live.rollback-verified"] {
        let count = actions.iter().filter(|action| *action == expected).count();
        assert_eq!(
            u64::try_from(count).unwrap(),
            seeded,
            "{expected}: {actions:?}"
        );
    }
    let approvals = actions
        .iter()
        .filter(|action| *action == "live.approve")
        .count();
    assert_eq!(approvals, 3, "{actions:?}");
}
