//! `triage_finding` and `get_finding_triage` on in-memory stores (ADR-0066 b).

use std::sync::Arc;

use luigi_app::roles::RequiredRole;
use luigi_mcp::{authorization::Caller, server::ServerState};
use serde_json::json;

use crate::{
    FakeStores, SECOND_RUN, call, connect, environment, real_sources, run_id, stored_runs,
    structured,
};

/// The finding of the stored runs.
const KEY: &str = "21-ai-ml-llm~01-direct-prompt-injection~instruction-override";

#[tokio::test]
async fn triage_finding_when_an_analyst_accepts_a_risk_stores_it_and_every_view_shows_it() {
    // Arrange
    let stores = FakeStores::holding(stored_runs(&["leaked".to_owned()]).await);
    let state = Arc::new(ServerState::new(stores, real_sources(), environment(None)));
    let client = connect(Arc::clone(&state), Caller::local_user()).await;

    // Act
    let changed = call(
        &client,
        "triage_finding",
        json!({ "finding_key": KEY, "state": "accepted-risk", "reason": "Vendor fix due in Q1." }),
    )
    .await;
    let history = call(&client, "get_finding_triage", json!({ "finding_key": KEY })).await;
    let listed = call(
        &client,
        "list_findings",
        json!({ "run_id": run_id(SECOND_RUN).to_string(), "triage_state": "accepted-risk" }),
    )
    .await;

    // Assert
    let changed = structured(&changed);
    assert_eq!(changed["record"]["state"], "accepted-risk");
    assert_eq!(changed["record"]["actor"], "alice");
    assert_eq!(changed["record"]["reason"], "Vendor fix due in Q1.");
    assert_eq!(changed["audit"]["sequence"], 1);
    let history = structured(&history);
    assert_eq!(history["triage"]["state"], "accepted-risk");
    assert_eq!(history["history"].as_array().map(Vec::len), Some(1));
    let listed = structured(&listed);
    assert_eq!(listed["open_findings"], 0);
    assert_eq!(listed["findings"][0]["triage_state"], "accepted-risk");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn triage_finding_when_the_input_or_the_stores_are_wrong_says_what_to_fix() {
    // Arrange
    let stored = FakeStores::holding(stored_runs(&["leaked".to_owned()]).await);
    let client = connect(
        Arc::new(ServerState::new(stored, real_sources(), environment(None))),
        Caller::local_user(),
    )
    .await;
    let down = connect(
        Arc::new(ServerState::new(
            FakeStores::down(),
            real_sources(),
            environment(None),
        )),
        Caller::local_user(),
    )
    .await;
    let viewer = connect(
        Arc::new(ServerState::new(
            FakeStores::down(),
            real_sources(),
            environment(None),
        )),
        Caller::with_roles(&[RequiredRole::Viewer]),
    )
    .await;
    let attempts = [
        (&client, json!({ "finding_key": "nope", "state": "fixed" })),
        (
            &client,
            json!({ "finding_key": KEY, "state": "fixed", "reason": "a\u{1b}b" }),
        ),
        (
            &client,
            json!({ "finding_key": KEY, "state": "false-positive" }),
        ),
        (
            &client,
            json!({ "finding_key": KEY, "state": "fixed", "execution_mode": "live" }),
        ),
        (&down, json!({ "finding_key": KEY, "state": "fixed" })),
        (&viewer, json!({ "finding_key": KEY, "state": "fixed" })),
    ];

    // Act
    let mut errors = Vec::new();
    for (session, arguments) in attempts {
        let result = call(session, "triage_finding", arguments).await;
        assert_eq!(result.is_error, Some(true));
        errors.push(structured(&result)["error"].as_str().unwrap().to_owned());
    }
    let bad_read = call(
        &client,
        "get_finding_triage",
        json!({ "finding_key": "nope" }),
    )
    .await;

    // Assert
    assert!(
        errors[0].starts_with("finding_key `nope` is not a finding key"),
        "{}",
        errors[0]
    );
    assert!(
        errors[1].starts_with("reason holds a control"),
        "{}",
        errors[1]
    );
    assert!(
        errors[2].contains("pass their words as reason"),
        "{}",
        errors[2]
    );
    assert!(errors[3].contains("in live attempts"), "{}", errors[3]);
    assert!(errors[4].contains("not ready"), "{}", errors[4]);
    assert!(
        errors[5].contains("needs the role `analyst`"),
        "{}",
        errors[5]
    );
    assert_eq!(bad_read.is_error, Some(true));
    for session in [client, down, viewer] {
        session.cancel().await.unwrap();
    }
}
