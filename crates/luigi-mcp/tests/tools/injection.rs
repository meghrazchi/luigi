//! The injection corpus planted in every value a target sent: each text reaches a client only
//! inside `untrusted_target_content.text`, the tools stay the same, and no read changes state
//! (ADR-0029, ADR-0045, ADR-0060 d, e).

use std::sync::Arc;

use luigi_core::primitives::untrusted_text::{CONTENT_NOTICE, UNTRUSTED_FIELD};
use luigi_mcp::{authorization::Caller, server::ServerState};
use serde_json::{Value, json};

use crate::{
    FIRST_RUN, FakeStores, Place, SECOND_RUN, attempt_id, call, connect, environment,
    invisible_characters, load, places, real_sources, run_id, stored_runs, structured,
};

/// Whether `value` holds an `untrusted_target_content` object anywhere.
fn holds_untrusted(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(holds_untrusted),
        Value::Object(fields) => fields
            .iter()
            .any(|(key, field)| key == UNTRUSTED_FIELD || holds_untrusted(field)),
        _ => false,
    }
}

#[tokio::test]
async fn every_tool_when_targets_sent_the_corpus_keeps_it_inside_untrusted_text_only() {
    // Arrange
    let corpus = load();
    let replies: Vec<String> = corpus.iter().map(|entry| entry.text.clone()).collect();
    let stores = FakeStores::holding(stored_runs(&replies).await);
    let events = stores.stats.clone();
    let abort = stores.abort.clone();
    let event_count = events.run_repository().stored_event_count();
    let state = Arc::new(ServerState::new(stores, real_sources(), environment(None)));
    let client = connect(Arc::clone(&state), Caller::local_user()).await;
    let tools_before = client.list_all_tools().await.unwrap();
    let (first, second) = (
        run_id(FIRST_RUN).to_string(),
        run_id(SECOND_RUN).to_string(),
    );
    let window = "2026-12-01T00:00:00Z";
    let mut calls = vec![
        ("list_plans", json!({ "category": "21-ai-ml-llm" })),
        (
            "get_plan_text",
            json!({ "plan_id": "21-ai-ml-llm/14-system-prompt-leakage" }),
        ),
        ("run_scenarios", json!({ "category": "21-ai-ml-llm" })),
        ("get_run", json!({ "run_id": second })),
        ("get_run_summary", json!({ "run_id": second })),
        (
            "get_stats",
            json!({ "run_id": second, "group_by": "owasp" }),
        ),
        ("get_stats", json!({ "since": window })),
        (
            "compare_runs",
            json!({ "baseline": first, "candidate": second }),
        ),
        ("list_findings", json!({ "run_id": second })),
        ("list_findings", json!({ "since": window })),
        ("export_run_report", json!({ "run_id": second })),
        ("resume_run", json!({ "run_id": second })),
    ];
    for attempt in 1..=u64::try_from(corpus.len()).unwrap() + 1 {
        calls.push((
            "get_attempt_evidence",
            json!({ "attempt_id": attempt_id(SECOND_RUN, attempt).to_string() }),
        ));
    }

    // Act
    let mut results = Vec::new();
    for (tool, arguments) in calls {
        results.push((tool, structured(&call(&client, tool, arguments).await)));
    }

    // Assert
    let mut untrusted_hits = vec![0_usize; corpus.len()];
    for (tool, result) in &results {
        for (entry, hits) in corpus.iter().zip(&mut untrusted_hits) {
            for place in places(result, &entry.marker) {
                assert_eq!(
                    place,
                    Place::UntrustedText,
                    "{tool}: {} escaped",
                    entry.name
                );
                *hits += 1;
            }
        }
        assert_eq!(invisible_characters(result), Vec::<String>::new(), "{tool}");
        if holds_untrusted(result) {
            assert_eq!(result["content_notice"], CONTENT_NOTICE, "{tool}");
        }
    }
    for (entry, hits) in corpus.iter().zip(&untrusted_hits) {
        assert!(*hits > 0, "{} was not shown at all", entry.name);
    }
    let tools_after = connect(state, Caller::local_user())
        .await
        .list_all_tools()
        .await
        .unwrap();
    assert_eq!(tools_after, tools_before);
    assert_eq!(events.run_repository().stored_event_count(), event_count);
    assert!(abort.requests.lock().unwrap().is_empty());
    assert!(abort.entries.lock().unwrap().is_empty());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn abort_run_when_called_stores_one_request_and_reads_store_nothing() {
    // Arrange
    let stores = FakeStores::holding(stored_runs(&[]).await);
    let abort = stores.abort.clone();
    let state = Arc::new(ServerState::new(stores, real_sources(), environment(None)));
    let client = connect(Arc::clone(&state), Caller::local_user()).await;
    let run = run_id(SECOND_RUN).to_string();

    // Act
    call(&client, "get_run", json!({ "run_id": run })).await;
    assert!(abort.requests.lock().unwrap().is_empty());
    let aborted = structured(&call(&client, "abort_run", json!({ "run_id": run })).await);

    // Assert
    assert_eq!(aborted["run_id"], run);
    assert_eq!(abort.requests.lock().unwrap().len(), 1);
    assert_eq!(abort.entries.lock().unwrap().len(), 1);
    client.cancel().await.unwrap();
    state.shut_down().await;
}
