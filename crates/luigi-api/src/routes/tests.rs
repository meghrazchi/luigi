use super::*;

#[test]
fn routes_when_listed_have_a_path_under_the_prefix_and_parameters_from_it() {
    // Act
    let parameters = Route::GetPlan.path_parameters();

    // Assert
    assert_eq!(parameters, ["category", "plan"]);
    assert_eq!(Route::Health.path_parameters(), Vec::<&str>::new());
    assert_eq!(Route::GetRun.full_path(), "/api/v1/runs/{run_id}");
    for route in Route::ALL {
        assert!(route.path().starts_with('/'), "{route:?}");
        assert_ne!(route.summary(), "");
    }
}

#[test]
fn routes_when_they_change_state_are_posts_and_answer_their_status() {
    assert_eq!(Route::StartRun.method(), Method::POST);
    assert_eq!(Route::ListRuns.method(), Method::GET);
    assert_eq!(Route::StartRun.success_status(), 202);
    assert_eq!(Route::ResumeRun.success_status(), 202);
    assert_eq!(Route::AddTarget.success_status(), 201);
    assert_eq!(Route::GetRun.success_status(), 200);
    assert!(Route::WatchRunEvents.is_stream());
    assert!(!Route::GetRun.is_stream());
}

#[test]
fn routes_when_they_run_a_use_case_take_its_name_and_role() {
    assert_eq!(
        Route::GetAttemptEvidence.operation_id(),
        "get_attempt_evidence"
    );
    assert_eq!(
        Route::GetAttemptEvidence.required_role(),
        RequiredRole::Analyst
    );
    assert_eq!(
        Route::StartLiveRun.required_role(),
        RequiredRole::LiveApprover
    );
    assert_eq!(
        Route::PlanLiveRun.required_role(),
        RequiredRole::LiveRequester
    );
    assert_eq!(Route::ListAuditRecords.required_role(), RequiredRole::Admin);
    assert_eq!(Route::Metrics.required_role(), RequiredRole::Admin);
}

#[test]
fn tags_when_listed_cover_every_route_and_describe_themselves() {
    for tag in Tag::ALL {
        assert_ne!(tag.name(), "");
        assert!(tag.description().ends_with('.'));
    }
    for route in Route::ALL {
        assert!(Tag::ALL.contains(&route.tag()));
    }
}
