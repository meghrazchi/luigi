use std::path::PathBuf;

use serde_json::{from_value, json};

use super::*;

fn sources() -> SourcePaths {
    SourcePaths {
        scenario_dir: PathBuf::from("scenarios"),
        catalog_dir: PathBuf::from("docs/attacks"),
    }
}

fn now() -> UtcTimestamp {
    UtcTimestamp::from_unix_milliseconds(1_796_000_000_000).unwrap()
}

#[test]
fn run_scenarios_parameters_when_only_the_category_is_given_plan_a_loopback_dry_run() {
    // Act
    let parameters: RunScenariosParameters =
        from_value(json!({"category": "21-ai-ml-llm"})).unwrap();
    let is_dry_run = parameters.is_dry_run();
    let input = parameters.input(&sources());

    // Assert
    assert!(is_dry_run);
    assert_eq!(input.purpose, luigi_app::run_category::RunPurpose::Standard);
    assert_eq!(input.selection.parallel_attempts, DEFAULT_PARALLEL_ATTEMPTS);
    assert_eq!(input.sources, sources());
    assert_eq!(input.selection.category.to_string(), "21-ai-ml-llm");
}

#[test]
fn run_scenarios_parameters_when_every_field_is_given_carry_them_over() {
    // Act
    let parameters: RunScenariosParameters = from_value(json!({
        "category": "21-ai-ml-llm",
        "plans": ["21-ai-ml-llm/14-system-prompt-leakage"],
        "scenarios": ["ai-llm-system-prompt-leakage"],
        "trials": 3,
        "seed": "00000000000000ff",
        "parallel": 4,
        "dry_run": false,
    }))
    .unwrap();
    let is_dry_run = parameters.is_dry_run();
    let input = parameters.input(&sources());

    // Assert
    assert!(!is_dry_run);
    assert_eq!(input.selection.plans.len(), 1);
    assert_eq!(input.selection.scenarios.len(), 1);
    assert_eq!(input.selection.trials.map(NonZeroU32::get), Some(3));
    assert_eq!(input.selection.parallel_attempts.get(), 4);
    assert!(input.seed.is_some());
}

#[test]
fn parameters_when_an_unknown_field_such_as_live_is_sent_are_refused() {
    // Act
    let run =
        from_value::<RunScenariosParameters>(json!({"category": "21-ai-ml-llm", "live": true}));
    let resume = from_value::<ResumeRunParameters>(
        json!({"run_id": "01JD0000000000000000000000", "scope": "scope.toml"}),
    );

    // Assert
    assert!(
        run.unwrap_err()
            .to_string()
            .contains("unknown field `live`")
    );
    assert!(
        resume
            .unwrap_err()
            .to_string()
            .contains("unknown field `scope`")
    );
}

#[test]
fn list_plans_parameters_when_a_category_is_given_keep_it_and_the_folders() {
    // Act
    let input = ListPlansParameters::default().input(&sources());
    let filtered: ListPlansParameters = from_value(json!({"category": "21-ai-ml-llm"})).unwrap();
    let filtered = filtered.input(&sources());

    // Assert
    assert_eq!(input.category, None);
    assert_eq!(input.sources, sources());
    assert_eq!(
        filtered
            .category
            .map(|category| category.to_string())
            .as_deref(),
        Some("21-ai-ml-llm")
    );
}

#[test]
fn run_parameters_when_given_a_run_become_the_use_case_inputs() {
    // Arrange
    let run_id: RunId = "01JD0000000000000000000000".parse().unwrap();
    let other: RunId = "01JD0000000000000000000001".parse().unwrap();
    let attempt_id: AttemptId = "01JD0000000000000000000002".parse().unwrap();

    // Act and assert
    assert_eq!(GetRunParameters { run_id }.input().run_id, run_id);
    assert_eq!(GetRunSummaryParameters { run_id }.input().run_id, run_id);
    assert_eq!(ExportRunReportParameters { run_id }.input().run_id, run_id);
    assert_eq!(AbortRunParameters { run_id }.input().run_id, run_id);
    assert_eq!(
        GetAttemptEvidenceParameters { attempt_id }
            .input()
            .attempt_id,
        attempt_id
    );
    let compared = CompareRunsParameters {
        baseline: run_id,
        candidate: other,
        across_modes: true,
    }
    .input();
    assert_eq!(
        (compared.baseline, compared.candidate, compared.across_modes),
        (run_id, other, true)
    );
}

#[test]
fn resume_run_parameters_when_dry_run_is_omitted_only_check_with_the_default_parallelism() {
    // Arrange
    let run_id: RunId = "01JD0000000000000000000000".parse().unwrap();
    let parameters: ResumeRunParameters =
        from_value(json!({"run_id": run_id.to_string()})).unwrap();
    let resumed: ResumeRunParameters =
        from_value(json!({"run_id": run_id.to_string(), "parallel": 2, "dry_run": false})).unwrap();

    // Act and assert
    assert!(parameters.is_dry_run());
    assert!(!resumed.is_dry_run());
    let input = parameters.input(&sources());
    assert_eq!(input.parallel, DEFAULT_PARALLEL_ATTEMPTS);
    assert_eq!(input.run_id, run_id);
    assert_eq!(input.sources, sources());
    assert_eq!(resumed.input(&sources()).parallel.get(), 2);
}

#[test]
fn get_stats_parameters_when_nothing_is_given_read_the_default_window_by_technique() {
    // Act
    let input = GetStatsParameters::default().input(now()).unwrap();

    // Assert
    assert_eq!(
        input.scope,
        ReadScope::Window {
            since: DEFAULT_WINDOW.resolve(now()).unwrap(),
            until: None,
        }
    );
    assert_eq!(input.grouping, StatsGrouping::default());
    assert_eq!(input.filter, AttemptFilter::default());
}

#[test]
fn get_stats_parameters_when_filters_and_a_window_are_given_carry_them_over() {
    // Act
    let parameters: GetStatsParameters = from_value(json!({
        "since": "2d",
        "until": "1h",
        "group_by": "atlas",
        "execution_mode": "sandbox",
        "category": "21-ai-ml-llm",
        "plan": "21-ai-ml-llm/14-system-prompt-leakage",
        "target": "loopback-llm",
    }))
    .unwrap();
    let input = parameters.input(now()).unwrap();

    // Assert
    let ReadScope::Window { since, until } = input.scope else {
        panic!("expected a window");
    };
    assert!(since < now());
    assert!(until.is_some_and(|until| since < until && until < now()));
    assert_eq!(input.grouping, StatsGrouping::Atlas);
    assert_eq!(input.filter.execution_mode, Some(ExecutionMode::Sandbox));
    assert!(input.filter.category.is_some());
    assert!(input.filter.plan.is_some());
    assert!(input.filter.target.is_some());
}

#[test]
fn list_findings_parameters_when_a_run_is_given_read_only_that_run() {
    // Arrange
    let run_id: RunId = "01JD0000000000000000000000".parse().unwrap();

    // Act
    let input = ListFindingsParameters {
        run_id: Some(run_id),
        execution_mode: Some(ExecutionMode::Live),
        ..ListFindingsParameters::default()
    }
    .input(now())
    .unwrap();

    // Assert
    assert_eq!(input.scope, ReadScope::Run(run_id));
    assert_eq!(input.execution_mode, Some(ExecutionMode::Live));
}

#[test]
fn read_parameters_when_the_scope_is_wrong_name_the_parameters_not_flags() {
    // Arrange
    let run_id: RunId = "01JD0000000000000000000000".parse().unwrap();
    let both = ListFindingsParameters {
        run_id: Some(run_id),
        since: Some("1d".into()),
        until: None,
        execution_mode: None,
        triage_state: None,
    };
    let both_until = GetStatsParameters {
        run_id: Some(run_id),
        until: Some("1d".into()),
        ..GetStatsParameters::default()
    };
    let bad_since = ListFindingsParameters {
        since: Some("yesterday".into()),
        ..ListFindingsParameters::default()
    };
    let bad_until = GetStatsParameters {
        until: Some("soon".into()),
        ..GetStatsParameters::default()
    };
    let far_since = ListFindingsParameters {
        since: Some("5000000d".into()),
        ..ListFindingsParameters::default()
    };
    let far_until = ListFindingsParameters {
        until: Some("5000000d".into()),
        ..ListFindingsParameters::default()
    };

    // Act
    let errors = [
        both.input(now()).unwrap_err(),
        both_until.input(now()).unwrap_err(),
        bad_since.input(now()).unwrap_err(),
        bad_until.input(now()).unwrap_err(),
        far_since.input(now()).unwrap_err(),
        far_until.input(now()).unwrap_err(),
    ];

    // Assert
    assert_eq!(errors[0], ParameterError::RunAndWindow);
    assert_eq!(errors[1], ParameterError::RunAndWindow);
    assert!(
        errors[2]
            .to_string()
            .starts_with("since `yesterday` is not a time")
    );
    assert!(
        errors[3]
            .to_string()
            .starts_with("until `soon` is not a time")
    );
    for error in &errors[4..] {
        assert!(matches!(error, ParameterError::Window(_)));
        assert!(
            error
                .to_string()
                .ends_with("; use a shorter age for since or until")
        );
    }
    for error in &errors {
        assert!(!error.to_string().contains("--"), "{error}");
    }
}

#[test]
fn confirm_command_when_plans_scenarios_and_trials_are_given_repeats_each_flag() {
    // Arrange
    let parameters: RunScenariosParameters = from_value(json!({
        "category": "21-ai-ml-llm",
        "mode": "live",
        "target": "support-bot",
        "plans": ["21-ai-ml-llm/14-system-prompt-leakage"],
        "scenarios": ["setup-code-extraction"],
        "trials": 2,
        "parallel": 3,
    }))
    .unwrap();
    let target_id: TargetId = "support-bot".parse().unwrap();

    // Act
    let command = parameters.confirm_command(&target_id, "blake3:abc");

    // Assert
    assert_eq!(
        command,
        "luigi run --category 21-ai-ml-llm --mode live --target support-bot \
         --plan 21-ai-ml-llm/14-system-prompt-leakage --scenario setup-code-extraction \
         --trials 2 --parallel 3 --authorization <REF> --confirm-live blake3:abc"
    );
}

#[test]
fn run_scenarios_schema_when_generated_names_the_local_model_parallel_attempts() {
    // Arrange
    let expected = format!(
        "runs at most {} attempts at once",
        luigi_core::execution::run_model::LOCAL_MODEL_PARALLEL_ATTEMPTS
    );

    // Act
    let schema = serde_json::to_string(&schemars::schema_for!(RunScenariosParameters)).unwrap();

    // Assert
    assert!(schema.contains(&expected), "{schema}");
}
