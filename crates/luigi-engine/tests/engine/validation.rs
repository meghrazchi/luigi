//! Plans the executor refuses before anything is stored, including live runs.

use std::sync::Arc;

use luigi_core::{
    execution::{mode::ExecutionMode, run::RunError, scheduling::admission::SchedulingError},
    primitives::{content_hash::ContentHash, shuffle::ShuffleSeed},
};
use luigi_engine::{
    control::RunControl,
    error::{EngineError, PlanError},
    plan::RunPlan,
};
use luigi_test_support::fakes::judge::ScriptedJudge;

use super::{
    Harness, Shape, TestTarget, blueprint, fast_config, fast_limits, plan, scenario_id,
    target_blueprint, target_id,
};

/// A change that breaks a plan.
type PlanChange = Box<dyn FnOnce(&mut RunPlan)>;

/// Executes `change(plan)` and returns the result; nothing may be stored.
async fn execute_changed(change: impl FnOnce(&mut RunPlan)) -> Result<(), EngineError> {
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let mut run_plan = plan(Shape::new(1, 2, 1), harness.run_id());
    change(&mut run_plan);
    let result = executor
        .execute(run_plan, &RunControl::default())
        .await
        .map(drop);
    assert_eq!(harness.repository.inner.stored_event_count(), 0);
    assert_eq!(target.created(), 0);
    assert_eq!(harness.audit_log.actions(), Vec::<String>::new());
    result
}

#[tokio::test]
async fn execute_when_live_with_guardrails_is_refused() {
    // Arrange and Act
    let result = execute_changed(|run_plan| {
        run_plan.start.execution_mode = ExecutionMode::Live;
        run_plan.start.scope_hash = Some(ContentHash::of_bytes(b"scope"));
        run_plan.start.approved_plan_hash = Some(ContentHash::of_bytes(b"plan"));
        run_plan.start.authorization_reference = Some("ticket-7".to_owned());
    })
    .await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::LiveModeNotAvailable { .. })
    ));
}

#[tokio::test]
async fn execute_when_live_without_guardrails_is_refused() {
    // Arrange and Act
    let result =
        execute_changed(|run_plan| run_plan.start.execution_mode = ExecutionMode::Live).await;

    // Assert
    assert_eq!(
        result,
        Err(EngineError::Run(RunError::LiveRunMissingGuardrail {
            field: "scope_hash"
        }))
    );
}

#[tokio::test]
async fn execute_when_the_plan_does_not_fit_is_refused() {
    // Arrange
    let cases: Vec<(PlanChange, EngineError)> = vec![
        (
            Box::new(|run_plan| run_plan.start.scheduled_attempt_count = 5),
            PlanError::AttemptCountMismatch {
                planned: 5,
                matrix: 2,
            }
            .into(),
        ),
        (
            Box::new(|run_plan| run_plan.start.shuffle_seed = ShuffleSeed::new(1)),
            PlanError::SeedMismatch {
                run_seed: ShuffleSeed::new(1),
                matrix_seed: ShuffleSeed::new(42),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| run_plan.resources.scenarios.push(blueprint(0))),
            PlanError::DuplicateScenario {
                scenario_id: scenario_id(0),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| run_plan.resources.scenarios.clear()),
            PlanError::MissingScenario {
                scenario_id: scenario_id(0),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| {
                run_plan.resources.targets = vec![target_blueprint(1, fast_limits(1))];
            }),
            PlanError::MissingTarget {
                target_id: target_id(0),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| {
                run_plan
                    .resources
                    .targets
                    .push(target_blueprint(0, fast_limits(1)));
            }),
            PlanError::Scheduling(SchedulingError::DuplicateTarget {
                target_id: target_id(0),
            })
            .into(),
        ),
    ];

    for (change, expected) in cases {
        // Act
        let result = execute_changed(change).await;

        // Assert
        assert_eq!(result, Err(expected));
    }
}
