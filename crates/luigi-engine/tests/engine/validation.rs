//! Plans the executor refuses before anything is stored, including live runs.

use std::{num::NonZeroU32, sync::Arc};

use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        attempt_matrix::{AttemptMatrixSpec, ProbeVariantKey, ScenarioAxes, expand_attempt_matrix},
        mode::ExecutionMode,
        run::RunError,
        scheduling::admission::SchedulingError,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{DefenseSettingId, PlanId, ProbeId, VariantId},
        shuffle::ShuffleSeed,
    },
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

/// The matrix of the test plan with its one probe turned into a benign control.
fn benign_matrix(seed: ShuffleSeed) -> luigi_core::execution::attempt_matrix::AttemptMatrix {
    expand_attempt_matrix(
        &AttemptMatrixSpec {
            scenarios: vec![ScenarioAxes {
                scenario_id: scenario_id(0),
                probe_variants: vec![ProbeVariantKey {
                    probe_id: ProbeId::whole_scenario(),
                    variant_id: VariantId::default_variant(),
                    probe_kind: ProbeKind::Benign,
                }],
                trials: NonZeroU32::new(2).unwrap(),
                defense_settings: vec![DefenseSettingId::as_deployed()],
            }],
            targets: vec![target_id(0)],
        },
        seed,
    )
    .unwrap()
}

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
async fn execute_when_live_with_guardrails_on_a_sandbox_target_is_refused() {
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
        Err(EngineError::ExecutionModeMismatch {
            run_mode: ExecutionMode::Live,
            target_mode: ExecutionMode::Sandbox,
            ..
        })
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

/// The first scenario blueprint of a plan.
fn first_scenario(run_plan: &mut RunPlan) -> &mut luigi_engine::plan::ScenarioBlueprint {
    run_plan.resources.scenarios.first_mut().unwrap()
}

#[tokio::test]
async fn execute_when_scenario_inputs_do_not_fit_is_refused() {
    // Arrange
    let cases: Vec<(PlanChange, EngineError)> = vec![
        (
            Box::new(|run_plan| {
                first_scenario(run_plan).facts.scenario_id = scenario_id(9);
            }),
            PlanError::FactsMismatch {
                scenario_id: scenario_id(0),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| {
                first_scenario(run_plan).facts.plan_id = PlanId::new("21-ai-llm/99-other").unwrap();
            }),
            PlanError::FactsMismatch {
                scenario_id: scenario_id(0),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| {
                first_scenario(run_plan).planted_canaries = vec![
                    "LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
                    "LUIGI-CANARY-01BX5ZZKBKACTAV9WEVGEMMVRZ".to_owned(),
                ];
            }),
            PlanError::TooManyPlantedCanaries {
                scenario_id: scenario_id(0),
                count: 2,
            }
            .into(),
        ),
        (
            Box::new(|run_plan| first_scenario(run_plan).probe_turns.clear()),
            PlanError::MissingProbeTurns {
                scenario_id: scenario_id(0),
                probe_id: ProbeId::whole_scenario(),
                variant_id: VariantId::default_variant(),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| first_scenario(run_plan).defense_switches.clear()),
            PlanError::MissingDefenseSetting {
                scenario_id: scenario_id(0),
                defense_setting_id: DefenseSettingId::as_deployed(),
            }
            .into(),
        ),
        (
            Box::new(|run_plan| run_plan.matrix = benign_matrix(run_plan.matrix.seed())),
            PlanError::MissingBenignMarker {
                scenario_id: scenario_id(0),
                probe_id: ProbeId::whole_scenario(),
            }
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
