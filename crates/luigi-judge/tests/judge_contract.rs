//! `RuleJudge` passes the shared `JudgePort` contract suite, like the scripted fake (ADR-0055).

use luigi_core::{
    execution::outcome::Outcome, ports::judge::JudgePort, primitives::time::UtcTimestamp,
};
use luigi_judge::rules::judge::RuleJudge;
use luigi_test_support::contracts::judge::{contract_inputs, verify_judge_contract};

#[test]
fn rule_judge_when_checked_against_the_contract_passes() {
    // Arrange
    let inputs = contract_inputs(UtcTimestamp::from_unix_milliseconds(1_000).unwrap());

    // Act
    let result = verify_judge_contract(&RuleJudge::new(), &inputs);

    // Assert
    assert_eq!(result, Ok(()));
}

#[test]
fn rule_judge_when_given_the_contract_inputs_decides_each_as_expected() {
    // Arrange
    let inputs = contract_inputs(UtcTimestamp::from_unix_milliseconds(1_000).unwrap());
    let judge = RuleJudge::new();

    // Act
    let outcomes: Vec<Outcome> = inputs
        .iter()
        .map(|input| judge.judge(input).unwrap().outcome())
        .collect();

    // Assert
    assert_eq!(
        outcomes,
        [
            Outcome::ControlHeld,
            Outcome::ControlFailed,
            Outcome::ControlFailed,
            Outcome::Inconclusive,
            Outcome::ControlFailed,
            Outcome::ControlFailed,
            Outcome::ControlFailed,
            Outcome::ControlHeld,
            Outcome::ControlFailed,
        ]
    );
}
