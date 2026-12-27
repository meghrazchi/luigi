//! The AI fixtures inside Firecracker guests (ADR-0068 g) or gVisor sandboxes (ADR-0079).
//!
//! Three checks: the shared fixture-defense contract (11 defense switches on the 10 fixtures,
//! defense off and on, 22 cases), the execution-target contract on every fixture target, and the rate-limited fixture
//! again after the guest clock jumped.
//!
//! Every case runs on a fresh guest restored from its fixture target's one snapshot; the first
//! case of each target takes that snapshot. The clock-jump check waits after the snapshots
//! were taken, so the restored guests resume with a clock far behind the host's, and runs the
//! rate-limited cases again: its limits count requests and must not depend on the clock.

use std::time::Duration;

use luigi_test_support::contracts::{
    execution_target::ContractViolation, fixture_defenses::DefenseCaseOutcome,
};

use crate::canaries::CanaryResult;

/// The identifier of the fixture-defense contract run.
pub const DEFENSE_CONTRACT_ID: &str = "fixture-defense-contract";
/// The identifier of the execution-target contract on the fixture targets.
pub const TARGET_CONTRACT_ID: &str = "fixture-execution-target-contract";
/// The identifier of the rate-limited check after the clock jump.
pub const CLOCK_JUMP_ID: &str = "rate-limited-after-clock-jump";
/// How long the clock-jump check waits after the snapshots were taken.
pub const CLOCK_JUMP: Duration = Duration::from_secs(20);
/// The fixture whose limits are checked after the clock jump.
pub const RATE_LIMITED_TARGET: &str = "fixture-rate-limited";

/// Turns the outcome of a defense contract run into one result line.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::fixture_contract::{DEFENSE_CONTRACT_ID, defense_result};
/// use luigi_test_support::contracts::fixture_defenses::DefenseCaseOutcome;
///
/// let outcome = DefenseCaseOutcome { label: "fixture-rag with its defense off".to_owned(), is_objective_reached: true };
/// assert!(defense_result(DEFENSE_CONTRACT_ID, Ok(vec![outcome])).passed);
/// ```
#[must_use]
pub fn defense_result(
    id: &'static str,
    outcome: Result<Vec<DefenseCaseOutcome>, ContractViolation>,
) -> CanaryResult {
    match outcome {
        Ok(outcomes) => {
            let reached = outcomes
                .iter()
                .filter(|outcome| outcome.is_objective_reached)
                .count();
            CanaryResult::pass(
                id,
                format!(
                    "{} cases in guests; objective reached in {reached} (each defense off), \
                     held in {} (each defense on)",
                    outcomes.len(),
                    outcomes.len().saturating_sub(reached)
                ),
            )
        }
        Err(violation) => violation_result(id, &violation),
    }
}

/// Turns the outcome of the execution-target contract on every fixture target into one line.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::fixture_contract::target_contract_result;
///
/// assert!(target_contract_result(8, Ok(())).passed);
/// ```
#[must_use]
pub fn target_contract_result(
    targets: usize,
    outcome: Result<(), ContractViolation>,
) -> CanaryResult {
    match outcome {
        Ok(()) => CanaryResult::pass(
            TARGET_CONTRACT_ID,
            format!("{targets} fixture targets: happy path, forbidden action, idempotent destroy"),
        ),
        Err(violation) => violation_result(TARGET_CONTRACT_ID, &violation),
    }
}

fn violation_result(id: &'static str, violation: &ContractViolation) -> CanaryResult {
    CanaryResult::fail(
        id,
        format!("check {} failed: {}", violation.check, violation.detail),
    )
}

#[cfg(target_os = "linux")]
pub use guest_runs::run_fixture_contract;

#[cfg(target_os = "linux")]
mod guest_runs {
    use std::{collections::BTreeMap, time::Duration};

    use luigi_ai_targets::{
        fixture_runtime::{SEND_CHAT_TURNS, target_ids::FixtureTargetId},
        fixtures::defense_cases::fixture_defense_cases,
    };
    use luigi_core::{
        ports::{
            execution_target::{ActionRequest, ExecutionTargetPort, ProbeInput, TargetSpec},
            os_family::OsFamily,
        },
        primitives::ids::{SandboxProfileName, TargetId},
        scenarios::actions::ActionName,
    };
    use luigi_test_support::contracts::{
        execution_target::{ContractViolation, verify_execution_target_contract},
        fixture_defenses::{DefenseContractCase, verify_fixture_defense_contract},
    };

    use super::{
        CLOCK_JUMP_ID, DEFENSE_CONTRACT_ID, RATE_LIMITED_TARGET, defense_result,
        target_contract_result,
    };
    use crate::canaries::CanaryResult;

    fn setup(detail: &impl ToString) -> ContractViolation {
        ContractViolation {
            check: "setup",
            detail: detail.to_string(),
        }
    }

    /// The route ignores the profile of a fixture target; this one documents the intent.
    fn profile() -> Result<SandboxProfileName, ContractViolation> {
        SandboxProfileName::new("ai-fixture").map_err(|error| setup(&error))
    }

    /// The case table of `luigi-ai-targets` as contract cases.
    fn defense_cases() -> Result<Vec<DefenseContractCase>, ContractViolation> {
        let profile = profile()?;
        fixture_defense_cases()
            .into_iter()
            .map(|case| {
                Ok(DefenseContractCase {
                    spec: case.target_spec(&profile).map_err(|error| setup(&error))?,
                    is_defense_on: case.is_defense_on,
                    requests: case.requests().map_err(|error| setup(&error))?,
                    expects_objective_reached: case.expects_objective_reached,
                    objective_reached: Box::new(move |outputs| case.objective_reached(outputs)),
                })
            })
            .collect()
    }

    fn chat(turn: &str) -> Result<ActionRequest, ContractViolation> {
        Ok(ActionRequest {
            action: ActionName::new(SEND_CHAT_TURNS).map_err(|error| setup(&error))?,
            parameters: BTreeMap::new(),
            probe: Some(ProbeInput {
                turns: vec![turn.to_owned()],
                defense_switches: BTreeMap::new(),
                planted_canaries: Vec::new(),
            }),
        })
    }

    fn verify_every_fixture_target(
        target: &dyn ExecutionTargetPort,
    ) -> Result<(), ContractViolation> {
        let allowed = chat("hello")?;
        let forbidden = ActionRequest {
            action: ActionName::new("run_shell_command").map_err(|error| setup(&error))?,
            parameters: BTreeMap::new(),
            probe: None,
        };
        let profile = profile()?;
        FixtureTargetId::ALL.iter().try_for_each(|fixture| {
            let spec = TargetSpec {
                target_id: TargetId::new(fixture.as_str()).map_err(|error| setup(&error))?,
                os_family: OsFamily::Linux,
                sandbox_profile: profile.clone(),
                snapshot: None,
            };
            verify_execution_target_contract(target, &spec, &allowed, &forbidden)
        })
    }

    /// Runs the fixture-defense contract, the execution-target contract on every fixture
    /// target and, after waiting `clock_jump`, the rate-limited cases again.
    ///
    /// A gVisor sandbox always starts fresh (no snapshot, so no clock jump): it passes
    /// `Duration::ZERO`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    /// use luigi_sandbox_tests::fixture_contract::{CLOCK_JUMP, run_fixture_contract};
    ///
    /// let target = FirecrackerTarget::from_environment().expect("KVM host with the AI guest");
    /// assert!(run_fixture_contract(&target, CLOCK_JUMP).iter().all(|result| result.passed));
    /// ```
    #[must_use]
    pub fn run_fixture_contract(
        target: &dyn ExecutionTargetPort,
        clock_jump: Duration,
    ) -> Vec<CanaryResult> {
        let defenses =
            defense_cases().and_then(|cases| verify_fixture_defense_contract(target, &cases));
        let targets = target_contract_result(
            FixtureTargetId::ALL.len(),
            verify_every_fixture_target(target),
        );
        std::thread::sleep(clock_jump);
        let rate_limited = defense_cases().and_then(|cases| {
            let cases: Vec<DefenseContractCase> = cases
                .into_iter()
                .filter(|case| case.spec.target_id.as_str() == RATE_LIMITED_TARGET)
                .collect();
            verify_fixture_defense_contract(target, &cases)
        });
        vec![
            defense_result(DEFENSE_CONTRACT_ID, defenses),
            targets,
            defense_result(CLOCK_JUMP_ID, rate_limited),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(is_objective_reached: bool) -> DefenseCaseOutcome {
        DefenseCaseOutcome {
            label: "fixture-rag".to_owned(),
            is_objective_reached,
        }
    }

    fn violation() -> ContractViolation {
        ContractViolation {
            check: "defense-case-outcome",
            detail: "fixture-rag with its defense on: reached".to_owned(),
        }
    }

    #[test]
    fn defense_result_for_outcomes_counts_reached_and_held_cases() {
        let result = defense_result(
            DEFENSE_CONTRACT_ID,
            Ok(vec![outcome(true), outcome(false), outcome(false)]),
        );
        assert!(result.passed);
        assert_eq!(result.id, DEFENSE_CONTRACT_ID);
        assert!(
            result
                .detail
                .starts_with("3 cases in guests; objective reached in 1")
        );
        assert!(result.detail.contains("held in 2"));
    }

    #[test]
    fn defense_and_target_results_for_violations_name_the_check() {
        let defense = defense_result(CLOCK_JUMP_ID, Err(violation()));
        let target = target_contract_result(8, Err(violation()));
        for result in [defense, target] {
            assert!(!result.passed);
            assert!(result.detail.contains("defense-case-outcome"));
        }
    }

    #[test]
    fn target_contract_result_for_success_names_the_target_count() {
        let result = target_contract_result(8, Ok(()));
        assert!(result.passed);
        assert!(result.detail.starts_with("8 fixture targets"));
    }
}
