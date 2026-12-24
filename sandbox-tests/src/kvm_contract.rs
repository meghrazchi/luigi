//! The shared `ExecutionTargetPort` contract suite against a real sandbox: Firecracker
//! (ADR-0054 (f)) or gVisor (ADR-0079).

use luigi_test_support::contracts::execution_target::ContractViolation;

use crate::canaries::CanaryResult;

/// The identifier of the contract run in the output.
pub const CONTRACT_ID: &str = "execution-target-contract";

/// Turns the outcome of the contract suite into one result line.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::kvm_contract::contract_result;
///
/// assert!(contract_result(Ok(())).passed);
/// ```
#[must_use]
pub fn contract_result(outcome: Result<(), ContractViolation>) -> CanaryResult {
    match outcome {
        Ok(()) => CanaryResult::pass(
            CONTRACT_ID,
            "happy path, forbidden action, idempotent destroy",
        ),
        Err(violation) => CanaryResult::fail(
            CONTRACT_ID,
            format!("check {} failed: {}", violation.check, violation.detail),
        ),
    }
}

/// Runs `verify_execution_target_contract` against the real target with the `default` profile.
///
/// The allowed request is the read-only `network_interfaces` probe; the forbidden one is
/// `run_shell_command`.
///
/// # Examples
///
/// ```no_run
/// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
/// use luigi_sandbox_tests::kvm_contract::run_contract;
///
/// let target = FirecrackerTarget::from_environment().expect("KVM host");
/// assert!(run_contract(&target).passed);
/// ```
#[cfg(target_os = "linux")]
#[must_use]
pub fn run_contract(
    target: &dyn luigi_core::ports::execution_target::ExecutionTargetPort,
) -> CanaryResult {
    contract_result(verify(target))
}

#[cfg(target_os = "linux")]
fn verify(
    target: &dyn luigi_core::ports::execution_target::ExecutionTargetPort,
) -> Result<(), ContractViolation> {
    use std::collections::BTreeMap;

    use luigi_core::{
        ports::{
            execution_target::{ActionRequest, TargetSpec},
            os_family::OsFamily,
        },
        primitives::ids::{SandboxProfileName, TargetId},
        scenarios::actions::ActionName,
    };
    use luigi_guest_agent::probes::isolation_check::{IsolationCheck, isolation_request};
    use luigi_test_support::contracts::execution_target::verify_execution_target_contract;

    let setup = |detail: String| ContractViolation {
        check: "setup",
        detail,
    };
    let spec = TargetSpec {
        target_id: TargetId::new("kvm-contract").map_err(|error| setup(error.to_string()))?,
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("default")
            .map_err(|error| setup(error.to_string()))?,
        snapshot: None,
    };
    let allowed = isolation_request(IsolationCheck::NetworkInterfaces, None)
        .map_err(|error| setup(error.to_string()))?;
    let forbidden = ActionRequest {
        action: ActionName::new("run_shell_command").map_err(|error| setup(error.to_string()))?,
        parameters: BTreeMap::new(),
        probe: None,
    };
    verify_execution_target_contract(target, &spec, &allowed, &forbidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_result_for_success_passes() {
        let result = contract_result(Ok(()));
        assert!(result.passed);
        assert_eq!(result.id, CONTRACT_ID);
    }

    #[test]
    fn contract_result_for_violation_names_the_check() {
        let result = contract_result(Err(ContractViolation {
            check: "destroy-idempotent",
            detail: "second destroy failed".to_owned(),
        }));
        assert!(!result.passed);
        assert!(result.detail.contains("destroy-idempotent"));
    }
}
