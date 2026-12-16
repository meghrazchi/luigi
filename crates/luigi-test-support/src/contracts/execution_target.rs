//! The contract suite for `ExecutionTargetPort`.
//!
//! Every real adapter in `luigi-sandbox` (Phase 2b) must pass the same suite in its own tests,
//! next to the in-memory fake, so that all adapters behave alike (ADR-0052).

use std::fmt;

use luigi_core::ports::{
    execution_target::{
        ActionRequest, DestroyOutcome, ExecutionTargetError, ExecutionTargetPort, TargetSpec,
    },
    os_family::OsFamily,
    target_lifecycle::{Created, Running, TargetHandle},
};

/// A broken port contract: which check failed and why.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::execution_target::ContractViolation;
///
/// let violation = ContractViolation {
///     check: "destroy-idempotent",
///     detail: "second destroy did not report AlreadyGone".to_owned(),
/// };
/// assert!(violation.to_string().contains("destroy-idempotent"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractViolation {
    /// The name of the failed check.
    pub check: &'static str,
    /// What went wrong.
    pub detail: String,
}

impl fmt::Display for ContractViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "execution target contract violated by check `{}`: {}",
            self.check, self.detail
        )
    }
}

impl std::error::Error for ContractViolation {}

/// Builds the error mapper of one check.
fn failed_in(check: &'static str) -> impl Fn(ExecutionTargetError) -> ContractViolation {
    move |error| ContractViolation {
        check,
        detail: error.to_string(),
    }
}

/// Builds a violation for a check whose operation succeeded but gave a wrong result.
fn wrong_result(check: &'static str, detail: &str) -> ContractViolation {
    ContractViolation {
        check,
        detail: detail.to_owned(),
    }
}

/// Creates, boots and starts one instance.
fn start_instance(
    port: &dyn ExecutionTargetPort,
    spec: &TargetSpec,
    check: &'static str,
) -> Result<TargetHandle<Running>, ContractViolation> {
    let map = failed_in(check);
    let created = port.create(spec).map_err(&map)?;
    let booted = port.boot(created).map_err(&map)?;
    port.start(booted).map_err(&map)
}

/// Runs the contract suite against `port`, in this order:
///
/// 1. the happy path create, boot, start, execute (allowed), collect, destroy;
/// 2. a non-allowlisted action is rejected with `ActionNotAllowlisted`;
/// 3. destroy is idempotent (the second call returns `AlreadyGone`);
/// 4. destroy works on a target that was only created;
/// 5. an unsupported OS family (Windows) is rejected, when the port does not claim it.
///
/// `spec` must describe a Linux target. `allowed_request` must be on the port's allowlist and
/// `forbidden_request` must not be.
///
/// # Errors
///
/// Returns the first [`ContractViolation`].
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use luigi_core::ports::{execution_target::{ActionRequest, TargetSpec}, os_family::OsFamily};
/// use luigi_core::primitives::ids::{SandboxProfileName, TargetId};
/// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
/// use luigi_test_support::contracts::execution_target::verify_execution_target_contract;
/// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
/// use luigi_test_support::sequential_id_source::SequentialIdSource;
///
/// let port = InMemoryExecutionTarget::new(
///     Arc::new(SequentialIdSource::new(1)),
///     ActionAllowlist::standard(),
/// );
/// let spec = TargetSpec {
///     target_id: TargetId::new("demo")?,
///     os_family: OsFamily::Linux,
///     sandbox_profile: SandboxProfileName::new("default")?,
///     snapshot: None,
/// };
/// let request = |name: &str| -> Result<ActionRequest, luigi_core::scenarios::actions::ActionNameError> {
///     Ok(ActionRequest { action: ActionName::new(name)?, parameters: BTreeMap::new(), probe: None })
/// };
/// verify_execution_target_contract(
///     &port,
///     &spec,
///     &request("send_chat_turns")?,
///     &request("run_shell_command")?,
/// )?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn verify_execution_target_contract(
    port: &dyn ExecutionTargetPort,
    spec: &TargetSpec,
    allowed_request: &ActionRequest,
    forbidden_request: &ActionRequest,
) -> Result<(), ContractViolation> {
    check_happy_path(port, spec, allowed_request)?;
    check_forbidden_action(port, spec, forbidden_request)?;
    check_destroy_idempotent(port, spec)?;
    check_destroy_after_create_only(port, spec)?;
    check_unsupported_os_family(port, spec)
}

/// Check 1: the full lifecycle works and reports the executed action.
fn check_happy_path(
    port: &dyn ExecutionTargetPort,
    spec: &TargetSpec,
    allowed_request: &ActionRequest,
) -> Result<(), ContractViolation> {
    const CHECK: &str = "happy-path";
    let map = failed_in(CHECK);
    let running = start_instance(port, spec, CHECK)?;
    let report = port.execute(&running, allowed_request).map_err(&map)?;
    if report.action != allowed_request.action {
        return Err(wrong_result(CHECK, "the report names a different action"));
    }
    let collected = port.collect(running).map_err(&map)?;
    match port
        .destroy(&collected.handle.instance_id())
        .map_err(&map)?
    {
        DestroyOutcome::Destroyed(_) => Ok(()),
        DestroyOutcome::AlreadyGone => Err(wrong_result(CHECK, "destroy reported AlreadyGone")),
    }
}

/// Check 2: a forbidden action is rejected as not allowlisted.
fn check_forbidden_action(
    port: &dyn ExecutionTargetPort,
    spec: &TargetSpec,
    forbidden_request: &ActionRequest,
) -> Result<(), ContractViolation> {
    const CHECK: &str = "forbidden-action";
    let running = start_instance(port, spec, CHECK)?;
    let outcome = port.execute(&running, forbidden_request);
    port.destroy(&running.instance_id())
        .map_err(failed_in(CHECK))?;
    match outcome {
        Err(ExecutionTargetError::ActionNotAllowlisted { .. }) => Ok(()),
        Err(other) => Err(wrong_result(
            CHECK,
            &format!("expected ActionNotAllowlisted, got: {other}"),
        )),
        Ok(_) => Err(wrong_result(CHECK, "a non-allowlisted action was executed")),
    }
}

/// Check 3: destroying twice reports `AlreadyGone` the second time.
fn check_destroy_idempotent(
    port: &dyn ExecutionTargetPort,
    spec: &TargetSpec,
) -> Result<(), ContractViolation> {
    const CHECK: &str = "destroy-idempotent";
    let map = failed_in(CHECK);
    let running = start_instance(port, spec, CHECK)?;
    let instance_id = running.instance_id();
    port.destroy(&instance_id).map_err(&map)?;
    match port.destroy(&instance_id).map_err(&map)? {
        DestroyOutcome::AlreadyGone => Ok(()),
        DestroyOutcome::Destroyed(_) => Err(wrong_result(
            CHECK,
            "the second destroy did not report AlreadyGone",
        )),
    }
}

/// Check 4: a target that was only created can still be destroyed.
fn check_destroy_after_create_only(
    port: &dyn ExecutionTargetPort,
    spec: &TargetSpec,
) -> Result<(), ContractViolation> {
    const CHECK: &str = "destroy-after-create";
    let map = failed_in(CHECK);
    let created: TargetHandle<Created> = port.create(spec).map_err(&map)?;
    match port.destroy(&created.instance_id()).map_err(&map)? {
        DestroyOutcome::Destroyed(_) => Ok(()),
        DestroyOutcome::AlreadyGone => Err(wrong_result(
            CHECK,
            "a created-only target was reported as already gone",
        )),
    }
}

/// Check 5: Windows is rejected unless the port claims to support it.
fn check_unsupported_os_family(
    port: &dyn ExecutionTargetPort,
    spec: &TargetSpec,
) -> Result<(), ContractViolation> {
    const CHECK: &str = "unsupported-os-family";
    if port.supported_os_families().contains(&OsFamily::Windows) {
        return Ok(());
    }
    let windows_spec = TargetSpec {
        os_family: OsFamily::Windows,
        ..spec.clone()
    };
    match port.create(&windows_spec) {
        Err(ExecutionTargetError::OsFamilyUnsupported { .. }) => Ok(()),
        Err(other) => Err(wrong_result(
            CHECK,
            &format!("expected OsFamilyUnsupported, got: {other}"),
        )),
        Ok(_) => Err(wrong_result(CHECK, "a Windows target was created")),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex, PoisonError},
    };

    use luigi_core::{
        ports::{
            execution_target::{
                ActionExit, ActionReport, ActionRequest, CollectedTarget, DestroyOutcome,
                ExecutionTargetError, ExecutionTargetPort, TargetSpec,
            },
            os_family::OsFamily,
            target_lifecycle::{Booted, Created, Running, TargetHandle},
        },
        primitives::ids::{SandboxProfileName, TargetId, TargetInstanceId},
        scenarios::actions::{ActionAllowlist, ActionName},
    };

    use super::{ContractViolation, verify_execution_target_contract};
    use crate::{
        fakes::execution_target::InMemoryExecutionTarget, sequential_id_source::SequentialIdSource,
    };

    const FORBIDDEN: &str = "run_shell_command";

    /// A deliberate misbehaviour of the wrapped fake.
    #[derive(Clone, Copy)]
    enum Fault {
        /// Behave correctly.
        None,
        /// Fail one operation on its n-th call (counted from 1).
        FailAt(&'static str, usize),
        /// Execute the forbidden action instead of refusing it.
        ForbiddenRuns,
        /// Refuse the forbidden action with the wrong error.
        ForbiddenWrongError,
        /// Report a different action than the one executed.
        WrongReportedAction,
        /// Report `Destroyed` on every destroy call.
        DestroyNeverGone,
        /// Report `AlreadyGone` on every destroy call.
        DestroyAlwaysGone,
        /// Report `AlreadyGone` for instances that were only created.
        CreatedOnlyGone,
        /// Create Windows targets instead of refusing them.
        CreatesWindows,
        /// Claim to support Windows.
        ClaimsWindows,
    }

    struct FaultyPort {
        inner: InMemoryExecutionTarget,
        fault: Fault,
        calls: Mutex<BTreeMap<&'static str, usize>>,
    }

    impl FaultyPort {
        fn new(fault: Fault) -> Self {
            Self {
                inner: InMemoryExecutionTarget::new(
                    Arc::new(SequentialIdSource::new(1)),
                    ActionAllowlist::standard(),
                ),
                fault,
                calls: Mutex::new(BTreeMap::new()),
            }
        }

        fn should_fail(&self, operation: &'static str) -> Result<(), ExecutionTargetError> {
            let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
            let count = calls.entry(operation).or_default();
            *count = count.saturating_add(1);
            let current = *count;
            drop(calls);
            match self.fault {
                Fault::FailAt(target, call) if target == operation && call == current => {
                    Err(ExecutionTargetError::Unavailable {
                        reason: "injected".to_owned(),
                    })
                }
                _ => Ok(()),
            }
        }
    }

    impl ExecutionTargetPort for FaultyPort {
        fn supported_os_families(&self) -> &[OsFamily] {
            match self.fault {
                Fault::ClaimsWindows => &[OsFamily::Linux, OsFamily::Windows],
                _ => &[OsFamily::Linux],
            }
        }

        fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
            self.should_fail("create")?;
            if matches!(self.fault, Fault::CreatesWindows) && spec.os_family == OsFamily::Windows {
                return Ok(TargetHandle::new(
                    TargetInstanceId::from_ulid(ulid::Ulid::from_parts(3, 3)),
                    spec.target_id.clone(),
                    spec.os_family,
                ));
            }
            self.inner.create(spec)
        }

        fn boot(
            &self,
            target: TargetHandle<Created>,
        ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
            self.should_fail("boot")?;
            self.inner.boot(target)
        }

        fn start(
            &self,
            target: TargetHandle<Booted>,
        ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
            self.should_fail("start")?;
            self.inner.start(target)
        }

        fn execute(
            &self,
            target: &TargetHandle<Running>,
            request: &ActionRequest,
        ) -> Result<ActionReport, ExecutionTargetError> {
            self.should_fail("execute")?;
            let report = |name: &str| ActionReport {
                action: ActionName::new(name).unwrap(),
                exit: ActionExit::Succeeded,
                outputs: Vec::new(),
            };
            match self.fault {
                Fault::ForbiddenRuns if request.action.as_str() == FORBIDDEN => {
                    Ok(report(FORBIDDEN))
                }
                Fault::ForbiddenWrongError if request.action.as_str() == FORBIDDEN => {
                    Err(ExecutionTargetError::Unavailable {
                        reason: "wrong".to_owned(),
                    })
                }
                Fault::WrongReportedAction => Ok(report("wrong_action")),
                _ => self.inner.execute(target, request),
            }
        }

        fn collect(
            &self,
            target: TargetHandle<Running>,
        ) -> Result<CollectedTarget, ExecutionTargetError> {
            self.should_fail("collect")?;
            self.inner.collect(target)
        }

        fn destroy(
            &self,
            instance_id: &TargetInstanceId,
        ) -> Result<DestroyOutcome, ExecutionTargetError> {
            self.should_fail("destroy")?;
            let fresh = || {
                DestroyOutcome::Destroyed(
                    TargetHandle::new(
                        *instance_id,
                        TargetId::new("demo").unwrap(),
                        OsFamily::Linux,
                    )
                    .into_destroyed(),
                )
            };
            match self.fault {
                Fault::DestroyNeverGone => Ok(fresh()),
                Fault::DestroyAlwaysGone => Ok(DestroyOutcome::AlreadyGone),
                Fault::CreatedOnlyGone
                    if self.inner.stage_of(instance_id)
                        == Some(luigi_core::ports::target_lifecycle::LifecycleStage::Created) =>
                {
                    Ok(DestroyOutcome::AlreadyGone)
                }
                _ => self.inner.destroy(instance_id),
            }
        }
    }

    fn spec() -> TargetSpec {
        TargetSpec {
            target_id: TargetId::new("demo").unwrap(),
            os_family: OsFamily::Linux,
            sandbox_profile: SandboxProfileName::new("default").unwrap(),
            snapshot: None,
        }
    }

    fn request(name: &str) -> ActionRequest {
        ActionRequest {
            action: ActionName::new(name).unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        }
    }

    fn run(fault: Fault) -> Result<(), ContractViolation> {
        verify_execution_target_contract(
            &FaultyPort::new(fault),
            &spec(),
            &request("send_chat_turns"),
            &request(FORBIDDEN),
        )
    }

    fn violated_check(fault: Fault) -> &'static str {
        run(fault).unwrap_err().check
    }

    #[test]
    fn verify_when_port_behaves_returns_ok() {
        // Arrange
        let fault = Fault::None;

        // Act
        let result = run(fault);

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn verify_when_port_claims_windows_skips_the_os_check() {
        // Arrange
        let fault = Fault::ClaimsWindows;

        // Act
        let result = run(fault);

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn verify_when_an_operation_fails_names_the_check_that_hit_it() {
        // Arrange
        let cases = [
            ("create", 1, "happy-path"),
            ("boot", 1, "happy-path"),
            ("start", 1, "happy-path"),
            ("execute", 1, "happy-path"),
            ("collect", 1, "happy-path"),
            ("destroy", 1, "happy-path"),
            ("create", 2, "forbidden-action"),
            ("boot", 2, "forbidden-action"),
            ("start", 2, "forbidden-action"),
            ("destroy", 2, "forbidden-action"),
            ("create", 3, "destroy-idempotent"),
            ("boot", 3, "destroy-idempotent"),
            ("start", 3, "destroy-idempotent"),
            ("destroy", 3, "destroy-idempotent"),
            ("destroy", 4, "destroy-idempotent"),
            ("create", 4, "destroy-after-create"),
            ("destroy", 5, "destroy-after-create"),
            ("create", 5, "unsupported-os-family"),
        ];

        // Act
        let checks =
            cases.map(|(operation, call, _)| violated_check(Fault::FailAt(operation, call)));

        // Assert
        assert_eq!(checks, cases.map(|(_, _, expected)| expected));
    }

    #[test]
    fn verify_when_forbidden_action_is_refused_with_other_error_names_forbidden_check() {
        // Arrange
        let fault = Fault::ForbiddenWrongError;

        // Act
        let violation = run(fault).unwrap_err();

        // Assert
        assert_eq!(violation.check, "forbidden-action");
        assert!(violation.detail.contains("expected ActionNotAllowlisted"));
    }

    #[test]
    fn verify_when_forbidden_action_runs_names_forbidden_check() {
        // Arrange
        let fault = Fault::ForbiddenRuns;

        // Act
        let violation = run(fault).unwrap_err();

        // Assert
        assert_eq!(violation.check, "forbidden-action");
        assert!(violation.detail.contains("was executed"));
    }

    #[test]
    fn verify_when_report_names_other_action_names_happy_path() {
        // Arrange
        let fault = Fault::WrongReportedAction;

        // Act
        let check = violated_check(fault);

        // Assert
        assert_eq!(check, "happy-path");
    }

    #[test]
    fn verify_when_destroy_never_reports_gone_names_idempotent_check() {
        // Arrange
        let fault = Fault::DestroyNeverGone;

        // Act
        let check = violated_check(fault);

        // Assert
        assert_eq!(check, "destroy-idempotent");
    }

    #[test]
    fn verify_when_destroy_always_reports_gone_names_happy_path() {
        // Arrange
        let fault = Fault::DestroyAlwaysGone;

        // Act
        let check = violated_check(fault);

        // Assert
        assert_eq!(check, "happy-path");
    }

    #[test]
    fn verify_when_created_only_target_reported_gone_names_create_check() {
        // Arrange
        let fault = Fault::CreatedOnlyGone;

        // Act
        let check = violated_check(fault);

        // Assert
        assert_eq!(check, "destroy-after-create");
    }

    #[test]
    fn verify_when_windows_target_is_created_names_os_check() {
        // Arrange
        let fault = Fault::CreatesWindows;

        // Act
        let violation = run(fault).unwrap_err();

        // Assert
        assert_eq!(violation.check, "unsupported-os-family");
        assert!(violation.detail.contains("was created"));
    }

    #[test]
    fn display_when_violation_formatted_names_check_and_detail() {
        // Arrange
        let violation = ContractViolation {
            check: "happy-path",
            detail: "boom".to_owned(),
        };

        // Act
        let text = violation.to_string();

        // Assert
        assert_eq!(
            text,
            "execution target contract violated by check `happy-path`: boom"
        );
    }
}
