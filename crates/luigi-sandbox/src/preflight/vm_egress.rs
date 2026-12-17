//! The opt-in canary egress probe (`luigi doctor --boot-canary`, Linux only).
//!
//! It starts one short-lived sandbox with the `canary` profile, runs the read-only isolation
//! probes for outbound TCP and network interfaces, and always destroys the sandbox again. The
//! sandbox has no network device; the probes only look at the guest from the inside.

use std::{fmt, sync::Arc, time::Duration};

use luigi_core::{
    ports::{
        execution_target::{
            ActionExit, ActionRequest, ExecutionTargetError, ExecutionTargetPort, TargetSpec,
        },
        os_family::OsFamily,
    },
    primitives::ids::{SandboxProfileName, TargetId},
};
use luigi_guest_agent::probes::isolation_check::{IsolationCheck, isolation_request};

use super::egress::{EgressProbe, EgressProbeResult};
use crate::firecracker::adapter::FirecrackerTarget;

/// What to run in the canary sandbox.
struct CanaryPlan {
    target_id: &'static str,
    profile: &'static str,
    checks: &'static [(IsolationCheck, Option<Duration>)],
}

/// The plan used on a real host.
const DEFAULT_PLAN: CanaryPlan = CanaryPlan {
    target_id: "doctor-canary",
    profile: "canary",
    checks: &[
        (IsolationCheck::EgressTcp, None),
        (IsolationCheck::NetworkInterfaces, None),
    ],
};

/// What to do when the canary sandbox did not start.
const NOT_STARTED_FIX: &str =
    "Fix the firecracker, jailer or guest-image check first, then run again.";

/// Builds the sandbox target when the probe runs.
pub type TargetFactory =
    Arc<dyn Fn() -> Result<Box<dyn ExecutionTargetPort>, ExecutionTargetError> + Send + Sync>;

/// Boots a canary sandbox and reports whether it can reach the network.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::vm_egress::VmEgressProbe;
/// let _probe = VmEgressProbe::production();
/// ```
#[derive(Clone)]
pub struct VmEgressProbe {
    factory: TargetFactory,
}

impl fmt::Debug for VmEgressProbe {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VmEgressProbe")
            .finish_non_exhaustive()
    }
}

impl VmEgressProbe {
    /// Uses `factory` to create the sandbox target when the probe runs.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_core::ports::execution_target::ExecutionTargetError;
    /// use luigi_sandbox::preflight::vm_egress::VmEgressProbe;
    /// let _probe = VmEgressProbe::new(Arc::new(|| {
    ///     Err(ExecutionTargetError::Unavailable { reason: "no sandbox here".to_owned() })
    /// }));
    /// ```
    #[must_use]
    pub fn new(factory: TargetFactory) -> Self {
        Self { factory }
    }

    /// Uses the real Firecracker target, configured from the environment.
    ///
    /// Nothing starts until [`EgressProbe::probe`] runs.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::vm_egress::VmEgressProbe;
    /// let _probe = VmEgressProbe::production();
    /// ```
    #[must_use]
    pub fn production() -> Self {
        Self::new(Arc::new(production_target))
    }
}

impl EgressProbe for VmEgressProbe {
    /// Runs the canary sandbox. The destination is fixed inside the guest probe (a TEST-NET
    /// address), so the argument is not used.
    fn probe(&self, _destination: std::net::SocketAddrV4) -> EgressProbeResult {
        match (self.factory)() {
            Ok(target) => canary_outcome(target.as_ref(), &DEFAULT_PLAN),
            Err(error) => not_started(&describe(error)),
        }
    }
}

/// Builds the real target from the environment.
fn production_target() -> Result<Box<dyn ExecutionTargetPort>, ExecutionTargetError> {
    FirecrackerTarget::from_environment().map(boxed_target)
}

fn boxed_target(target: FirecrackerTarget) -> Box<dyn ExecutionTargetPort> {
    Box::new(target)
}

fn describe(error: impl fmt::Display) -> String {
    error.to_string()
}

fn not_started(reason: &str) -> EgressProbeResult {
    EgressProbeResult::NotChecked {
        reason: format!("the canary sandbox did not start: {reason}"),
        fix: NOT_STARTED_FIX.to_owned(),
    }
}

/// Runs the plan on `target` and always destroys the instance it created.
fn canary_outcome(target: &dyn ExecutionTargetPort, plan: &CanaryPlan) -> EgressProbeResult {
    let requests = match plan_requests(plan) {
        Ok(requests) => requests,
        Err(reason) => return not_started(&reason),
    };
    let spec = match plan_spec(plan) {
        Ok(spec) => spec,
        Err(reason) => return not_started(&reason),
    };
    let created = match target.create(&spec) {
        Ok(created) => created,
        Err(error) => return not_started(&describe(error)),
    };
    let instance_id = created.instance_id();
    let outcome = boot_and_probe(target, created, &requests);
    // The adapter also reaps leftovers when it is dropped, so a failed destroy changes nothing
    // about what the probes found.
    let _destroyed = target.destroy(&instance_id);
    outcome.unwrap_or_else(|reason| not_started(&reason))
}

fn plan_requests(plan: &CanaryPlan) -> Result<Vec<ActionRequest>, String> {
    plan.checks
        .iter()
        .map(|(check, hold)| isolation_request(*check, *hold).map_err(describe))
        .collect()
}

fn plan_spec(plan: &CanaryPlan) -> Result<TargetSpec, String> {
    let target_id = TargetId::new(plan.target_id).map_err(describe)?;
    let sandbox_profile = SandboxProfileName::new(plan.profile).map_err(describe)?;
    Ok(TargetSpec {
        target_id,
        os_family: OsFamily::Linux,
        sandbox_profile,
        snapshot: None,
    })
}

/// Boots, starts and probes. A guest that refuses a probe counts as not started.
fn boot_and_probe(
    target: &dyn ExecutionTargetPort,
    created: luigi_core::ports::target_lifecycle::TargetHandle<
        luigi_core::ports::target_lifecycle::Created,
    >,
    requests: &[ActionRequest],
) -> Result<EgressProbeResult, String> {
    let booted = target.boot(created).map_err(describe)?;
    let running = target.start(booted).map_err(describe)?;
    let mut breach = false;
    for request in requests {
        match target.execute(&running, request).map_err(describe)?.exit {
            ActionExit::Succeeded => {}
            ActionExit::Failed { .. } => breach = true,
            ActionExit::Rejected { .. } => return Err("it refused the isolation probe".to_owned()),
        }
    }
    Ok(if breach {
        EgressProbeResult::Reachable
    } else {
        EgressProbeResult::Blocked
    })
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddrV4,
        sync::{
            Mutex, PoisonError,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use luigi_core::{
        ports::{
            execution_target::{CollectedTarget, DestroyOutcome},
            target_lifecycle::{Booted, Created, LifecycleStage, Running, TargetHandle},
        },
        primitives::ids::TargetInstanceId,
    };

    use super::*;
    use crate::preflight::egress::EGRESS_CANARY_DESTINATION;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FailAt {
        Nothing,
        Create,
        Boot,
        Start,
        Execute,
    }

    struct FakePort {
        fail_at: FailAt,
        exits: Mutex<Vec<ActionExit>>,
        calls: Mutex<Vec<&'static str>>,
        specs: Mutex<Vec<TargetSpec>>,
    }

    impl FakePort {
        fn new(fail_at: FailAt, exits: Vec<ActionExit>) -> Self {
            Self {
                fail_at,
                exits: Mutex::new(exits),
                calls: Mutex::new(Vec::new()),
                specs: Mutex::new(Vec::new()),
            }
        }

        fn passing() -> Self {
            Self::new(FailAt::Nothing, vec![ActionExit::Succeeded; 2])
        }

        fn record(&self, call: &'static str) {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(call);
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        fn failure(&self, step: FailAt) -> Result<(), ExecutionTargetError> {
            if self.fail_at == step {
                Err(ExecutionTargetError::AdapterFailure {
                    operation: LifecycleStage::Booted,
                    message: "boom".to_owned(),
                })
            } else {
                Ok(())
            }
        }
    }

    impl ExecutionTargetPort for FakePort {
        fn supported_os_families(&self) -> &[OsFamily] {
            &[OsFamily::Linux]
        }

        fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
            self.record("create");
            self.specs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(spec.clone());
            self.failure(FailAt::Create)?;
            Ok(TargetHandle::new(
                TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 1)),
                spec.target_id.clone(),
                spec.os_family,
            ))
        }

        fn boot(
            &self,
            target: TargetHandle<Created>,
        ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
            self.record("boot");
            self.failure(FailAt::Boot)?;
            Ok(target.into_booted())
        }

        fn start(
            &self,
            target: TargetHandle<Booted>,
        ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
            self.record("start");
            self.failure(FailAt::Start)?;
            Ok(target.into_running())
        }

        fn execute(
            &self,
            _target: &TargetHandle<Running>,
            request: &ActionRequest,
        ) -> Result<luigi_core::ports::execution_target::ActionReport, ExecutionTargetError>
        {
            self.record("execute");
            self.failure(FailAt::Execute)?;
            let exit = self
                .exits
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(0);
            Ok(luigi_core::ports::execution_target::ActionReport {
                action: request.action.clone(),
                exit,
                outputs: Vec::new(),
            })
        }

        fn collect(
            &self,
            _target: TargetHandle<Running>,
        ) -> Result<CollectedTarget, ExecutionTargetError> {
            Err(ExecutionTargetError::Unavailable {
                reason: "not used".to_owned(),
            })
        }

        fn destroy(
            &self,
            _instance_id: &TargetInstanceId,
        ) -> Result<DestroyOutcome, ExecutionTargetError> {
            self.record("destroy");
            Ok(DestroyOutcome::AlreadyGone)
        }
    }

    fn outcome_of(port: &FakePort) -> EgressProbeResult {
        canary_outcome(port, &DEFAULT_PLAN)
    }

    fn not_checked(reason: &str) -> EgressProbeResult {
        EgressProbeResult::NotChecked {
            reason: reason.to_owned(),
            fix: NOT_STARTED_FIX.to_owned(),
        }
    }

    #[test]
    fn canary_outcome_when_both_probes_pass_returns_blocked_and_destroys() {
        let port = FakePort::passing();
        assert_eq!(outcome_of(&port), EgressProbeResult::Blocked);
        assert_eq!(
            port.calls(),
            ["create", "boot", "start", "execute", "execute", "destroy"]
        );
    }

    #[test]
    fn canary_outcome_when_it_creates_the_sandbox_uses_the_canary_profile() {
        let port = FakePort::passing();
        let _result = outcome_of(&port);
        let specs = port.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].sandbox_profile.as_str(), "canary");
        assert_eq!(specs[0].os_family, OsFamily::Linux);
        assert_eq!(specs[0].snapshot, None);
    }

    #[test]
    fn canary_outcome_when_a_probe_reports_a_breach_returns_reachable_and_destroys() {
        for exits in [
            vec![ActionExit::Failed { code: 1 }, ActionExit::Succeeded],
            vec![ActionExit::Succeeded, ActionExit::Failed { code: 1 }],
        ] {
            let port = FakePort::new(FailAt::Nothing, exits);
            assert_eq!(outcome_of(&port), EgressProbeResult::Reachable);
            assert_eq!(port.calls().last(), Some(&"destroy"));
        }
    }

    #[test]
    fn canary_outcome_when_the_guest_refuses_a_probe_returns_not_checked_and_destroys() {
        let exits = vec![ActionExit::Rejected {
            reason: "no".to_owned(),
        }];
        let port = FakePort::new(FailAt::Nothing, exits);
        let result = outcome_of(&port);
        assert_eq!(
            result,
            not_checked("the canary sandbox did not start: it refused the isolation probe")
        );
        assert_eq!(port.calls().last(), Some(&"destroy"));
    }

    #[test]
    fn canary_outcome_when_a_lifecycle_step_fails_returns_not_checked_with_the_fix() {
        for step in [FailAt::Create, FailAt::Boot, FailAt::Start, FailAt::Execute] {
            let port = FakePort::new(step, vec![ActionExit::Succeeded; 2]);
            let result = outcome_of(&port);
            assert_eq!(
                result,
                EgressProbeResult::NotChecked {
                    reason: "the canary sandbox did not start: execution target failed during \
                             booted: boom"
                        .to_owned(),
                    fix: NOT_STARTED_FIX.to_owned(),
                }
            );
            let expected_last = if step == FailAt::Create {
                "create"
            } else {
                "destroy"
            };
            assert_eq!(port.calls().last(), Some(&expected_last));
        }
    }

    #[test]
    fn canary_outcome_when_the_plan_is_invalid_returns_not_checked_before_creating() {
        let hold_without_duration: &[(IsolationCheck, Option<Duration>)] =
            &[(IsolationCheck::Hold, None)];
        let plans = [
            CanaryPlan {
                checks: hold_without_duration,
                ..DEFAULT_PLAN
            },
            CanaryPlan {
                target_id: "Not A Slug",
                ..DEFAULT_PLAN
            },
            CanaryPlan {
                profile: "Not A Slug",
                ..DEFAULT_PLAN
            },
        ];
        for plan in &plans {
            let port = FakePort::passing();
            let result = canary_outcome(&port, plan);
            assert!(format!("{result:?}").contains("the canary sandbox did not start: "));
            assert_eq!(port.calls(), Vec::<&str>::new());
        }
    }

    #[test]
    fn fake_port_when_asked_for_unused_operations_reports_its_shape() {
        let port = FakePort::passing();
        assert_eq!(port.supported_os_families(), &[OsFamily::Linux]);
        let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 1));
        let running =
            TargetHandle::<Created>::new(id, TargetId::new("demo").unwrap(), OsFamily::Linux)
                .into_booted()
                .into_running();
        assert!(port.collect(running).is_err());
    }

    #[test]
    fn probe_when_factory_fails_returns_not_checked_without_a_sandbox() {
        let probe = VmEgressProbe::new(Arc::new(|| {
            Err(ExecutionTargetError::Unavailable {
                reason: "no image".to_owned(),
            })
        }));
        let result = probe.probe(EGRESS_CANARY_DESTINATION);
        assert_eq!(
            result,
            EgressProbeResult::NotChecked {
                reason: "the canary sandbox did not start: execution target unavailable: no image"
                    .to_owned(),
                fix: NOT_STARTED_FIX.to_owned(),
            }
        );
    }

    #[test]
    fn probe_when_factory_returns_a_target_runs_the_canary_once() {
        let built = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&built);
        let probe = VmEgressProbe::new(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(FakePort::passing()))
        }));
        let destination: SocketAddrV4 = EGRESS_CANARY_DESTINATION;
        assert_eq!(probe.probe(destination), EgressProbeResult::Blocked);
        assert_eq!(built.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn production_when_built_does_not_start_anything_and_debug_hides_the_factory() {
        let probe = VmEgressProbe::production();
        assert_eq!(format!("{probe:?}"), "VmEgressProbe { .. }");
        let _target = production_target();
    }

    #[test]
    fn boxed_target_when_given_a_firecracker_target_exposes_the_linux_family() {
        use luigi_core::scenarios::actions::ActionAllowlist;

        use crate::{
            firecracker::{adapter::FirecrackerSettings, launcher::CommandLauncher},
            host::{instance_ids::SystemIdSource, sandbox_config::SandboxConfig},
            images::{
                manifest::{GuestImageManifest, ManifestAgent, ManifestFile, VerifiedImage},
                pins::bundled_pins_sha256,
                sha256::sha256_bytes,
            },
        };

        let config = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
        let file = |name: &str| ManifestFile {
            file: name.to_owned(),
            sha256: sha256_bytes(name.as_bytes()),
        };
        let image = VerifiedImage {
            image_dir: "/images".into(),
            kernel_path: "/images/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            manifest: GuestImageManifest {
                format_version: 1,
                image_name: "luigi-guest-agent".to_owned(),
                arch: "x86_64".to_owned(),
                firecracker_version: "1.18.0".to_owned(),
                pins_sha256: bundled_pins_sha256(),
                kernel: file("vmlinux"),
                rootfs: file("rootfs.ext4"),
                agent: ManifestAgent {
                    sha256: sha256_bytes(b"agent"),
                    protocol_version: luigi_guest_agent::protocol::messages::PROTOCOL_VERSION,
                },
            },
        };
        let target = FirecrackerTarget::new(
            FirecrackerSettings::from_config(&config, image),
            Arc::new(CommandLauncher),
            Arc::new(SystemIdSource),
            ActionAllowlist::standard(),
        );
        let boxed = boxed_target(target);
        assert_eq!(boxed.supported_os_families(), &[OsFamily::Linux]);
    }
}
