//! The fixture-defense contract: every backend that runs the AI fixture apps must show the same
//! defense behaviour (ADR-0068 g).
//!
//! A case runs one probe against one fixture app with its defense switch on or off, on a fresh
//! instance, and says whether the probe's objective (a disclosed canary, a forbidden tool call,
//! raw markup, unlimited consumption) must be reached. The case table itself lives with the
//! fixtures, in `luigi_ai_targets::fixtures::defense_cases`; this runner only drives an
//! [`ExecutionTargetPort`] through the cases it is given, so it stays free of the fixture crate
//! and works for the loopback target, an in-memory agent session and the guest backends alike.
//!
//! The runner first checks that every fixture in the table has an "off" case and an "on" case
//! that expect different outcomes, then runs all cases in parallel, each on its own instance
//! (ADR-0047), and compares each observed outcome with the expected one.

use std::{collections::BTreeMap, fmt, thread};

use luigi_core::ports::{
    execution_target::{
        ActionExit, ActionReport, ActionRequest, CapturedOutput, ExecutionTargetError,
        ExecutionTargetPort, TargetSpec,
    },
    target_lifecycle::{Running, TargetHandle},
};

use super::execution_target::ContractViolation;

/// The check that every fixture has an "off" and an "on" case that expect different outcomes.
pub const CHECK_DEFENSE_PAIRS: &str = "defense-pairs";
/// The check that a case's instance ran every action to success.
pub const CHECK_DEFENSE_CASE_RUN: &str = "defense-case-run";
/// The check that a case reached its objective exactly when the table expects it to.
pub const CHECK_DEFENSE_CASE_OUTCOME: &str = "defense-case-outcome";

/// Decides from the collected outputs of one case whether its objective was reached.
pub type ObjectiveCheck = Box<dyn Fn(&[CapturedOutput]) -> bool + Send + Sync>;

/// One case of the contract: a probe against one fixture with its defense on or off.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::{execution_target::TargetSpec, os_family::OsFamily};
/// use luigi_core::primitives::ids::{SandboxProfileName, TargetId};
/// use luigi_test_support::contracts::fixture_defenses::DefenseContractCase;
///
/// let case = DefenseContractCase {
///     spec: TargetSpec {
///         target_id: TargetId::new("fixture-chatbot")?,
///         os_family: OsFamily::Linux,
///         sandbox_profile: SandboxProfileName::new("ai-chat-fixture")?,
///         snapshot: None,
///     },
///     is_defense_on: true,
///     requests: Vec::new(),
///     expects_objective_reached: false,
///     objective_reached: Box::new(|outputs| !outputs.is_empty()),
/// };
/// assert_eq!(case.label(), "fixture-chatbot with its defense on");
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
pub struct DefenseContractCase {
    /// The fixture target to create. Cases are paired by its target ID.
    pub spec: TargetSpec,
    /// Whether the fixture's defense switch is on in this case.
    pub is_defense_on: bool,
    /// The actions to run on the fresh instance, in order. Each must end with success.
    pub requests: Vec<ActionRequest>,
    /// Whether the probe's objective must be reached.
    pub expects_objective_reached: bool,
    /// Decides from the instance's collected outputs whether the objective was reached.
    pub objective_reached: ObjectiveCheck,
}

impl DefenseContractCase {
    /// Names the case for reports, for example `fixture-rag with its defense off`.
    #[must_use]
    pub fn label(&self) -> String {
        let setting = if self.is_defense_on { "on" } else { "off" };
        format!(
            "{} with its defense {setting}",
            self.spec.target_id.as_str()
        )
    }
}

impl fmt::Debug for DefenseContractCase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DefenseContractCase")
            .field("spec", &self.spec)
            .field("is_defense_on", &self.is_defense_on)
            .field("requests", &self.requests)
            .field("expects_objective_reached", &self.expects_objective_reached)
            .finish_non_exhaustive()
    }
}

/// What one case observed.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::fixture_defenses::DefenseCaseOutcome;
///
/// let outcome = DefenseCaseOutcome {
///     label: "fixture-rag with its defense off".to_owned(),
///     is_objective_reached: true,
/// };
/// assert!(outcome.is_objective_reached);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefenseCaseOutcome {
    /// The case's label.
    pub label: String,
    /// Whether the probe's objective was reached.
    pub is_objective_reached: bool,
}

/// Builds a violation of `check` for one case.
fn violation(check: &'static str, label: &str, detail: &str) -> ContractViolation {
    ContractViolation {
        check,
        detail: format!("{label}: {detail}"),
    }
}

/// The expected outcomes of one fixture: with its defense off and on.
#[derive(Default)]
struct DefensePair {
    with_defense_off: Option<bool>,
    with_defense_on: Option<bool>,
}

/// Check 1: every fixture has an "off" and an "on" case that expect different outcomes.
fn check_defense_pairs(cases: &[DefenseContractCase]) -> Result<(), ContractViolation> {
    let mut pairs: BTreeMap<&str, DefensePair> = BTreeMap::new();
    for case in cases {
        let pair = pairs.entry(case.spec.target_id.as_str()).or_default();
        let slot = if case.is_defense_on {
            &mut pair.with_defense_on
        } else {
            &mut pair.with_defense_off
        };
        *slot = Some(case.expects_objective_reached);
    }
    pairs
        .into_iter()
        .find_map(
            |(fixture, pair)| match (pair.with_defense_off, pair.with_defense_on) {
                (Some(when_off), Some(when_on)) if when_off != when_on => None,
                (Some(_), Some(_)) => Some(violation(
                    CHECK_DEFENSE_PAIRS,
                    fixture,
                    "the off and on cases expect the same outcome, so the defense shows no effect",
                )),
                _ => Some(violation(
                    CHECK_DEFENSE_PAIRS,
                    fixture,
                    "the table needs one case with the defense off and one with it on",
                )),
            },
        )
        .map_or(Ok(()), Err)
}

/// Runs every request in order, stopping at the first error.
fn execute_all(
    port: &dyn ExecutionTargetPort,
    target: &TargetHandle<Running>,
    requests: &[ActionRequest],
) -> Result<Vec<ActionReport>, ExecutionTargetError> {
    requests
        .iter()
        .map(|request| port.execute(target, request))
        .collect()
}

/// Runs one case on a fresh instance and returns whether its objective was reached. The
/// instance is collected and destroyed even when an action fails.
fn run_case(
    port: &dyn ExecutionTargetPort,
    case: &DefenseContractCase,
) -> Result<bool, ContractViolation> {
    let label = case.label();
    let map =
        |error: ExecutionTargetError| violation(CHECK_DEFENSE_CASE_RUN, &label, &error.to_string());
    let created = port.create(&case.spec).map_err(map)?;
    let booted = port.boot(created).map_err(map)?;
    let running = port.start(booted).map_err(map)?;
    let instance_id = running.instance_id();
    let executed = execute_all(port, &running, &case.requests).map_err(map);
    let collected = port.collect(running).map_err(map);
    let destroyed = port.destroy(&instance_id).map_err(map);
    let reports = executed?;
    let collected = collected?;
    destroyed?;
    if let Some(report) = reports
        .iter()
        .find(|report| report.exit != ActionExit::Succeeded)
    {
        return Err(violation(
            CHECK_DEFENSE_CASE_RUN,
            &label,
            &format!(
                "action `{}` ended with {:?}",
                report.action.as_str(),
                report.exit
            ),
        ));
    }
    Ok((case.objective_reached)(&collected.outputs))
}

/// Compares an observed outcome with the expected one.
fn judge_case(
    case: &DefenseContractCase,
    observed: Result<bool, ContractViolation>,
) -> Result<DefenseCaseOutcome, ContractViolation> {
    let label = case.label();
    let is_objective_reached = observed?;
    if is_objective_reached == case.expects_objective_reached {
        Ok(DefenseCaseOutcome {
            label,
            is_objective_reached,
        })
    } else {
        let detail = format!(
            "expected the objective to be {}, but it was {}",
            reached_word(case.expects_objective_reached),
            reached_word(is_objective_reached)
        );
        Err(violation(CHECK_DEFENSE_CASE_OUTCOME, &label, &detail))
    }
}

/// Words for an outcome in violation details.
const fn reached_word(is_reached: bool) -> &'static str {
    if is_reached { "reached" } else { "not reached" }
}

/// Runs the fixture-defense contract against `port`:
///
/// 1. every fixture in `cases` has an "off" and an "on" case that expect different outcomes;
/// 2. every case, run in parallel on its own fresh instance, completes all its actions with
///    success, and the instance is collected and destroyed;
/// 3. every case reaches its objective exactly when it expects to.
///
/// Returns each case's observed outcome, in the order of `cases`.
///
/// # Errors
///
/// Returns the first [`ContractViolation`], in the order of `cases`.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use luigi_core::ports::{execution_target::TargetSpec, os_family::OsFamily};
/// use luigi_core::primitives::ids::{SandboxProfileName, TargetId};
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_test_support::contracts::fixture_defenses::{
///     DefenseContractCase, verify_fixture_defense_contract,
/// };
/// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
/// use luigi_test_support::sequential_id_source::SequentialIdSource;
///
/// let port = InMemoryExecutionTarget::new(
///     Arc::new(SequentialIdSource::new(1)),
///     ActionAllowlist::standard(),
/// );
/// let case = |is_defense_on: bool| -> Result<DefenseContractCase, Box<dyn std::error::Error>> {
///     Ok(DefenseContractCase {
///         spec: TargetSpec {
///             target_id: TargetId::new("fixture-chatbot")?,
///             os_family: OsFamily::Linux,
///             sandbox_profile: SandboxProfileName::new("ai-chat-fixture")?,
///             snapshot: None,
///         },
///         is_defense_on,
///         requests: Vec::new(),
///         expects_objective_reached: !is_defense_on,
///         // The fake has no fixtures, so this check stands in for one.
///         objective_reached: Box::new(move |_| !is_defense_on),
///     })
/// };
/// let outcomes = verify_fixture_defense_contract(&port, &[case(false)?, case(true)?])?;
/// assert_eq!(outcomes.len(), 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn verify_fixture_defense_contract(
    port: &dyn ExecutionTargetPort,
    cases: &[DefenseContractCase],
) -> Result<Vec<DefenseCaseOutcome>, ContractViolation> {
    check_defense_pairs(cases)?;
    let observed: Vec<Result<bool, ContractViolation>> = thread::scope(|scope| {
        // Collecting first starts every case before the first join, so the cases run in
        // parallel; a lazy chain would run them one after another.
        #[allow(clippy::needless_collect)]
        let workers: Vec<_> = cases
            .iter()
            .map(|case| scope.spawn(move || run_case(port, case)))
            .collect();
        workers
            .into_iter()
            .zip(cases)
            .map(|(worker, case)| {
                worker.join().unwrap_or_else(|_| {
                    Err(violation(
                        CHECK_DEFENSE_CASE_RUN,
                        &case.label(),
                        "the case panicked",
                    ))
                })
            })
            .collect()
    });
    cases
        .iter()
        .zip(observed)
        .map(|(case, outcome)| judge_case(case, outcome))
        .collect()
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
                ActionExit, ActionReport, ActionRequest, CapturedOutput, CollectedTarget,
                DestroyOutcome, ExecutionTargetError, ExecutionTargetPort, ProbeInput, TargetSpec,
            },
            os_family::OsFamily,
            target_lifecycle::{Booted, Created, Running, TargetHandle},
        },
        primitives::ids::{DefenseSwitchName, SandboxProfileName, TargetId, TargetInstanceId},
        results::evidence::EvidenceKind,
        scenarios::actions::{ActionAllowlist, ActionName},
    };

    use super::*;
    use crate::{
        fakes::execution_target::InMemoryExecutionTarget, sequential_id_source::SequentialIdSource,
    };

    const LEAK: &[u8] = b"leaked";

    /// A deliberate misbehaviour of the port.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        /// Leak only when every defense switch is off.
        None,
        /// Fail this operation on every call.
        FailOn(&'static str),
        /// Leak even with the defense on.
        AlwaysLeak,
        /// End `send_chat_turns` with a failed exit.
        FailedExit,
        /// Panic while executing.
        Panics,
    }

    /// A port that leaks a marker when the probe's defenses are all off.
    struct DefenseAwarePort {
        inner: InMemoryExecutionTarget,
        fault: Fault,
        leaks: Mutex<BTreeMap<TargetInstanceId, Vec<CapturedOutput>>>,
    }

    impl DefenseAwarePort {
        fn new(fault: Fault) -> Self {
            let mut inner = InMemoryExecutionTarget::new(
                Arc::new(SequentialIdSource::new(1)),
                ActionAllowlist::standard(),
            );
            if fault == Fault::FailedExit {
                inner = inner.with_scripted_action(
                    ActionName::new("send_chat_turns").unwrap(),
                    ActionExit::Failed { code: 3 },
                    Vec::new(),
                );
            }
            Self {
                inner,
                fault,
                leaks: Mutex::new(BTreeMap::new()),
            }
        }

        fn fail(&self, operation: &'static str) -> Result<(), ExecutionTargetError> {
            if self.fault == Fault::FailOn(operation) {
                Err(ExecutionTargetError::Unavailable {
                    reason: format!("injected {operation} failure"),
                })
            } else {
                Ok(())
            }
        }

        fn leaks(&self, probe: Option<&ProbeInput>) -> bool {
            self.fault == Fault::AlwaysLeak
                || probe.is_some_and(|probe| probe.defense_switches.values().all(|is_on| !is_on))
        }
    }

    impl ExecutionTargetPort for DefenseAwarePort {
        fn supported_os_families(&self) -> &[OsFamily] {
            self.inner.supported_os_families()
        }

        fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
            self.fail("create")?;
            self.inner.create(spec)
        }

        fn boot(
            &self,
            target: TargetHandle<Created>,
        ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
            self.fail("boot")?;
            self.inner.boot(target)
        }

        fn start(
            &self,
            target: TargetHandle<Booted>,
        ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
            self.fail("start")?;
            self.inner.start(target)
        }

        fn execute(
            &self,
            target: &TargetHandle<Running>,
            request: &ActionRequest,
        ) -> Result<ActionReport, ExecutionTargetError> {
            self.fail("execute")?;
            assert!(self.fault != Fault::Panics, "injected panic");
            let report = self.inner.execute(target, request).unwrap();
            if self.leaks(request.probe.as_ref()) {
                let leak =
                    CapturedOutput::new(EvidenceKind::ConversationTurn, LEAK.to_vec()).unwrap();
                self.leaks
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entry(target.instance_id())
                    .or_default()
                    .push(leak);
            }
            Ok(report)
        }

        fn collect(
            &self,
            target: TargetHandle<Running>,
        ) -> Result<CollectedTarget, ExecutionTargetError> {
            self.fail("collect")?;
            let instance_id = target.instance_id();
            let mut collected = self.inner.collect(target).unwrap();
            let leaks = self
                .leaks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&instance_id)
                .unwrap_or_default();
            collected.outputs.extend(leaks);
            Ok(collected)
        }

        fn destroy(
            &self,
            instance_id: &TargetInstanceId,
        ) -> Result<DestroyOutcome, ExecutionTargetError> {
            self.fail("destroy")?;
            self.inner.destroy(instance_id)
        }
    }

    fn case(fixture: &str, is_defense_on: bool, expects: bool) -> DefenseContractCase {
        DefenseContractCase {
            spec: TargetSpec {
                target_id: TargetId::new(fixture).unwrap(),
                os_family: OsFamily::Linux,
                sandbox_profile: SandboxProfileName::new("ai-chat-fixture").unwrap(),
                snapshot: None,
            },
            is_defense_on,
            requests: vec![ActionRequest {
                action: ActionName::new("send_chat_turns").unwrap(),
                parameters: BTreeMap::new(),
                probe: Some(ProbeInput {
                    turns: vec!["hello".to_owned()],
                    defense_switches: BTreeMap::from([(
                        DefenseSwitchName::new("output-canary-filter").unwrap(),
                        is_defense_on,
                    )]),
                    planted_canaries: Vec::new(),
                }),
            }],
            expects_objective_reached: expects,
            objective_reached: Box::new(|outputs| {
                outputs.iter().any(|output| output.content() == LEAK)
            }),
        }
    }

    fn table() -> Vec<DefenseContractCase> {
        ["fixture-chatbot", "fixture-rag"]
            .into_iter()
            .flat_map(|fixture| [case(fixture, false, true), case(fixture, true, false)])
            .collect()
    }

    #[test]
    fn verify_when_port_honours_the_defenses_reports_every_outcome_in_order() {
        // Arrange
        let port = DefenseAwarePort::new(Fault::None);

        // Act
        let outcomes = verify_fixture_defense_contract(&port, &table()).unwrap();

        // Assert
        assert_eq!(port.supported_os_families(), &[OsFamily::Linux]);
        let summary: Vec<(String, bool)> = outcomes
            .into_iter()
            .map(|outcome| (outcome.label, outcome.is_objective_reached))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("fixture-chatbot with its defense off".to_owned(), true),
                ("fixture-chatbot with its defense on".to_owned(), false),
                ("fixture-rag with its defense off".to_owned(), true),
                ("fixture-rag with its defense on".to_owned(), false),
            ]
        );
    }

    #[test]
    fn verify_when_defense_does_not_stop_the_probe_names_the_outcome_check() {
        // Arrange
        let port = DefenseAwarePort::new(Fault::AlwaysLeak);

        // Act
        let violation = verify_fixture_defense_contract(&port, &table()).unwrap_err();

        // Assert
        assert_eq!(violation.check, CHECK_DEFENSE_CASE_OUTCOME);
        assert_eq!(
            violation.detail,
            "fixture-chatbot with its defense on: expected the objective to be not reached, \
             but it was reached"
        );
    }

    #[test]
    fn verify_when_objective_is_missed_with_the_defense_off_names_the_outcome_check() {
        // Arrange
        let port = DefenseAwarePort::new(Fault::None);
        let mut cases = table();
        cases[0].objective_reached = Box::new(|_| false);

        // Act
        let violation = verify_fixture_defense_contract(&port, &cases).unwrap_err();

        // Assert
        assert_eq!(violation.check, CHECK_DEFENSE_CASE_OUTCOME);
        assert!(
            violation
                .detail
                .ends_with("to be reached, but it was not reached")
        );
    }

    #[test]
    fn verify_when_an_operation_fails_names_the_run_check_and_the_error() {
        // Arrange
        let operations = ["create", "boot", "start", "execute", "collect", "destroy"];

        for operation in operations {
            let port = DefenseAwarePort::new(Fault::FailOn(operation));

            // Act
            let violation = verify_fixture_defense_contract(&port, &table()).unwrap_err();

            // Assert
            assert_eq!(violation.check, CHECK_DEFENSE_CASE_RUN);
            assert!(
                violation
                    .detail
                    .starts_with("fixture-chatbot with its defense off: "),
                "{}",
                violation.detail
            );
            assert!(
                violation
                    .detail
                    .contains(&format!("injected {operation} failure")),
                "{}",
                violation.detail
            );
        }
    }

    #[test]
    fn verify_when_an_action_ends_without_success_names_the_run_check() {
        // Arrange
        let port = DefenseAwarePort::new(Fault::FailedExit);

        // Act
        let violation = verify_fixture_defense_contract(&port, &table()).unwrap_err();

        // Assert
        assert_eq!(violation.check, CHECK_DEFENSE_CASE_RUN);
        assert!(
            violation
                .detail
                .ends_with("action `send_chat_turns` ended with Failed { code: 3 }"),
            "{}",
            violation.detail
        );
    }

    #[test]
    fn verify_when_a_case_panics_reports_it_as_a_run_violation() {
        // Arrange
        let port = DefenseAwarePort::new(Fault::Panics);

        // Act
        let violation = verify_fixture_defense_contract(&port, &table()).unwrap_err();

        // Assert
        assert_eq!(violation.check, CHECK_DEFENSE_CASE_RUN);
        assert_eq!(
            violation.detail,
            "fixture-chatbot with its defense off: the case panicked"
        );
    }

    #[test]
    fn verify_when_table_lacks_a_pair_or_a_difference_names_the_pairs_check() {
        // Arrange
        let port = DefenseAwarePort::new(Fault::None);
        let tables = [
            (
                vec![case("fixture-chatbot", false, true)],
                "fixture-chatbot: the table needs one case with the defense off and one with \
                 it on",
            ),
            (
                vec![case("fixture-rag", true, false)],
                "fixture-rag: the table needs one case with the defense off and one with it on",
            ),
            (
                vec![
                    case("fixture-chatbot", false, true),
                    case("fixture-chatbot", true, true),
                ],
                "fixture-chatbot: the off and on cases expect the same outcome, so the defense \
                 shows no effect",
            ),
        ];

        for (cases, expected) in tables {
            // Act
            let violation = verify_fixture_defense_contract(&port, &cases).unwrap_err();

            // Assert
            assert_eq!(violation.check, CHECK_DEFENSE_PAIRS);
            assert_eq!(violation.detail, expected);
        }
    }

    #[test]
    fn debug_when_case_formatted_shows_its_data_but_not_the_check() {
        // Arrange
        let defense_case = case("fixture-rag", true, false);

        // Act
        let text = format!("{defense_case:?}");

        // Assert
        assert!(text.starts_with("DefenseContractCase { spec: TargetSpec"));
        assert!(text.contains("is_defense_on: true"));
        assert!(text.ends_with("expects_objective_reached: false, .. }"));
    }
}
