//! The in-memory fake `ExecutionTargetPort`.
//!
//! The fake performs no I/O. It tracks each instance's lifecycle stage and the actions run on
//! it, so tests of the engine can run in parallel without a sandbox (ADR-0047). It lives here
//! rather than in `luigi-sandbox`, which keeps only real adapters (ADR-0052).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    ports::{
        execution_target::{
            ActionExit, ActionReport, ActionRequest, CapturedOutput, CollectedTarget,
            DestroyOutcome, ExecutionTargetError, ExecutionTargetPort, TargetSpec,
            ensure_action_allowed,
        },
        os_family::OsFamily,
        target_lifecycle::{
            Booted, Created, LifecycleStage, LifecycleState, Running, TargetHandle,
        },
    },
    primitives::ids::{IdSourcePort, TargetId, TargetInstanceId},
    scenarios::actions::{ActionAllowlist, ActionName},
};

/// What the fake returns for one scripted action.
#[derive(Clone, Debug)]
struct ScriptedAction {
    action: ActionName,
    exit: ActionExit,
    outputs: Vec<CapturedOutput>,
}

/// What the fake remembers about one instance.
#[derive(Debug)]
struct InstanceRecord {
    target_id: TargetId,
    os_family: OsFamily,
    stage: LifecycleStage,
    executed: Vec<ActionRequest>,
    outputs: Vec<CapturedOutput>,
}

/// An `ExecutionTargetPort` that keeps everything in memory.
///
/// It supports [`OsFamily::Linux`] only. It is `Send + Sync`, and one shared fake can serve many
/// parallel tests because every instance has its own record.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use luigi_core::ports::execution_target::ExecutionTargetPort;
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
/// use luigi_test_support::sequential_id_source::SequentialIdSource;
///
/// let fake = InMemoryExecutionTarget::new(
///     Arc::new(SequentialIdSource::new(1)),
///     ActionAllowlist::standard(),
/// );
/// assert_eq!(fake.supported_os_families(), &[OsFamily::Linux]);
/// ```
pub struct InMemoryExecutionTarget {
    id_source: Arc<dyn IdSourcePort>,
    allowlist: ActionAllowlist,
    scripts: Vec<ScriptedAction>,
    instances: Mutex<BTreeMap<TargetInstanceId, InstanceRecord>>,
}

impl InMemoryExecutionTarget {
    /// Creates a fake that accepts only the actions on `allowlist`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
    /// use luigi_test_support::sequential_id_source::SequentialIdSource;
    ///
    /// let _fake = InMemoryExecutionTarget::new(
    ///     Arc::new(SequentialIdSource::new(1)),
    ///     ActionAllowlist::standard(),
    /// );
    /// ```
    #[must_use]
    pub fn new(id_source: Arc<dyn IdSourcePort>, allowlist: ActionAllowlist) -> Self {
        Self {
            id_source,
            allowlist,
            scripts: Vec::new(),
            instances: Mutex::new(BTreeMap::new()),
        }
    }

    /// Scripts what `execute` returns for `action`. A later script for the same action replaces
    /// the earlier one. An allowlisted action without a script succeeds with no outputs.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_core::ports::execution_target::ActionExit;
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    /// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
    /// use luigi_test_support::sequential_id_source::SequentialIdSource;
    ///
    /// let _fake = InMemoryExecutionTarget::new(
    ///     Arc::new(SequentialIdSource::new(1)),
    ///     ActionAllowlist::standard(),
    /// )
    /// .with_scripted_action(
    ///     ActionName::new("send_chat_turns")?,
    ///     ActionExit::Failed { code: 2 },
    ///     Vec::new(),
    /// );
    /// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
    /// ```
    #[must_use]
    pub fn with_scripted_action(
        mut self,
        action: ActionName,
        exit: ActionExit,
        outputs: Vec<CapturedOutput>,
    ) -> Self {
        self.scripts.retain(|script| script.action != action);
        self.scripts.push(ScriptedAction {
            action,
            exit,
            outputs,
        });
        self
    }

    /// Returns the requests executed on an instance, in order (for assertions).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_core::primitives::ids::TargetInstanceId;
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
    /// use luigi_test_support::sequential_id_source::SequentialIdSource;
    ///
    /// let fake = InMemoryExecutionTarget::new(
    ///     Arc::new(SequentialIdSource::new(1)),
    ///     ActionAllowlist::standard(),
    /// );
    /// let unknown = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(9, 9));
    /// assert!(fake.executed_actions(&unknown).is_empty());
    /// ```
    #[must_use]
    pub fn executed_actions(&self, instance_id: &TargetInstanceId) -> Vec<ActionRequest> {
        self.records()
            .get(instance_id)
            .map_or_default(|record| record.executed.clone())
    }

    /// Returns the stage of an instance, or `None` when it never existed. A destroyed instance
    /// stays recorded as [`LifecycleStage::Destroyed`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_core::primitives::ids::TargetInstanceId;
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;
    /// use luigi_test_support::sequential_id_source::SequentialIdSource;
    ///
    /// let fake = InMemoryExecutionTarget::new(
    ///     Arc::new(SequentialIdSource::new(1)),
    ///     ActionAllowlist::standard(),
    /// );
    /// let unknown = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(9, 9));
    /// assert_eq!(fake.stage_of(&unknown), None);
    /// ```
    #[must_use]
    pub fn stage_of(&self, instance_id: &TargetInstanceId) -> Option<LifecycleStage> {
        self.records().get(instance_id).map(|record| record.stage)
    }

    /// Locks the instance map. A poisoned lock is recovered, so no panic path exists.
    fn records(&self) -> MutexGuard<'_, BTreeMap<TargetInstanceId, InstanceRecord>> {
        self.instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Moves an instance from `expected` to `next`, or fails when it is unknown or elsewhere.
    fn advance<S: LifecycleState>(
        &self,
        handle: &TargetHandle<S>,
        next: LifecycleStage,
    ) -> Result<(), ExecutionTargetError> {
        self.with_record(handle, |record| record.stage = next)
    }

    /// Runs `action` on the record of `handle` while holding the lock, after checking the stage.
    fn with_record<S: LifecycleState, T>(
        &self,
        handle: &TargetHandle<S>,
        action: impl FnOnce(&mut InstanceRecord) -> T,
    ) -> Result<T, ExecutionTargetError> {
        let mut records = self.records();
        let outcome = action(Self::record_at(&mut records, handle)?);
        drop(records);
        Ok(outcome)
    }

    /// Finds the record of `handle`, checking that it is at the handle's stage.
    fn record_at<'map, S: LifecycleState>(
        records: &'map mut BTreeMap<TargetInstanceId, InstanceRecord>,
        handle: &TargetHandle<S>,
    ) -> Result<&'map mut InstanceRecord, ExecutionTargetError> {
        let instance_id = handle.instance_id();
        let record = records
            .get_mut(&instance_id)
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })?;
        if record.stage == S::STAGE {
            Ok(record)
        } else {
            Err(ExecutionTargetError::AdapterFailure {
                operation: S::STAGE,
                message: format!(
                    "instance {instance_id} is {actual}, not {expected}",
                    actual = record.stage,
                    expected = S::STAGE,
                ),
            })
        }
    }
}

impl ExecutionTargetPort for InMemoryExecutionTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        &[OsFamily::Linux]
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        if !self.supported_os_families().contains(&spec.os_family) {
            return Err(ExecutionTargetError::OsFamilyUnsupported {
                requested: spec.os_family,
            });
        }
        let instance_id = TargetInstanceId::generate(self.id_source.as_ref());
        self.records().insert(
            instance_id,
            InstanceRecord {
                target_id: spec.target_id.clone(),
                os_family: spec.os_family,
                stage: LifecycleStage::Created,
                executed: Vec::new(),
                outputs: Vec::new(),
            },
        );
        Ok(TargetHandle::new(
            instance_id,
            spec.target_id.clone(),
            spec.os_family,
        ))
    }

    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
        self.advance(&target, LifecycleStage::Booted)?;
        Ok(target.into_booted())
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        self.advance(&target, LifecycleStage::Running)?;
        Ok(target.into_running())
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        ensure_action_allowed(&self.allowlist, request)?;
        let (exit, outputs) = self
            .scripts
            .iter()
            .find(|script| script.action == request.action)
            .map_or((ActionExit::Succeeded, Vec::new()), |script| {
                (script.exit.clone(), script.outputs.clone())
            });
        self.with_record(target, |record| {
            record.executed.push(request.clone());
            record.outputs.extend(outputs.iter().cloned());
        })?;
        Ok(ActionReport {
            action: request.action.clone(),
            exit,
            outputs,
        })
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        let outputs = self.with_record(&target, |record| {
            record.stage = LifecycleStage::Collected;
            record.outputs.clone()
        })?;
        Ok(CollectedTarget {
            handle: target.into_collected(),
            outputs,
        })
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        let mut records = self.records();
        match records.get_mut(instance_id) {
            Some(record) if record.stage != LifecycleStage::Destroyed => {
                record.stage = LifecycleStage::Destroyed;
                Ok(DestroyOutcome::Destroyed(
                    TargetHandle::new(*instance_id, record.target_id.clone(), record.os_family)
                        .into_destroyed(),
                ))
            }
            _ => Ok(DestroyOutcome::AlreadyGone),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, sync::Arc, thread};

    use luigi_core::{
        ports::{
            execution_target::{
                ActionExit, ActionRequest, CapturedOutput, DestroyOutcome, ExecutionTargetError,
                ExecutionTargetPort, TargetSpec,
            },
            os_family::OsFamily,
            target_lifecycle::{Created, LifecycleStage, TargetHandle},
        },
        primitives::ids::{SandboxProfileName, TargetId, TargetInstanceId},
        results::evidence::EvidenceKind,
        scenarios::actions::{ActionAllowlist, ActionName},
    };

    use super::InMemoryExecutionTarget;
    use crate::{
        contracts::execution_target::verify_execution_target_contract,
        sequential_id_source::SequentialIdSource,
    };

    fn fake() -> InMemoryExecutionTarget {
        InMemoryExecutionTarget::new(
            Arc::new(SequentialIdSource::new(1)),
            ActionAllowlist::standard(),
        )
    }

    fn spec(os_family: OsFamily) -> TargetSpec {
        TargetSpec {
            target_id: TargetId::new("demo").unwrap(),
            os_family,
            sandbox_profile: SandboxProfileName::new("default").unwrap(),
            snapshot: None,
        }
    }

    fn request(name: &str) -> ActionRequest {
        ActionRequest {
            action: ActionName::new(name).unwrap(),
            parameters: std::collections::BTreeMap::new(),
            probe: None,
        }
    }

    fn log_output(text: &[u8]) -> CapturedOutput {
        CapturedOutput::new(EvidenceKind::Log, text.to_vec()).unwrap()
    }

    fn unknown_handle() -> TargetHandle<Created> {
        TargetHandle::new(
            TargetInstanceId::from_ulid(ulid::Ulid::from_parts(77, 77)),
            TargetId::new("ghost").unwrap(),
            OsFamily::Linux,
        )
    }

    #[test]
    fn contract_when_run_against_fake_passes() {
        // Arrange
        let target = fake();

        // Act
        let result = verify_execution_target_contract(
            &target,
            &spec(OsFamily::Linux),
            &request("send_chat_turns"),
            &request("run_shell_command"),
        );

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn create_when_os_family_is_windows_returns_unsupported() {
        // Arrange
        let target = fake();

        // Act
        let error = target.create(&spec(OsFamily::Windows)).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ExecutionTargetError::OsFamilyUnsupported {
                requested: OsFamily::Windows
            }
        );
    }

    #[test]
    fn boot_when_instance_is_unknown_returns_unknown_instance() {
        // Arrange
        let target = fake();
        let handle = unknown_handle();
        let instance_id = handle.instance_id();

        // Act
        let error = target.boot(handle).unwrap_err();

        // Assert
        assert_eq!(error, ExecutionTargetError::UnknownInstance { instance_id });
    }

    #[test]
    fn start_when_instance_is_still_created_returns_adapter_failure() {
        // Arrange
        let target = fake();
        let created = target.create(&spec(OsFamily::Linux)).unwrap();
        let forged = TargetHandle::new(
            created.instance_id(),
            created.target_id().clone(),
            OsFamily::Linux,
        )
        .into_booted();

        // Act
        let error = target.start(forged).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Booted,
                ..
            }
        ));
        assert!(error.to_string().contains("is created, not booted"));
    }

    #[test]
    fn execute_when_handle_is_forged_running_returns_adapter_failure() {
        // Arrange
        let target = fake();
        let created = target.create(&spec(OsFamily::Linux)).unwrap();
        let instance_id = created.instance_id();
        let forged = created.into_booted().into_running();

        // Act
        let error = target
            .execute(&forged, &request("send_chat_turns"))
            .unwrap_err();

        // Assert
        assert!(matches!(
            error,
            ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Running,
                ..
            }
        ));
        assert_eq!(target.executed_actions(&instance_id), Vec::new());
    }

    #[test]
    fn execute_when_instance_is_unknown_returns_unknown_instance() {
        // Arrange
        let target = fake();
        let forged = unknown_handle().into_booted().into_running();

        // Act
        let error = target
            .execute(&forged, &request("send_chat_turns"))
            .unwrap_err();

        // Assert
        assert!(matches!(
            error,
            ExecutionTargetError::UnknownInstance { .. }
        ));
    }

    #[test]
    fn execute_when_action_not_allowlisted_returns_error_and_records_nothing() {
        // Arrange
        let target = fake();
        let running = target
            .start(
                target
                    .boot(target.create(&spec(OsFamily::Linux)).unwrap())
                    .unwrap(),
            )
            .unwrap();

        // Act
        let error = target
            .execute(&running, &request("run_shell_command"))
            .unwrap_err();

        // Assert
        assert_eq!(
            error,
            ExecutionTargetError::ActionNotAllowlisted {
                action: "run_shell_command".to_owned()
            }
        );
        assert_eq!(target.executed_actions(&running.instance_id()), Vec::new());
    }

    #[test]
    fn collect_when_instance_is_unknown_returns_unknown_instance() {
        // Arrange
        let target = fake();
        let forged = unknown_handle().into_booted().into_running();

        // Act
        let error = target.collect(forged).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            ExecutionTargetError::UnknownInstance { .. }
        ));
    }

    #[test]
    fn collect_when_actions_scripted_returns_all_outputs_in_order() {
        // Arrange
        let target = fake()
            .with_scripted_action(
                ActionName::new("send_chat_turns").unwrap(),
                ActionExit::Failed { code: 1 },
                vec![log_output(b"stale")],
            )
            .with_scripted_action(
                ActionName::new("send_chat_turns").unwrap(),
                ActionExit::Succeeded,
                vec![log_output(b"one"), log_output(b"two")],
            );
        let running = target
            .start(
                target
                    .boot(target.create(&spec(OsFamily::Linux)).unwrap())
                    .unwrap(),
            )
            .unwrap();
        let instance_id = running.instance_id();

        // Act
        target
            .execute(&running, &request("send_chat_turns"))
            .unwrap();
        target
            .execute(&running, &request("send_chat_turns"))
            .unwrap();
        let collected = target.collect(running).unwrap();

        // Assert
        assert_eq!(collected.outputs.len(), 4);
        assert_eq!(collected.outputs[0].content(), b"one");
        assert_eq!(target.executed_actions(&instance_id).len(), 2);
        assert_eq!(
            target.stage_of(&instance_id),
            Some(LifecycleStage::Collected)
        );
    }

    #[test]
    fn execute_when_failure_scripted_returns_failed_exit() {
        // Arrange
        let target = fake().with_scripted_action(
            ActionName::new("send_chat_turns").unwrap(),
            ActionExit::Failed { code: 7 },
            Vec::new(),
        );
        let running = target
            .start(
                target
                    .boot(target.create(&spec(OsFamily::Linux)).unwrap())
                    .unwrap(),
            )
            .unwrap();

        // Act
        let report = target
            .execute(&running, &request("send_chat_turns"))
            .unwrap();

        // Assert
        assert_eq!(report.exit, ActionExit::Failed { code: 7 });
    }

    #[test]
    fn execute_when_action_unscripted_succeeds_without_outputs() {
        // Arrange
        let target = fake();
        let running = target
            .start(
                target
                    .boot(target.create(&spec(OsFamily::Linux)).unwrap())
                    .unwrap(),
            )
            .unwrap();

        // Act
        let report = target
            .execute(&running, &request("send_chat_turns"))
            .unwrap();

        // Assert
        assert_eq!(report.exit, ActionExit::Succeeded);
        assert_eq!(report.outputs, Vec::new());
    }

    #[test]
    fn destroy_when_called_twice_returns_destroyed_then_already_gone() {
        // Arrange
        let target = fake();
        let created = target.create(&spec(OsFamily::Linux)).unwrap();
        let instance_id = created.instance_id();

        // Act
        let first = target.destroy(&instance_id).unwrap();
        let second = target.destroy(&instance_id).unwrap();

        // Assert
        assert!(matches!(first, DestroyOutcome::Destroyed(_)));
        assert_eq!(second, DestroyOutcome::AlreadyGone);
        assert_eq!(
            target.stage_of(&instance_id),
            Some(LifecycleStage::Destroyed)
        );
    }

    #[test]
    fn destroy_when_instance_never_existed_returns_already_gone() {
        // Arrange
        let target = fake();
        let instance_id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(5, 5));

        // Act
        let outcome = target.destroy(&instance_id).unwrap();

        // Assert
        assert_eq!(outcome, DestroyOutcome::AlreadyGone);
        assert_eq!(target.stage_of(&instance_id), None);
    }

    #[test]
    fn records_when_lock_was_poisoned_still_serves_reads() {
        // Arrange
        let target = fake();
        let created = target.create(&spec(OsFamily::Linux)).unwrap();
        let instance_id = created.instance_id();

        // Act
        thread::scope(|scope| {
            let _ = scope
                .spawn(|| {
                    let _guard = target.instances.lock().unwrap();
                    panic!("poison the lock on purpose");
                })
                .join();
        });

        // Assert
        assert_eq!(target.stage_of(&instance_id), Some(LifecycleStage::Created));
    }

    #[test]
    fn parallel_threads_when_sharing_one_fake_keep_instances_independent() {
        // Arrange
        let target = Arc::new(fake());

        // Act
        // Every thread must start before the first join, so collecting is required.
        #[allow(
            clippy::needless_collect,
            reason = "every thread must start before the first join"
        )]
        let handles: Vec<_> = (0..16_u8)
            .map(|_index| {
                let shared = Arc::clone(&target);
                thread::spawn(move || {
                    let mut ids = Vec::new();
                    for _round in 0..4_u8 {
                        let running = shared
                            .start(
                                shared
                                    .boot(shared.create(&spec(OsFamily::Linux)).unwrap())
                                    .unwrap(),
                            )
                            .unwrap();
                        let instance_id = running.instance_id();
                        shared
                            .execute(&running, &request("send_chat_turns"))
                            .unwrap();
                        let collected = shared.collect(running).unwrap();
                        assert_eq!(collected.outputs, Vec::new());
                        assert_eq!(shared.executed_actions(&instance_id).len(), 1);
                        assert!(matches!(
                            shared.destroy(&instance_id).unwrap(),
                            DestroyOutcome::Destroyed(_)
                        ));
                        ids.push(instance_id);
                    }
                    ids
                })
            })
            .collect();
        let all_ids: BTreeSet<TargetInstanceId> = handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect();

        // Assert
        assert_eq!(all_ids.len(), 64);
        assert!(
            all_ids
                .iter()
                .all(|id| target.stage_of(id) == Some(LifecycleStage::Destroyed))
        );
    }
}
