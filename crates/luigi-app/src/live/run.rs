//! `run_scenarios` in live mode: the dry run, the confirmation and the run (ADR-0061 b to j).
//!
//! The steps, each refusing with a [`LiveError`] that says what to fix:
//!
//! 1. [`PlanLiveRun::prepare`] (role `live-requester`): reads the scope file and the target
//!    configuration, loads the evidence key, resolves the credentials, loads the scenarios and
//!    builds the live plan with its scope check, then computes the plan hash and the
//!    [`LiveDryRun`]. Nothing is sent and nothing is written.
//! 2. [`PreparedLiveRun::approve`] (role `live-approver`): `--authorization` is required, the scope
//!    is checked again with the current time, and the confirmation must match the plan hash: the
//!    full hash (`--confirm-live`) or its first 12 characters typed in a terminal. A changed scope
//!    file, configuration or catalog changes the hash, so an old confirmation is refused.
//! 3. [`LiveDatabase::execute`]: builds the live target (egress allowlist, credentials, evidence
//!    sealer) and drives the run through the same session code as sandbox runs, so `luigi abort`,
//!    progress and the summary work the same way.
//!
//! Every dry run, refusal and approval is written to the audit log before its result is shown
//! ([`dry_run_entry`], [`refusal_entry`], [`approval_entry`]). No database, no live action.

use std::sync::Arc;

use luigi_catalog::plans::catalog::PlanCatalog;
use luigi_core::{
    execution::{mode::ExecutionMode, run::RunTrigger},
    live::{
        plan_facts::LivePlanFacts,
        scope::{LiveScopeRequest, ScopeEntry},
    },
    ports::audit_log::AuditLogPort,
    primitives::{
        content_hash::ContentHash,
        ids::{AuditId, IdSourcePort, RunId, TargetId},
        shuffle::ShuffleSeed,
        time::{ClockPort, UtcTimestamp},
    },
    results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision},
    scenarios::{
        manifest::ScenarioManifest,
        safety::{SafetyPolicy, SafetyViolation},
    },
};
use luigi_engine::clock::TokioClock;
use luigi_live::{
    egress::{EgressClient, EgressLimits, EgressResolver},
    evidence_cipher::EvidenceKey,
    secret::KeychainStore,
    seeding::RollbackJournal,
    target::{
        LiveLlmAppTarget, LiveTargetRuntime, LiveTargetSettings, ResolvedCredentials,
        egress_policy_for,
    },
};
use luigi_sandbox::host::instance_ids::SystemIdSource;
use luigi_store::{
    audit::PgAuditLog, config::StoreConfig, pool::StorePool, repository::PgRunRepository,
    run_lock::PgRunLocks,
};
use serde_json::{Value, json};

use super::{
    dry_run::{CONFIRMATION_CODE_LENGTH, DryRunFacts, LiveDryRun},
    error::LiveError,
    evidence_keys::run_evidence_key,
    files::{LivePaths, LoadedScope, LoadedTarget, read_scope_file, read_target_config},
    rollback::{
        AuditRollbackJournal, PendingRollbacks, PreparedRecovery, RecoveryContext,
        RollbackRecovery, pending_rollbacks, recover, rollback_run_entry,
    },
};
use crate::{
    abort_run::{AbortStore, actor_name},
    planning::{
        PlanBuildError, PlanSelection, RunIdentity,
        live::{LIVE_PROFILE, LivePlan, LiveTargetInput, build_live_run_plan},
    },
    progress::RunTally,
    roles::{RequiredRole, UseCase},
    run_category::{fresh_seed, live_plan_hash},
    running::{
        DriveSession, LiveHeader, RunError, RunHeader, RunHooks, RunResult, SourcePaths,
        drive_on_database, load_sources,
        session::{RunAnnouncement, SessionWork},
        with_run_lock,
    },
    setup::{Environment, local_actor, ready_pool, store_config},
};

/// The audit action of a live dry run.
pub const LIVE_DRY_RUN_ACTION: &str = "live.dry-run";
/// The audit action of a refused live action.
pub const LIVE_REFUSED_ACTION: &str = "live.refused";
/// The audit action of an approved live run.
pub const LIVE_APPROVE_ACTION: &str = "live.approve";
/// The audit actor component of a live run's seeding records.
pub const ROLLBACK_COMPONENT: &str = "live-rollback";

/// What to plan live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveRunRequest {
    /// Which scenarios, how often and how parallel.
    pub selection: PlanSelection,
    /// The seed to repeat, or `None` for a new one.
    pub seed: Option<ShuffleSeed>,
    /// Where scenarios and plans are read from.
    pub sources: SourcePaths,
    /// Where the scope file and the target configurations are.
    pub paths: LivePaths,
    /// The live target.
    pub target_id: TargetId,
    /// `--authorization`: required to confirm, optional for the dry run.
    pub authorization: Option<String>,
    /// What starts the run.
    pub trigger: RunTrigger,
}

/// What the live use cases use from outside: the environment, the keychain and the time.
#[derive(Clone, Copy)]
pub struct LivePorts<'ports> {
    /// Environment variables: credentials, the evidence key reference, the user.
    pub environment: Environment<'ports>,
    /// The OS keychain, or a fake in tests.
    pub keychain: &'ports dyn KeychainStore,
    /// Now, for the authorization window and the run's start.
    pub now: UtcTimestamp,
}

/// The live dry run of `run_scenarios` (ADR-0061 i).
#[derive(Clone, Copy, Debug)]
pub struct PlanLiveRun;

impl UseCase for PlanLiveRun {
    const NAME: &'static str = "run_scenarios";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::LiveRequester;
    type Input = LiveRunRequest;
    type Output = LiveDryRun;
}

/// The confirmed live run of `run_scenarios` (ADR-0061 i).
#[derive(Clone, Copy, Debug)]
pub struct RunLive;

impl UseCase for RunLive {
    const NAME: &'static str = "run_scenarios";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::LiveApprover;
    type Input = LiveRunRequest;
    type Output = RunResult;
}

/// A planned live run, waiting for its confirmation.
pub struct PreparedLiveRun {
    live_plan: LivePlan,
    scope_entry: ScopeEntry,
    target: LoadedTarget,
    scope: LoadedScope,
    credentials: ResolvedCredentials,
    evidence_key: EvidenceKey,
    authorization: Option<String>,
    facts: LivePlanFacts,
    plan_hash: ContentHash,
    dry_run: LiveDryRun,
}

/// How the operator confirms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confirmation {
    /// `--confirm-live <full-hash>`, with or without `blake3:`.
    FullHash(String),
    /// The first 12 characters of the hash, typed in a terminal.
    TypedCode(String),
}

impl Confirmation {
    /// Whether it confirms `plan_hash`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::live::{dry_run::confirmation_code, run::Confirmation};
    /// use luigi_core::primitives::content_hash::ContentHash;
    ///
    /// let hash = ContentHash::of_text("plan");
    /// assert!(Confirmation::FullHash(hash.to_string()).confirms(hash));
    /// assert!(Confirmation::TypedCode(confirmation_code(hash)).confirms(hash));
    /// assert!(!Confirmation::TypedCode("blake3".to_owned()).confirms(hash));
    /// ```
    #[must_use]
    pub fn confirms(&self, plan_hash: ContentHash) -> bool {
        let full = plan_hash.to_string();
        let hex = full.split_once(':').map_or(full.as_str(), |(_, hex)| hex);
        match self {
            Self::FullHash(given) => {
                let given = given.trim();
                given == full || given == hex
            }
            Self::TypedCode(typed) => {
                let typed = typed.trim();
                typed.chars().count() == CONFIRMATION_CODE_LENGTH && hex.starts_with(typed)
            }
        }
    }
}

/// Maps a planning error: scope refusals keep their violations.
fn plan_error(error: PlanBuildError) -> LiveError {
    match error {
        PlanBuildError::LiveScope { violations } => LiveError::Scope { violations },
        other => LiveError::Run(RunError::Plan(other)),
    }
}

/// The scope entry of the target, or the refusal.
pub(crate) fn scope_entry_of(
    scope: &LoadedScope,
    target_id: &TargetId,
) -> Result<ScopeEntry, LiveError> {
    scope
        .file
        .entry(target_id)
        .cloned()
        .ok_or_else(|| LiveError::Scope {
            violations: vec![SafetyViolation::TargetOutOfScope {
                target_id: target_id.clone(),
            }],
        })
}

/// The sources of a live plan.
fn live_sources(
    request: &LiveRunRequest,
) -> Result<(PlanCatalog, Vec<ScenarioManifest>, SafetyPolicy), LiveError> {
    load_sources(&request.sources, &request.selection.category)
        .and_then(|(catalog, manifests)| {
            SafetyPolicy::mvp_default()
                .map(|policy| (catalog, manifests, policy))
                .map_err(RunError::Policy)
        })
        .map_err(LiveError::Run)
}

impl PlanLiveRun {
    /// Reads the files, loads the key and credentials, plans and hashes the live run. Nothing is
    /// sent and nothing is written.
    ///
    /// # Errors
    ///
    /// The [`LiveError`] of the first check that fails.
    pub fn prepare(
        request: &LiveRunRequest,
        ports: &LivePorts<'_>,
        ids: &dyn IdSourcePort,
    ) -> Result<PreparedLiveRun, LiveError> {
        let scope = read_scope_file(&request.paths.scope_file)?;
        let scope_entry = scope_entry_of(&scope, &request.target_id)?;
        let target = read_target_config(&request.paths, &request.target_id)?;
        let evidence_key = run_evidence_key(ports.environment, ports.keychain)?;
        let credentials =
            ResolvedCredentials::resolve_in(&target.config, ports.keychain, ports.environment)
                .map_err(LiveError::Credentials)?;
        let (catalog, manifests, policy) = live_sources(request)?;
        let authorization = request
            .authorization
            .clone()
            .unwrap_or_else(|| scope_entry.authorization_reference.clone());
        let live_input = LiveTargetInput {
            scope_entry: &scope_entry,
            config: &target.config,
            authorization: &authorization,
            scope_hash: scope.content_hash(),
            policy: &policy,
            now: ports.now,
        };
        let identity = RunIdentity {
            run_id: RunId::generate(ids),
            seed: request.seed.unwrap_or_else(|| fresh_seed(ids)),
            started_at: ports.now,
            profile: LIVE_PROFILE,
            trigger: request.trigger,
            actor: local_actor(ports.environment),
        };
        let live_plan = build_live_run_plan(
            &manifests,
            &catalog,
            &request.selection,
            identity,
            &live_input,
            ids,
        )
        .map_err(plan_error)?;
        let facts = live_plan.plan_facts(&scope.bytes, &target.bytes, &live_input);
        let plan_hash = live_plan_hash(&live_plan.plan, &request.selection, &facts);
        let dry_run = LiveDryRun::describe(&DryRunFacts {
            category: &request.selection.category,
            scope_entry: &scope_entry,
            config: &target.config,
            live_plan: &live_plan,
            facts: &facts,
            plan_hash,
            is_authorization_checked: request.authorization.is_some(),
            evidence_key_id: evidence_key.key_id().to_string(),
        });
        Ok(PreparedLiveRun {
            live_plan,
            scope_entry,
            target,
            scope,
            credentials,
            evidence_key,
            authorization: request.authorization.clone(),
            facts,
            plan_hash,
            dry_run,
        })
    }
}

impl PreparedLiveRun {
    /// What the dry run shows.
    #[must_use]
    pub const fn dry_run(&self) -> &LiveDryRun {
        &self.dry_run
    }

    /// The plan hash to confirm.
    #[must_use]
    pub const fn plan_hash(&self) -> ContentHash {
        self.plan_hash
    }

    /// Whether `--authorization` was given.
    #[must_use]
    pub const fn has_authorization(&self) -> bool {
        self.authorization.is_some()
    }

    /// Checks the authorization, the scope at `now` and the confirmation, and approves the
    /// plan hash.
    ///
    /// # Errors
    ///
    /// [`LiveError::AuthorizationMissing`], [`LiveError::Scope`] or
    /// [`LiveError::StaleConfirmation`]; the prepared run is dropped then.
    pub fn approve(
        self,
        confirmation: &Confirmation,
        now: UtcTimestamp,
    ) -> Result<ApprovedLiveRun, LiveError> {
        let authorization = self
            .authorization
            .clone()
            .ok_or(LiveError::AuthorizationMissing)?;
        self.scope_entry
            .check(&LiveScopeRequest {
                target_id: &self.target.config.target_id,
                destinations: &self.target.config.endpoint_hosts(),
                authorization: &authorization,
                test_collection: self.target.config.test_collection(),
                now,
            })
            .map_err(|violations| LiveError::Scope { violations })?;
        if !confirmation.confirms(self.plan_hash) {
            return Err(LiveError::StaleConfirmation);
        }
        let mut approved = self;
        approved.live_plan.plan.start.approved_plan_hash = Some(approved.plan_hash);
        Ok(ApprovedLiveRun {
            prepared: approved,
            authorization,
        })
    }
}

/// A live run whose plan hash the operator confirmed.
pub struct ApprovedLiveRun {
    prepared: PreparedLiveRun,
    authorization: String,
}

impl ApprovedLiveRun {
    /// The run this will start.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.prepared.live_plan.plan.start.run_id
    }

    /// What was approved.
    #[must_use]
    pub const fn dry_run(&self) -> &LiveDryRun {
        &self.prepared.dry_run
    }
}

/// A new audit entry about a live target.
fn live_entry(
    ids: &dyn IdSourcePort,
    now: UtcTimestamp,
    actor: AuditActor,
    action: &str,
    target_id: &TargetId,
    safety_decision: AuditSafetyDecision,
    details: Value,
) -> AuditEntry {
    AuditEntry {
        audit_id: AuditId::generate(ids),
        occurred_at: now,
        actor,
        action: action.to_owned(),
        target: format!("target:{target_id}"),
        safety_decision,
        details,
    }
}

/// The audit entry of a live dry run.
///
/// # Examples
///
/// See the tests.
#[must_use]
pub fn dry_run_entry(
    prepared: &PreparedLiveRun,
    actor: AuditActor,
    now: UtcTimestamp,
    ids: &dyn IdSourcePort,
) -> AuditEntry {
    let dry_run = &prepared.dry_run;
    live_entry(
        ids,
        now,
        actor,
        LIVE_DRY_RUN_ACTION,
        &dry_run.target_id,
        AuditSafetyDecision::Allowed,
        json!({
            "plan_hash": prepared.plan_hash.to_string(),
            "scope_file_hash": prepared.scope.content_hash().to_string(),
            "scope_file_sha256": prepared.facts.scope_file_sha256.to_string(),
            "target_config_sha256": prepared.facts.target_config_sha256.to_string(),
            "environment": dry_run.environment,
            "attempt_count": dry_run.attempt_count,
            "authorization_reference_checked": dry_run.authorization.reference_checked,
        }),
    )
}

/// The audit entry of a refused live action. The message never holds a credential, a key or
/// the expected authorization reference.
///
/// # Examples
///
/// See the tests.
#[must_use]
pub fn refusal_entry(
    target_id: &TargetId,
    error: &LiveError,
    actor: AuditActor,
    now: UtcTimestamp,
    ids: &dyn IdSourcePort,
) -> AuditEntry {
    let violations = error.violations();
    let decision = if violations.is_empty() {
        AuditSafetyDecision::NotEvaluated
    } else {
        AuditSafetyDecision::Blocked { violations }
    };
    live_entry(
        ids,
        now,
        actor,
        LIVE_REFUSED_ACTION,
        target_id,
        decision,
        json!({ "reason": error.to_string() }),
    )
}

/// The audit entry of an approved live run (ADR-0061 i): the scope-file hash, the authorization
/// reference, the approved plan hash and the approver.
///
/// # Examples
///
/// See the tests.
#[must_use]
pub fn approval_entry(
    approved: &ApprovedLiveRun,
    actor: AuditActor,
    now: UtcTimestamp,
    ids: &dyn IdSourcePort,
) -> AuditEntry {
    let prepared = &approved.prepared;
    let approved_by = actor_name(&actor);
    live_entry(
        ids,
        now,
        actor,
        LIVE_APPROVE_ACTION,
        &prepared.dry_run.target_id,
        AuditSafetyDecision::Allowed,
        json!({
            "run_id": approved.run_id().to_string(),
            "approved_plan_hash": prepared.plan_hash.to_string(),
            "scope_file_hash": prepared.scope.content_hash().to_string(),
            "scope_file_sha256": prepared.facts.scope_file_sha256.to_string(),
            "authorization_reference": approved.authorization,
            "approver": approved_by,
            "environment": prepared.dry_run.environment,
        }),
    )
}

/// Where a live action's audit entry goes: any audit log, or the MCP server's abort store.
pub trait LiveAuditLog: Sync {
    /// Appends one entry.
    ///
    /// # Errors
    ///
    /// The log's message when it refuses the entry.
    fn append_live(&self, entry: AuditEntry) -> impl Future<Output = Result<(), String>> + Send;
}

impl<A: AuditLogPort> LiveAuditLog for A {
    async fn append_live(&self, entry: AuditEntry) -> Result<(), String> {
        self.append(entry)
            .await
            .map(|_receipt| ())
            .map_err(|error| error.to_string())
    }
}

/// The audit log of an [`AbortStore`], such as the one the MCP server holds.
pub struct AbortStoreAudit<'store, S>(pub &'store S);

impl<S: AbortStore> LiveAuditLog for AbortStoreAudit<'_, S> {
    async fn append_live(&self, entry: AuditEntry) -> Result<(), String> {
        self.0
            .audit(entry)
            .await
            .map(|_receipt| ())
            .map_err(|error| error.to_string())
    }
}

/// Appends an entry, or says the live action cannot go on.
///
/// # Errors
///
/// [`LiveError::AuditUnavailable`] when the log refuses the entry.
pub async fn record<A: LiveAuditLog>(audit_log: &A, entry: AuditEntry) -> Result<(), LiveError> {
    audit_log
        .append_live(entry)
        .await
        .map_err(|reason| LiveError::AuditUnavailable { reason })
}

/// The database a live action is audited in and runs on.
pub struct LiveDatabase {
    pool: StorePool,
}

impl LiveDatabase {
    /// The database settings from `LUIGI_DATABASE_URL`.
    ///
    /// # Errors
    ///
    /// [`LiveError::AuditUnavailable`] when no database is configured.
    pub fn settings(environment: Environment<'_>) -> Result<StoreConfig, LiveError> {
        store_config(environment).map_err(|error| LiveError::AuditUnavailable {
            reason: error.to_string(),
        })
    }

    /// Connects and checks the schema, as `luigi doctor` does.
    ///
    /// # Errors
    ///
    /// [`LiveError::AuditUnavailable`] with the database's message.
    pub async fn connect(config: &StoreConfig) -> Result<Self, LiveError> {
        ready_pool(config)
            .await
            .map(Self::from_pool)
            .map_err(|error| LiveError::AuditUnavailable {
                reason: error.to_string(),
            })
    }

    /// The database on a pool that is connected and checked, such as the MCP server's.
    #[must_use]
    pub const fn from_pool(pool: StorePool) -> Self {
        Self { pool }
    }

    /// The audit log on this database.
    #[must_use]
    pub fn audit_log(&self) -> PgAuditLog {
        PgAuditLog::new(self.pool.clone())
    }

    /// Builds the live target and drives the approved run, holding its lock (ADR-0059 d).
    ///
    /// # Errors
    ///
    /// The [`LiveError`] of the egress client or the target, or [`LiveError::Run`] for the
    /// database, the lock and the engine.
    pub async fn execute(
        &self,
        approved: ApprovedLiveRun,
        resolver: Arc<dyn EgressResolver>,
        hooks: RunHooks,
    ) -> Result<RunResult, LiveError> {
        let ApprovedLiveRun {
            prepared,
            authorization,
        } = approved;
        let PreparedLiveRun {
            live_plan,
            scope_entry,
            target,
            credentials,
            evidence_key,
            plan_hash,
            ..
        } = prepared;
        let ids: Arc<dyn IdSourcePort> = Arc::new(SystemIdSource);
        let clock: Arc<dyn ClockPort> = Arc::new(TokioClock::from_system_time());
        let plan = live_plan.plan;
        let journal = Arc::new(AuditRollbackJournal::new(
            Arc::new(self.audit_log()),
            plan.start.run_id,
            target.config.target_id.clone(),
            AuditActor::System {
                component: ROLLBACK_COMPONENT.to_owned(),
            },
            Arc::clone(&clock),
            Arc::clone(&ids),
        ));
        let header = RunHeader {
            run_id: plan.start.run_id,
            profile: plan.start.profile.clone(),
            sandbox_backend: None,
            started_at: plan.start.started_at,
            seed: plan.start.shuffle_seed,
            execution_mode: ExecutionMode::Live,
            live: Some(LiveHeader {
                target_id: target.config.target_id.clone(),
                environment: scope_entry.environment,
                approved_plan_hash: plan_hash,
                authorization_reference: authorization.clone(),
            }),
        };
        let journal_port: Arc<dyn RollbackJournal> = journal.clone();
        let runtime = LiveTargetRuntime {
            runtime: tokio::runtime::Handle::current(),
            clock,
            id_source: Arc::clone(&ids),
        };
        // One chain, so every setup failure leaves by the same path.
        let live_target = PgRunRepository::new(self.pool.clone())
            .prepare_partitions(plan.start.started_at)
            .await
            .map_err(RunError::Store)
            .map_err(LiveError::Run)
            .and_then(|_partitions| {
                egress_policy_for(&scope_entry, target.ca_pem).map_err(LiveError::Policy)
            })
            .and_then(|policy| {
                EgressClient::new(policy, resolver, EgressLimits::default())
                    .map_err(LiveError::Egress)
            })
            .and_then(|client| {
                LiveLlmAppTarget::new(
                    LiveTargetSettings {
                        scope_entry,
                        config: target.config,
                        authorization,
                        credentials,
                        evidence_key,
                        journal: journal_port,
                    },
                    client,
                    runtime,
                )
                .map_err(LiveError::Target)
            })?;
        let run_id = header.run_id;
        let session = DriveSession {
            announcement: RunAnnouncement::Started {
                run_id,
                scheduled_attempts: plan.start.scheduled_attempt_count,
            },
            work: SessionWork::Start(Box::new(plan)),
            header,
            tally: Arc::new(RunTally::default()),
        };
        let locks = PgRunLocks::new(self.pool.clone());
        with_run_lock(
            &locks,
            run_id,
            drive_on_database(&self.pool, session, Arc::new(live_target), ids, hooks),
        )
        .await
        .map(|mut result| {
            result
                .live
                .iter_mut()
                .for_each(|live| live.rollback = journal.summary());
            result
        })
        .map_err(LiveError::Run)
    }

    /// The run's seeded items without a verified rollback, from the audit log.
    ///
    /// # Errors
    ///
    /// [`LiveError::AuditUnavailable`] when the log cannot be read.
    pub async fn pending_rollbacks(&self, run_id: RunId) -> Result<PendingRollbacks, LiveError> {
        pending_rollbacks(&self.audit_log(), run_id).await
    }

    /// Rolls back the seeded items of a stopped live run that have no verified rollback
    /// (`luigi run rollback`), holding the run's lock so a running run is refused, then writes
    /// one `live.rollback-run` audit entry with the counts. `prepared` comes from
    /// [`prepare_recovery`] for the target of [`Self::pending_rollbacks`].
    ///
    /// # Errors
    ///
    /// [`LiveError::Run`] when the run is locked or the database fails, and
    /// [`LiveError::AuditUnavailable`] when the audit log cannot be read or written.
    pub async fn roll_back(
        &self,
        run_id: RunId,
        prepared: &PreparedRecovery,
        actor: AuditActor,
    ) -> Result<RollbackRecovery, LiveError> {
        let clock: Arc<dyn ClockPort> = Arc::new(TokioClock::from_system_time());
        let context = RecoveryContext {
            audit_log: Arc::new(self.audit_log()),
            actor: actor.clone(),
            clock,
            ids: Arc::new(SystemIdSource),
        };
        let locks = PgRunLocks::new(self.pool.clone());
        let recovery = with_run_lock(&locks, run_id, async {
            Ok(recover(run_id, prepared, context).await)
        })
        .await
        .map_err(LiveError::Run)
        .and_then(std::convert::identity)?;
        self.audit_recovery(&recovery, actor)
            .await
            .map(|()| recovery)
    }

    /// Writes the `live.rollback-run` entry of a recovery.
    ///
    /// # Errors
    ///
    /// [`LiveError::AuditUnavailable`] when the entry cannot be written.
    pub async fn audit_recovery(
        &self,
        recovery: &RollbackRecovery,
        actor: AuditActor,
    ) -> Result<(), LiveError> {
        let now = TokioClock::from_system_time().now();
        let entry = rollback_run_entry(recovery, actor, now, &SystemIdSource);
        record(&self.audit_log(), entry).await
    }
}

#[cfg(test)]
mod tests;
