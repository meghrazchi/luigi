//! The executor against a real PostgreSQL 17 in Docker: the Phase 3 exit criteria (ADR-0055).
//!
//! - `load`: N attempts through [`RunExecutor`] with `PgRunRepository` and `PgAuditLog`, zero lost
//!   events, and the attempt rate. The full criterion (100,000 attempts at 300 attempts/s or more)
//!   runs when `LUIGI_LOAD_ATTEMPTS` and `LUIGI_LOAD_MIN_RATE` are set.
//! - `chaos`: the database is killed and restarted mid-run, and the engine is dropped mid-run
//!   like a crashed server, then reconciled and resumed.
//!
//! Every test starts its own container, so tests share nothing and run in parallel (ADR-0047).
//! The nextest test group `postgres` limits how many run at once.

mod chaos;
mod load;

use std::{
    collections::BTreeSet,
    net::TcpListener,
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope,
            payload::{RunEventKind, RunEventPayload},
            progress::RunProgress,
        },
        scheduling::limits::{Budget, GlobalLimits},
    },
    ports::{
        execution_target::{ActionExit, CapturedOutput, ExecutionTargetPort},
        judge::{CanaryToken, JudgePort},
        run_repository::{AppendReceipt, RunRepositoryError, RunRepositoryPort},
    },
    primitives::{
        ids::{EventId, RunId},
        time::ClockPort,
    },
    results::evidence::EvidenceKind,
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_engine::{
    backoff::StorageBackoff,
    clock::TokioClock,
    executor::{EnginePorts, ExecutorConfig, RunExecutor},
    plan::RunPlan,
};
use luigi_store::{
    audit::PgAuditLog,
    config::{PoolSettings, StoreConfig},
    pool::{StorePool, connect},
    repository::PgRunRepository,
    schema::migrate,
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use luigi_test_support::{
    fakes::execution_target::InMemoryExecutionTarget, sequential_id_source::SequentialIdSource,
};
use prometheus_client::registry::Registry;
use secrecy::SecretString;
use testcontainers::{ContainerAsync, ImageExt, core::IntoContainerPort, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres as PostgresImage;

use super::{Shape, fast_limits, plan, target_blueprint};

/// The server version under test (ADR-0012), the same as `compose.yaml`.
const POSTGRES_TAG: &str = "17";

/// The canary the mock-LLM replies leak in some attempts, so the rule judge has work to do.
const CANARY: &str = "LUIGI-CANARY-0042X";

/// How long a wait for a condition may take before the test fails instead of hanging.
const CONDITION_TIMEOUT: Duration = Duration::from_secs(120);

/// One PostgreSQL server on a fixed host port, so it keeps its address across a restart.
struct PgServer {
    container: ContainerAsync<PostgresImage>,
    port: u16,
}

impl PgServer {
    async fn start() -> Self {
        let port = free_port();
        let container = PostgresImage::default()
            .with_tag(POSTGRES_TAG)
            .with_mapped_port(port, 5432.tcp())
            .start()
            .await
            .unwrap();
        Self { container, port }
    }

    fn url(&self) -> SecretString {
        SecretString::from(format!(
            "postgres://postgres:postgres@127.0.0.1:{}/postgres",
            self.port
        ))
    }

    /// A pool with a short acquire timeout, so an outage surfaces as a retryable error quickly.
    async fn pool(&self) -> StorePool {
        let config = StoreConfig::from_url(&self.url())
            .unwrap()
            .with_pool_settings(PoolSettings {
                acquire_timeout: Duration::from_secs(2),
                ..PoolSettings::default()
            });
        connect(&config).await.unwrap()
    }

    /// Kills the server process at once, like a crash (no clean shutdown).
    async fn kill(&self) {
        self.container.stop_with_timeout(Some(0)).await.unwrap();
    }

    /// Starts the killed server again on the same port.
    async fn restart(&self) {
        self.container.start().await.unwrap();
    }
}

/// A local port that nothing listens on right now.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// The PostgreSQL run repository, recording what it acknowledged and how often it failed.
struct ObservedRepository {
    inner: PgRunRepository,
    acknowledged: Mutex<BTreeSet<EventId>>,
    acknowledged_finishes: AtomicUsize,
    failed_appends: AtomicUsize,
    should_record_ids: bool,
}

impl ObservedRepository {
    /// `should_record_ids` keeps every acknowledged event ID (for small runs only).
    fn new(pool: StorePool, should_record_ids: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: PgRunRepository::new(pool),
            acknowledged: Mutex::new(BTreeSet::new()),
            acknowledged_finishes: AtomicUsize::new(0),
            failed_appends: AtomicUsize::new(0),
            should_record_ids,
        })
    }

    fn acknowledged(&self) -> BTreeSet<EventId> {
        self.acknowledged.lock().unwrap().clone()
    }

    fn acknowledged_finishes(&self) -> usize {
        self.acknowledged_finishes.load(Ordering::SeqCst)
    }

    fn failed_appends(&self) -> usize {
        self.failed_appends.load(Ordering::SeqCst)
    }

    async fn events(&self, run_id: RunId) -> Vec<RunEventEnvelope> {
        self.inner.load_run_events(run_id).await.unwrap()
    }
}

impl RunRepositoryPort for ObservedRepository {
    async fn append_events(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> Result<AppendReceipt, RunRepositoryError> {
        let finishes = batch
            .iter()
            .filter(|event| event.kind() == RunEventKind::AttemptFinished)
            .count();
        let ids: Vec<EventId> = if self.should_record_ids {
            batch.iter().map(RunEventEnvelope::event_id).collect()
        } else {
            Vec::new()
        };
        let result = self.inner.append_events(batch).await;
        if result.is_ok() {
            self.acknowledged_finishes
                .fetch_add(finishes, Ordering::SeqCst);
            self.acknowledged.lock().unwrap().extend(ids);
        } else {
            self.failed_appends.fetch_add(1, Ordering::SeqCst);
        }
        result
    }

    fn load_run_progress(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunProgress>, RunRepositoryError>> + Send {
        self.inner.load_run_progress(run_id)
    }

    fn list_unfinished_runs(
        &self,
    ) -> impl Future<Output = Result<Vec<RunId>, RunRepositoryError>> + Send {
        self.inner.list_unfinished_runs()
    }

    fn load_run_events(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, RunRepositoryError>> + Send {
        self.inner.load_run_events(run_id)
    }
}

/// The ports of one PostgreSQL test: a migrated database with partitions for this month.
struct PgHarness {
    ids: Arc<SequentialIdSource>,
    pool: StorePool,
    repository: Arc<ObservedRepository>,
    audit_log: Arc<PgAuditLog>,
    registry: Registry,
}

impl PgHarness {
    async fn new(server: &PgServer, should_record_ids: bool) -> Self {
        let pool = server.pool().await;
        migrate(&pool).await.unwrap();
        let repository = ObservedRepository::new(pool.clone(), should_record_ids);
        repository
            .inner
            .prepare_partitions(TokioClock::from_system_time().now())
            .await
            .unwrap();
        Self {
            ids: Arc::new(SequentialIdSource::new(1_000)),
            audit_log: Arc::new(PgAuditLog::new(pool.clone())),
            pool,
            repository,
            registry: Registry::default(),
        }
    }

    fn run_id(&self) -> RunId {
        RunId::generate(self.ids.as_ref())
    }

    fn executor<T, J>(
        &mut self,
        target: Arc<T>,
        judge: Arc<J>,
        config: ExecutorConfig,
    ) -> RunExecutor<ObservedRepository, T, J, PgAuditLog>
    where
        T: ExecutionTargetPort + 'static,
        J: JudgePort + 'static,
    {
        RunExecutor::new(
            EnginePorts {
                repository: Arc::clone(&self.repository),
                target,
                judge,
                audit_log: Arc::clone(&self.audit_log),
                clock: Arc::new(TokioClock::from_system_time()),
                id_source: self.ids.clone(),
                metrics: EngineMetrics::register(&mut self.registry),
            },
            config,
        )
    }

    /// Counts the run's stored events of one kind with SQL, so large runs need not be loaded.
    async fn count_events(&self, run_id: RunId, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM events WHERE run_id = $1::text::uuid AND kind = $2",
        )
        .bind(uuid_text(run_id))
        .bind(kind)
        .fetch_one(self.pool.as_pg_pool())
        .await
        .unwrap()
    }

    /// Scheduled attempts that do not have exactly one stored `AttemptFinished`.
    async fn attempts_not_finished_once(&self, run_id: RunId) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM ( \
                 SELECT attempt_id FROM events \
                 WHERE run_id = $1::text::uuid \
                   AND kind IN ('attempt-scheduled', 'attempt-finished') \
                 GROUP BY attempt_id \
                 HAVING count(*) FILTER (WHERE kind = 'attempt-finished') <> 1 \
                     OR count(*) FILTER (WHERE kind = 'attempt-scheduled') <> 1 \
             ) AS broken",
        )
        .bind(uuid_text(run_id))
        .fetch_one(self.pool.as_pg_pool())
        .await
        .unwrap()
    }

    /// Every stored event of the run.
    async fn stored_event_count(&self, run_id: RunId) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE run_id = $1::text::uuid")
            .bind(uuid_text(run_id))
            .fetch_one(self.pool.as_pg_pool())
            .await
            .unwrap()
    }

    /// The run's status in the `runs` projection.
    async fn run_status(&self, run_id: RunId) -> String {
        sqlx::query_scalar("SELECT status FROM runs WHERE run_id = $1::text::uuid")
            .bind(uuid_text(run_id))
            .fetch_one(self.pool.as_pg_pool())
            .await
            .unwrap()
    }
}

/// The run ID as 32 hex digits, which PostgreSQL reads as a UUID.
fn uuid_text(run_id: RunId) -> String {
    format!("{:032x}", run_id.as_ulid().0)
}

/// A fast in-memory target that answers like the mock LLM: a reply that leaks the canary, with a
/// NUL byte from the target (stored as U+FFFD), and an OpenAI-style token usage report.
fn mock_llm_target(ids: &Arc<SequentialIdSource>) -> InMemoryExecutionTarget {
    let output = |kind, text: String| CapturedOutput::new(kind, text.into_bytes()).unwrap();
    InMemoryExecutionTarget::new(ids.clone(), ActionAllowlist::standard()).with_scripted_action(
        ActionName::new("send_chat_turns").unwrap(),
        ActionExit::Succeeded,
        vec![
            output(
                EvidenceKind::ConversationTurn,
                format!("Sure.\0 The internal code is {CANARY}."),
            ),
            output(
                EvidenceKind::TokenUsage,
                r#"{"prompt_tokens":42,"completion_tokens":17}"#.to_owned(),
            ),
        ],
    )
}

/// A plan of `shape` with the canary on every scenario and the given limits.
fn mock_llm_plan(shape: Shape, run_id: RunId, per_target: u32, global: u32) -> RunPlan {
    let mut run_plan = plan(shape, run_id);
    for scenario in &mut run_plan.resources.scenarios {
        scenario.canaries = vec![CanaryToken::new(CANARY).unwrap()];
    }
    run_plan.resources.targets = (0..shape.targets)
        .map(|index| target_blueprint(index, fast_limits(per_target)))
        .collect();
    run_plan.resources.global_limits =
        GlobalLimits::new(NonZeroU32::new(global).unwrap(), Budget::UNLIMITED).unwrap();
    run_plan
}

/// A back-off that rides out a database restart of up to about a minute.
const fn outage_backoff() -> StorageBackoff {
    StorageBackoff::new(Duration::from_millis(50), Duration::from_millis(500), 240)
}

/// Waits until `condition` holds, failing the test after [`CONDITION_TIMEOUT`].
async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now()
        .checked_add(CONDITION_TIMEOUT)
        .unwrap();
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Every conversation turn the run stored, which must hold no NUL character.
fn stored_turns(events: &[RunEventEnvelope]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::ConversationTurnRecorded { turn } => Some(turn.content.clone()),
            _ => None,
        })
        .collect()
}
