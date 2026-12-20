//! What every request of one server shares: the stores, the folders, the live settings, the
//! background runs, the caller, the metrics and the stream limit (ADR-0065).

use std::{sync::Arc, time::Duration};

use luigi_app::{
    background::RunSupervisor,
    live::{config_file::LuigiConfig, evidence_keys::EvidenceKeyRing, files::LivePaths},
    roles::Caller,
    running::{SourcePaths, TargetStarter, start_run_target},
    stores::{SharedEnvironment, Stores},
};
use luigi_core::results::audit_chain::AuditActor;
use luigi_live::{
    egress::resolver::{EgressResolver, SystemResolver},
    secret::{KeychainStore, OsKeychain},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::metrics::ApiMetrics;

/// How many event streams may be open at once.
pub const MAX_EVENT_STREAMS: usize = 32;

/// How long a request other than a stream may take.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How often an event stream reads the run's events.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// How often an idle event stream sends a comment, so proxies and clients keep it open.
pub const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(15);

/// The session name of the local user's audit entries.
pub const LOCAL_SESSION: &str = "local-api";

/// What the server knows about live mode (ADR-0004, ADR-0065).
///
/// That is the configuration file (whose `[api] allow_live` is `false` by default), the
/// evidence keys that open sealed live evidence, the keychain and resolver of target checks,
/// and where the scope file and the target configurations are.
#[derive(Clone)]
pub struct ApiLive {
    /// The configuration file.
    pub config: LuigiConfig,
    /// The keys that open sealed live evidence.
    pub evidence_keys: Arc<EvidenceKeyRing>,
    /// Where credentials are read.
    pub keychain: Arc<dyn KeychainStore>,
    /// How target host names are resolved.
    pub resolver: Arc<dyn EgressResolver>,
    /// The scope file and the targets folder.
    pub paths: LivePaths,
    /// The environment of live steps: empty unless `allow_live`.
    pub environment: SharedEnvironment,
}

impl ApiLive {
    /// Live mode off, with no keys and no files.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            config: LuigiConfig::default(),
            evidence_keys: Arc::new(EvidenceKeyRing::none()),
            keychain: Arc::new(OsKeychain::new()),
            resolver: Arc::new(SystemResolver),
            paths: LivePaths::resolve(None, None, &|_| None),
            environment: Arc::new(|_: &str| None),
        }
    }

    /// Whether the configuration lets the API plan live runs and touch live targets.
    #[must_use]
    pub const fn allows_live(&self) -> bool {
        self.config.api.allow_live
    }
}

impl std::fmt::Debug for ApiLive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApiLive")
            .field("allow_live", &self.config.api.allow_live)
            .field("evidence_keys", &self.evidence_keys.keys.len())
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

/// How long requests may take, and how event streams read and keep alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// How long a request other than a stream may take.
    pub request_timeout: Duration,
    /// How often a stream reads the run's events.
    pub poll_interval: Duration,
    /// How often an idle stream sends a comment.
    pub keep_alive: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            keep_alive: DEFAULT_KEEP_ALIVE,
        }
    }
}

/// What every request of one server shares.
pub struct ApiState<S> {
    /// The database, or fakes in tests.
    pub stores: S,
    /// The scenario and catalog folders.
    pub sources: SourcePaths,
    /// The server's environment: database settings and the user name.
    pub environment: SharedEnvironment,
    /// The live settings.
    pub live: ApiLive,
    /// The background runs.
    pub supervisor: RunSupervisor,
    /// How runs start the run target of the selected backend.
    pub start_target: &'static TargetStarter,
    /// Who the server acts for.
    pub caller: Caller,
    /// The request metrics.
    pub metrics: ApiMetrics,
    /// The open event streams.
    pub streams: Arc<Semaphore>,
    /// The request timeout and how event streams read and keep alive.
    pub timing: Timing,
    /// Cancelled when the server stops: open event streams end.
    pub stopping: CancellationToken,
}

impl<S: Stores> ApiState<S> {
    /// The state of a server for the local user, who holds every role, on `stores` and the
    /// folders of `sources`. Live mode is off; runs start the real run target of the selected backend.
    #[must_use]
    pub fn new(stores: S, sources: SourcePaths, environment: SharedEnvironment) -> Self {
        Self {
            stores,
            sources,
            environment,
            live: ApiLive::disabled(),
            supervisor: RunSupervisor::default(),
            start_target: &start_run_target,
            caller: Caller::local_user(),
            metrics: ApiMetrics::default(),
            streams: Arc::new(Semaphore::new(MAX_EVENT_STREAMS)),
            timing: Timing::default(),
            stopping: CancellationToken::new(),
        }
    }

    /// The same state with the live settings of `live`.
    #[must_use]
    pub fn with_live(self, live: ApiLive) -> Self {
        Self { live, ..self }
    }

    /// The same state acting for `caller`, for tests of the role checks.
    #[must_use]
    pub fn with_caller(self, caller: Caller) -> Self {
        Self { caller, ..self }
    }

    /// The same state with other timing and stream limit, for tests.
    #[must_use]
    pub fn with_streams(self, timing: Timing, limit: usize) -> Self {
        Self {
            timing,
            streams: Arc::new(Semaphore::new(limit)),
            ..self
        }
    }

    /// The audit actor of the local user: a web UI session (ADR-0012).
    #[must_use]
    pub fn actor(&self) -> AuditActor {
        AuditActor::UiSession {
            user: luigi_app::setup::local_user(&*self.environment),
            session: LOCAL_SESSION.to_owned(),
        }
    }

    /// Aborts the background runs and waits until each has recorded its end.
    pub async fn shut_down(&self) {
        self.supervisor.abort_all_and_wait().await;
    }
}

#[cfg(test)]
mod tests;
