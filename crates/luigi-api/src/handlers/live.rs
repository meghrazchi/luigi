//! Live runs over the API (ADR-0004, ADR-0027, ADR-0065).
//!
//! `POST /live-runs/plan` is the audited live dry run, with `[api] allow_live`: the targets,
//! attempts, cost estimate, plan hash and what a person must do to confirm it. It never sends
//! anything to the target.
//!
//! `POST /live-runs` always refuses. A live run needs four-eyes approval (ADR-0027): one person
//! requests, another approves. The local server has one user and no second session, so it
//! cannot honour that rule; it audits the refusal (`live.refused`) and names the CLI command
//! that confirms the plan instead. Team mode (Phase 8) is where an approval flow can exist.
#![expect(
    clippy::missing_errors_doc,
    reason = "every handler answers its errors as problem details, described in the OpenAPI document"
)]

use axum::extract::State;
use luigi_app::{
    live::{
        audited::{AuditContext, audit_dry_run, refused},
        dry_run::LiveDryRun,
        error::LiveError,
        run::{AbortStoreAudit, LivePorts, PlanLiveRun},
    },
    reading::now,
    stores::Stores,
};
use luigi_sandbox::host::instance_ids::SystemIdSource;
use schemars::JsonSchema;
use serde::Serialize;

use super::{Answer, Shared, connect, ok};
use crate::{extract::ApiJson, parameters::LiveRunRequestBody, problem::Problem};

/// What a person must do with a live plan.
pub const CONFIRM_IN_CLI: &str = "a person must review this plan and confirm it in the CLI: \
     the HTTP API cannot confirm or start a live run (four-eyes approval, ADR-0027); run \
     confirm_command with the authorization reference of the scope entry";

/// The answer of `POST /live-runs/plan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LivePlanned {
    /// The live dry run.
    #[serde(flatten)]
    pub dry_run: LiveDryRun,
    /// The `luigi run` command that confirms and starts this plan.
    pub confirm_command: String,
    /// That only a person can confirm it, in the CLI.
    pub confirmation: &'static str,
}

/// `POST /live-runs/plan`: the audited live dry run.
pub async fn plan_live_run<S: Stores>(
    State(state): State<Shared<S>>,
    ApiJson(body): ApiJson<LiveRunRequestBody>,
) -> Answer {
    let live = &state.live;
    if !live.allows_live() {
        return Err(Problem::live_off());
    }
    let connected = connect(&state).await?;
    let request = body.request(&state.sources, live.paths.clone());
    let planned_at = now();
    let planned = PlanLiveRun::prepare(
        &request,
        &LivePorts {
            environment: &*live.environment,
            keychain: live.keychain.as_ref(),
            now: planned_at,
        },
        &SystemIdSource,
    );
    let actor = state.actor();
    let audit = AuditContext {
        actor: &actor,
        now: planned_at,
        ids: &SystemIdSource,
    };
    let prepared = audit_dry_run(&AbortStoreAudit(connected.abort), &request, planned, audit)
        .await
        .map_err(Problem::from)?;
    let dry_run = prepared.dry_run().clone();
    let confirm_command = body.confirm_command(&dry_run.plan_hash.to_string());
    ok(&LivePlanned {
        dry_run,
        confirm_command,
        confirmation: CONFIRM_IN_CLI,
    })
}

/// `POST /live-runs`: always refused, and the refusal is audited when the database is there.
pub async fn start_live_run<S: Stores>(
    State(state): State<Shared<S>>,
    ApiJson(body): ApiJson<LiveRunRequestBody>,
) -> Answer {
    let refusal = LiveError::FourEyesUnavailable;
    let Ok(connected) = state.stores.connect().await else {
        return Err(Problem::from_live(&refusal));
    };
    let request = body.request(&state.sources, state.live.paths.clone());
    let actor = state.actor();
    let audit = AuditContext {
        actor: &actor,
        now: now(),
        ids: &SystemIdSource,
    };
    let audited = refused(&AbortStoreAudit(connected.abort), &request, refusal, audit).await;
    Err(Problem::from_live(&audited))
}
