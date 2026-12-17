//! Live targets: the scope file's entries without secrets.
//!
//! With `[api] allow_live`, also writing a configuration, checking a target and making
//! canaries, as the `luigi target` commands do (ADR-0062, ADR-0065). A check sends one benign
//! request and is audited.
#![expect(
    clippy::missing_errors_doc,
    reason = "every handler answers its errors as problem details, described in the OpenAPI document"
)]

use axum::{extract::State, http::StatusCode};
use luigi_app::{
    live::{
        audited::{AuditContext, check_audited},
        onboarding::{
            add_target as write_target, create_canaries as make_canaries, prepare_check,
            write_canaries,
        },
        run::AbortStoreAudit,
        targets::{GetTarget, GetTargetInput, ListTargets, ListTargetsInput},
    },
    reading::now,
    stores::Stores,
};
use luigi_core::primitives::ids::TargetId;
use luigi_sandbox::host::instance_ids::SystemIdSource;

use super::{Answer, Shared, connect, json, ok};
use crate::{
    extract::{ApiJson, ApiPath},
    parameters::{AddTargetRequest, CanariesRequest, CheckTargetRequest},
    problem::Problem,
    state::ApiState,
};

/// Refuses a live onboarding step unless `[api] allow_live` is set.
fn require_live<S>(state: &ApiState<S>) -> Result<(), Problem> {
    if state.live.allows_live() {
        Ok(())
    } else {
        Err(Problem::live_off())
    }
}

/// `GET /targets`.
pub async fn list_targets<S: Stores>(State(state): State<Shared<S>>) -> Answer {
    ok(&ListTargets::run(&ListTargetsInput {
        paths: state.live.paths.clone(),
        now: now(),
    }))
}

/// `GET /targets/{target_id}`.
pub async fn get_target<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(target_id): ApiPath<TargetId>,
) -> Answer {
    GetTarget::run(&GetTargetInput {
        paths: state.live.paths.clone(),
        target_id,
        now: now(),
    })
    .map_err(Problem::from)
    .and_then(|target| ok(&target))
}

/// `POST /targets`: writes `<targets-dir>/<target_id>.toml` with credential references only.
pub async fn add_target<S: Stores>(
    State(state): State<Shared<S>>,
    ApiJson(request): ApiJson<AddTargetRequest>,
) -> Answer {
    require_live(&state)?;
    write_target(&request.input(state.live.paths.clone()))
        .map_err(Problem::from)
        .and_then(|added| json(StatusCode::CREATED, &added))
}

/// `POST /targets/{target_id}/check`: one benign request, audited first.
pub async fn check_target<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(target_id): ApiPath<TargetId>,
    ApiJson(request): ApiJson<CheckTargetRequest>,
) -> Answer {
    require_live(&state)?;
    let connected = connect(&state).await?;
    let live = &state.live;
    let input = request.input(target_id, live.paths.clone());
    let checked_at = now();
    let prepared = prepare_check(
        &input,
        &*live.environment,
        live.keychain.as_ref(),
        checked_at,
    );
    let actor = state.actor();
    let audit = AuditContext {
        actor: &actor,
        now: checked_at,
        ids: &SystemIdSource,
    };
    check_audited(
        &AbortStoreAudit(connected.abort),
        &input.target_id,
        prepared,
        live.resolver.clone(),
        audit,
    )
    .await
    .map_err(Problem::from)
    .and_then(|check| ok(&check))
}

/// `POST /targets/{target_id}/canaries`: new canaries for the category's scenarios, appended
/// to the configuration when `write` is set.
pub async fn create_canaries<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(target_id): ApiPath<TargetId>,
    ApiJson(request): ApiJson<CanariesRequest>,
) -> Answer {
    require_live(&state)?;
    let input = request.input(target_id, state.live.paths.clone(), &state.sources);
    make_canaries(&input, &SystemIdSource)
        .and_then(|created| {
            if request.write {
                write_canaries(&input, created)
            } else {
                Ok(created)
            }
        })
        .map_err(Problem::from)
        .and_then(|created| ok(&created))
}
