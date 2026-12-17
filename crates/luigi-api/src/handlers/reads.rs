//! Statistics, coverage, comparisons, findings with their triage, and the audit log.
//!
//! Every statistic carries its sample size and confidence interval (ADR-0013); a window reads
//! sandbox attempts unless a mode is asked for (ADR-0061 k).
#![expect(
    clippy::missing_errors_doc,
    reason = "every handler answers its errors as problem details, described in the OpenAPI document"
)]

use axum::extract::State;
use luigi_app::{
    aggregates::{GetAsrMatrix, GetCoverage, GetTopTechniques},
    audit_trail::ListAuditRecords,
    compare::CompareRuns,
    finding_detail::GetFinding,
    findings::ListFindings,
    reading::now,
    stats::GetStats,
    stores::Stores,
    triage::{GetFindingTriage, TriageFinding, TriagePorts},
};
use luigi_sandbox::host::instance_ids::SystemIdSource;

use super::{Answer, Shared, connect, ok};
use crate::{
    extract::{ApiJson, ApiPath, ApiQuery},
    parameters::{
        AggregateQuery, AuditQuery, CompareQuery, FindingsQuery, StatsQuery, TopTechniquesQuery,
        TriageQuery, TriageRequest,
    },
    problem::Problem,
};

/// `GET /stats`.
pub async fn get_stats<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<StatsQuery>,
) -> Answer {
    let input = query.input(now())?;
    let connected = connect(&state).await?;
    GetStats::run(connected.stats, input)
        .await
        .map_err(Problem::from)
        .and_then(|report| ok(&report))
}

/// `GET /stats/asr-matrix`.
pub async fn get_asr_matrix<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<AggregateQuery>,
) -> Answer {
    let input = query.input(now())?;
    let connected = connect(&state).await?;
    GetAsrMatrix::run(connected.stats, input)
        .await
        .map_err(Problem::from)
        .and_then(|matrix| ok(&matrix))
}

/// `GET /stats/top-techniques`.
pub async fn get_top_techniques<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<TopTechniquesQuery>,
) -> Answer {
    let input = query.input(now())?;
    let connected = connect(&state).await?;
    GetTopTechniques::run(connected.stats, input)
        .await
        .map_err(Problem::from)
        .and_then(|techniques| ok(&techniques))
}

/// `GET /coverage`.
pub async fn get_coverage<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<AggregateQuery>,
) -> Answer {
    let input = query.input(now())?;
    let connected = connect(&state).await?;
    GetCoverage::run(connected.stats, input)
        .await
        .map_err(Problem::from)
        .and_then(|coverage| ok(&coverage))
}

/// `GET /compare`: a live and a sandbox run compare only with `across_modes`, labelled.
pub async fn compare_runs<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<CompareQuery>,
) -> Answer {
    let connected = connect(&state).await?;
    CompareRuns::run(connected.stats, query.input())
        .await
        .map_err(Problem::from)
        .and_then(|comparison| ok(&comparison))
}

/// `GET /findings`.
pub async fn list_findings<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<FindingsQuery>,
) -> Answer {
    let input = query.list_input(now())?;
    let connected = connect(&state).await?;
    ListFindings::run(connected.stats, connected.triage, input)
        .await
        .map_err(Problem::from)
        .and_then(|findings| ok(&findings))
}

/// `GET /findings/{finding_key}`.
pub async fn get_finding<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(finding_key): ApiPath<String>,
    ApiQuery(query): ApiQuery<FindingsQuery>,
) -> Answer {
    let input = query.detail_input(&finding_key, now())?;
    let connected = connect(&state).await?;
    GetFinding::run(connected.stats, connected.triage, input)
        .await
        .map_err(Problem::from)
        .and_then(|finding| ok(&finding))
}

/// `GET /findings/{finding_key}/triage`.
pub async fn get_finding_triage<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(finding_key): ApiPath<String>,
    ApiQuery(query): ApiQuery<TriageQuery>,
) -> Answer {
    let input = query.input(&finding_key)?;
    let connected = connect(&state).await?;
    GetFindingTriage::run(connected.stats, connected.triage, input)
        .await
        .map_err(Problem::from)
        .and_then(|triage| ok(&triage))
}

/// `POST /findings/{finding_key}/triage`: the change is stored and audited under the
/// server's local user.
pub async fn triage_finding<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(finding_key): ApiPath<String>,
    ApiJson(request): ApiJson<TriageRequest>,
) -> Answer {
    let input = request.input(&finding_key)?;
    let connected = connect(&state).await?;
    let ports = TriagePorts {
        stats: connected.stats,
        triage: connected.triage,
        audit: connected.audit,
    };
    TriageFinding::run(&ports, input, state.actor(), now(), &SystemIdSource)
        .await
        .map_err(Problem::from)
        .and_then(|change| ok(&change))
}

/// `GET /audit`.
pub async fn list_audit_records<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<AuditQuery>,
) -> Answer {
    let connected = connect(&state).await?;
    ListAuditRecords::run(connected.audit, query.input())
        .await
        .map_err(Problem::from)
        .and_then(|page| ok(&page))
}
