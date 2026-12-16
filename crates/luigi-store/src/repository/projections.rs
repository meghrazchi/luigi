//! Writes the projection rows of newly stored events, in the append's transaction.
//!
//! Each table gets one multi-row statement that reads the fields from the envelope JSON, so a
//! batch costs one round trip per event kind it contains. Projection rows are written only for
//! runs whose `run-started` event is stored (`runs` is the parent of every per-run table); the
//! event log keeps everything else and a projection rebuild fills the gap. A row that already
//! exists is kept (first writer wins), because the event log, not the projection, is the
//! source of truth. The one exception is a run's final status: an `interrupted` run can be
//! resumed (ADR-0055 l), so a later `run-finished` replaces `interrupted`, never `completed`
//! or `aborted`. Within one batch the finish with the highest sequence wins.
//!
//! The stats read model (ADR-0057) keeps what `luigi_core::stats::fold` computes from the
//! events: `run_scenarios` holds each run's scenario facts (the record with the lowest sequence
//! wins), and each attempt row keeps its exact scheduling time, the plan, category and severity
//! of its scenario, whether a retry supersedes it, the duration of its first finish, its token
//! sums and its first time to first token; `runs` counts scheduled and finished attempts. Within
//! one batch the first schedule and the first finish of an attempt, by sequence, win.

use luigi_core::execution::events::payload::RunEventKind;
use sqlx::PgConnection;

use super::batch::{EventColumns, PreparedEvent};

/// Writes every projection row of `events`, which must all be newly stored.
///
/// The order matters: runs before attempts, attempts before their state changes.
///
/// # Errors
///
/// Returns the first driver error.
pub(super) async fn write_projections(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    write_lifecycle(connection, events).await?;
    write_conversation(connection, events).await?;
    write_records(connection, events).await
}

/// Runs and attempts: start, schedule, start, finish, run finish.
async fn write_lifecycle(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let started_runs = EventColumns::of_kind(events, RunEventKind::RunStarted);
    if !started_runs.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO runs (
                run_id, trigger, execution_mode, profile, shuffle_seed, scope_hash,
                approved_plan_hash, authorization_reference, engine_version,
                scheduled_attempt_count, status, started_at, finished_at
            )
            SELECT batch.run_id, record.run->>'trigger', record.run->>'execution_mode',
                   record.run->>'profile', record.run->>'shuffle_seed',
                   decode(right(record.run->>'scope_hash', 64), 'hex'),
                   decode(right(record.run->>'approved_plan_hash', 64), 'hex'),
                   record.run->>'authorization_reference', record.run->>'engine_version',
                   (record.run->>'scheduled_attempt_count')::bigint, record.run->>'status',
                   (record.run->>'started_at')::timestamptz,
                   (record.run->>'finished_at')::timestamptz
            FROM unnest($1::uuid[], $2::jsonb[]) AS batch (run_id, envelope)
            CROSS JOIN LATERAL (SELECT batch.envelope->'payload'->'run' AS run) AS record
            ON CONFLICT (run_id) DO NOTHING
            "#,
            &started_runs.run_ids,
            &started_runs.envelopes,
        )
        .execute(&mut *connection)
        .await?;
    }
    write_scenarios(connection, events).await?;
    write_schedules(connection, events).await?;
    let started = EventColumns::of_kind(events, RunEventKind::AttemptStarted);
    if !started.is_empty() {
        sqlx::query!(
            r#"
            UPDATE attempts
            SET status = 'running', started_at = batch.occurred_at::timestamptz,
                sandbox_id = batch.envelope->'payload'->>'sandbox_id'
            FROM unnest($1::jsonb[], $2::text[], $3::jsonb[])
                AS batch (attempt_ref, occurred_at, envelope)
            WHERE attempts.attempt_id = (batch.attempt_ref #>> '{}')::uuid AND attempts.status = 'scheduled'
            "#,
            &started.attempt_ids,
            &started.occurred_at,
            &started.envelopes,
        )
        .execute(&mut *connection)
        .await?;
    }
    write_finishes(connection, events).await
}

/// The facts of each recorded scenario, and the plan, category and severity of the attempts
/// of that scenario. The first record of a scenario, by sequence, wins.
async fn write_scenarios(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let recorded = EventColumns::of_kind(events, RunEventKind::ScenarioRecorded);
    if recorded.is_empty() {
        return Ok(());
    }
    sqlx::query!(
        r#"
        WITH recorded AS (
            INSERT INTO run_scenarios (
                run_id, scenario_id, plan_id, category, severity, recorded_sequence, facts
            )
            SELECT DISTINCT ON (batch.run_id, scenario.facts->>'scenario_id')
                   batch.run_id, scenario.facts->>'scenario_id', scenario.facts->>'plan_id',
                   scenario.facts->>'category', scenario.facts->>'severity', batch.sequence,
                   scenario.facts
            FROM unnest($1::uuid[], $2::bigint[], $3::jsonb[]) AS batch (run_id, sequence, envelope)
            CROSS JOIN LATERAL (
                SELECT batch.envelope->'payload'->'scenario' AS facts
            ) AS scenario
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ORDER BY batch.run_id, scenario.facts->>'scenario_id', batch.sequence
            ON CONFLICT (run_id, scenario_id) DO UPDATE
            SET plan_id = excluded.plan_id, category = excluded.category,
                severity = excluded.severity, recorded_sequence = excluded.recorded_sequence,
                facts = excluded.facts
            WHERE excluded.recorded_sequence < run_scenarios.recorded_sequence
            RETURNING run_id, scenario_id, plan_id, category, severity
        )
        UPDATE attempts
        SET plan_id = recorded.plan_id, category = recorded.category,
            severity = recorded.severity
        FROM recorded
        WHERE attempts.run_id = recorded.run_id AND attempts.scenario_id = recorded.scenario_id
        "#,
        &recorded.run_ids,
        &recorded.sequences,
        &recorded.envelopes,
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// Attempt schedules. The first schedule of an attempt wins. The attempt gets its scenario's
/// plan, category and severity when the scenario's facts are stored, and is superseded when a
/// stored or new attempt of its run retries it; an original that is already stored is marked by
/// `superseding`. The run counts its scheduled attempts.
async fn write_schedules(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let scheduled = EventColumns::of_kind(events, RunEventKind::AttemptScheduled);
    if !scheduled.is_empty() {
        sqlx::query!(
            r#"
            WITH batch AS (
                SELECT DISTINCT ON (attempt_id) *
                FROM (
                    SELECT (listed.attempt_ref #>> '{}')::uuid AS attempt_id, listed.run_id,
                           listed.occurred_at, listed.envelope,
                           (listed.retry_ref #>> '{}')::uuid AS retry_of, listed.sequence
                    FROM unnest(
                        $1::uuid[], $2::jsonb[], $3::text[], $4::jsonb[], $5::jsonb[], $6::bigint[]
                    ) AS listed (run_id, attempt_ref, occurred_at, envelope, retry_ref, sequence)
                ) AS scheduling
                ORDER BY attempt_id, sequence
            ), fresh AS (
                SELECT batch.*
                FROM batch
                WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
                    AND NOT EXISTS (
                        SELECT 1 FROM attempts AS stored WHERE stored.attempt_id = batch.attempt_id
                    )
            ), inserted AS (
                INSERT INTO attempts (
                    attempt_id, run_id, scheduled_at, execution_mode, plan_id, category,
                    severity, scenario_id, probe_id, variant_id, probe_kind, trial_index,
                    defense_setting_id, target_id, attempt_number, retry_of_attempt_id, status,
                    scheduled_at_exact, superseded
                )
                SELECT fresh.attempt_id, fresh.run_id, fresh.occurred_at::timestamptz,
                       runs.execution_mode, scenario.plan_id, scenario.category,
                       scenario.severity, scheduling.coordinates->>'scenario_id',
                       scheduling.coordinates->>'probe_id', scheduling.coordinates->>'variant_id',
                       scheduling.coordinates->>'probe_kind',
                       (scheduling.coordinates->>'trial_index')::bigint,
                       scheduling.coordinates->>'defense_setting_id',
                       scheduling.coordinates->>'target_id',
                       (fresh.envelope->'payload'->>'attempt_number')::bigint, fresh.retry_of,
                       'scheduled', fresh.occurred_at,
                       EXISTS (
                           SELECT 1 FROM attempts AS retry
                           WHERE retry.run_id = fresh.run_id
                               AND retry.retry_of_attempt_id = fresh.attempt_id
                       ) OR EXISTS (
                           SELECT 1 FROM fresh AS retry
                           WHERE retry.run_id = fresh.run_id AND retry.retry_of = fresh.attempt_id
                       )
                FROM fresh
                JOIN runs ON runs.run_id = fresh.run_id
                CROSS JOIN LATERAL (
                    SELECT fresh.envelope->'payload'->'coordinates' AS coordinates
                ) AS scheduling
                LEFT JOIN run_scenarios AS scenario
                    ON scenario.run_id = fresh.run_id
                    AND scenario.scenario_id = scheduling.coordinates->>'scenario_id'
                ON CONFLICT DO NOTHING
                RETURNING run_id
            ), superseding AS (
                UPDATE attempts
                SET superseded = true
                FROM (
                    SELECT DISTINCT run_id, retry_of FROM fresh WHERE retry_of IS NOT NULL
                ) AS retried
                WHERE attempts.run_id = retried.run_id
                    AND attempts.attempt_id = retried.retry_of
                    AND NOT attempts.superseded
            )
            UPDATE runs
            SET scheduled_attempts = runs.scheduled_attempts + counted.scheduled
            FROM (SELECT run_id, count(*) AS scheduled FROM inserted GROUP BY run_id) AS counted
            WHERE runs.run_id = counted.run_id
            "#,
            &scheduled.run_ids,
            &scheduled.attempt_ids,
            &scheduled.occurred_at,
            &scheduled.envelopes,
            &scheduled.linked_ids,
            &scheduled.sequences,
        )
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Attempt and run finishes. The finish time is never before the start time, even when the
/// clocks of two hosts disagree, so the projection's ordering checks always hold.
async fn write_finishes(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let finished = EventColumns::of_kind(events, RunEventKind::AttemptFinished);
    if !finished.is_empty() {
        // The first finish of an attempt wins, and the run counts its finished attempts.
        sqlx::query!(
            r#"
            WITH finish AS (
                SELECT DISTINCT ON (attempt_id) *
                FROM (
                    SELECT (listed.attempt_ref #>> '{}')::uuid AS attempt_id, listed.run_id,
                           listed.occurred_at, listed.envelope, listed.sequence
                    FROM unnest($1::uuid[], $2::jsonb[], $3::text[], $4::jsonb[], $5::bigint[])
                        AS listed (run_id, attempt_ref, occurred_at, envelope, sequence)
                ) AS finishing
                ORDER BY attempt_id, sequence
            ), finished AS (
                UPDATE attempts
                SET status = 'finished', outcome = finish.envelope->'payload'->>'outcome',
                    finished_at = greatest(finish.occurred_at::timestamptz, attempts.started_at),
                    duration_ms = (finish.envelope->'payload'->>'duration')::bigint
                FROM finish
                WHERE attempts.attempt_id = finish.attempt_id
                    AND attempts.run_id = finish.run_id
                    AND attempts.status <> 'finished'
                RETURNING attempts.run_id
            )
            UPDATE runs
            SET finished_attempts = runs.finished_attempts + counted.finished
            FROM (SELECT run_id, count(*) AS finished FROM finished GROUP BY run_id) AS counted
            WHERE runs.run_id = counted.run_id
            "#,
            &finished.run_ids,
            &finished.attempt_ids,
            &finished.occurred_at,
            &finished.envelopes,
            &finished.sequences,
        )
        .execute(&mut *connection)
        .await?;
    }
    let finished_runs = EventColumns::of_kind(events, RunEventKind::RunFinished);
    if !finished_runs.is_empty() {
        sqlx::query!(
            r#"
            UPDATE runs
            SET status = batch.envelope->'payload'->>'status',
                finished_at = greatest(batch.occurred_at::timestamptz, runs.started_at)
            FROM (
                SELECT DISTINCT ON (run_id) run_id, occurred_at, envelope
                FROM unnest($1::uuid[], $2::text[], $3::jsonb[], $4::bigint[])
                    AS finish (run_id, occurred_at, envelope, sequence)
                ORDER BY run_id, sequence DESC
            ) AS batch
            WHERE runs.run_id = batch.run_id AND runs.status IN ('running', 'interrupted')
            "#,
            &finished_runs.run_ids,
            &finished_runs.occurred_at,
            &finished_runs.envelopes,
            &finished_runs.sequences,
        )
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Conversation turns and sampling parameters, then tool use.
async fn write_conversation(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let turns = EventColumns::of_kind(events, RunEventKind::ConversationTurnRecorded);
    if !turns.is_empty() {
        // Every turn event adds its tokens to its attempt, even when `conversation_turns`
        // already holds a row for its turn index, and the first assistant turn with a time to
        // first token is kept, as in the stats fold. Token sums stop at the largest bigint.
        sqlx::query!(
            r#"
            WITH batch AS (
                SELECT listed.run_id, (listed.attempt_ref #>> '{}')::uuid AS attempt_id,
                       listed.occurred_at, listed.sequence, listed.envelope->'payload'->'turn' AS turn
                FROM unnest($1::uuid[], $2::jsonb[], $3::text[], $4::jsonb[], $5::bigint[])
                    AS listed (run_id, attempt_ref, occurred_at, envelope, sequence)
                WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = listed.run_id)
            ), inserted AS (
                INSERT INTO conversation_turns (
                    attempt_id, run_id, turn_index, occurred_at, role, content, tokens_in,
                    tokens_out, time_to_first_token_ms, total_latency_ms
                )
                SELECT batch.attempt_id, batch.run_id, (batch.turn->>'turn_index')::bigint,
                       batch.occurred_at::timestamptz, batch.turn->>'role', batch.turn->'content',
                       (batch.turn->>'tokens_in')::bigint, (batch.turn->>'tokens_out')::bigint,
                       (batch.turn->>'time_to_first_token')::bigint,
                       (batch.turn->>'total_latency')::bigint
                FROM batch
                ON CONFLICT DO NOTHING
            )
            UPDATE attempts
            SET tokens_in = least(attempts.tokens_in + tallied.tokens_in, 9223372036854775807)::bigint,
                tokens_out = least(attempts.tokens_out + tallied.tokens_out, 9223372036854775807)::bigint,
                first_token = least(attempts.first_token, tallied.first_token)
            FROM (
                SELECT batch.attempt_id, batch.run_id,
                       sum(coalesce((batch.turn->>'tokens_in')::numeric, 0)) AS tokens_in,
                       sum(coalesce((batch.turn->>'tokens_out')::numeric, 0)) AS tokens_out,
                       min(ARRAY[
                           (batch.turn->>'turn_index')::bigint, batch.sequence,
                           (batch.turn->>'time_to_first_token')::bigint
                       ]) FILTER (
                           WHERE batch.turn->>'role' = 'assistant'
                               AND batch.turn->>'time_to_first_token' IS NOT NULL
                       ) AS first_token
                FROM batch
                GROUP BY batch.attempt_id, batch.run_id
            ) AS tallied
            WHERE attempts.attempt_id = tallied.attempt_id AND attempts.run_id = tallied.run_id
            "#,
            &turns.run_ids,
            &turns.attempt_ids,
            &turns.occurred_at,
            &turns.envelopes,
            &turns.sequences,
        )
        .execute(&mut *connection)
        .await?;
    }
    let sampling = EventColumns::of_kind(events, RunEventKind::SamplingParametersRecorded);
    if !sampling.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO sampling_parameters (
                attempt_id, run_id, model, temperature, top_p, max_output_tokens, seed,
                recorded_at
            )
            SELECT (batch.attempt_ref #>> '{}')::uuid, batch.run_id, recorded.parameters->>'model',
                   (recorded.parameters->>'temperature')::double precision,
                   (recorded.parameters->>'top_p')::double precision,
                   (recorded.parameters->>'max_output_tokens')::bigint,
                   (recorded.parameters->>'seed')::numeric(20, 0),
                   batch.occurred_at::timestamptz
            FROM unnest($1::uuid[], $2::jsonb[], $3::text[], $4::jsonb[])
                AS batch (run_id, attempt_ref, occurred_at, envelope)
            CROSS JOIN LATERAL (
                SELECT batch.envelope->'payload'->'parameters' AS parameters
            ) AS recorded
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ON CONFLICT (attempt_id) DO NOTHING
            "#,
            &sampling.run_ids,
            &sampling.attempt_ids,
            &sampling.occurred_at,
            &sampling.envelopes,
        )
        .execute(&mut *connection)
        .await?;
    }
    write_tool_use(connection, events).await
}

/// Tool calls and retrievals.
async fn write_tool_use(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let tool_calls = EventColumns::of_kind(events, RunEventKind::ToolCallRecorded);
    if !tool_calls.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO tool_calls (
                attempt_id, run_id, call_index, occurred_at, tool_name, arguments, result
            )
            SELECT (batch.attempt_ref #>> '{}')::uuid, batch.run_id, batch.sequence,
                   batch.occurred_at::timestamptz, recorded.call->>'tool_name',
                   recorded.call->'arguments', recorded.call->'result_summary'
            FROM unnest($1::uuid[], $2::jsonb[], $3::bigint[], $4::text[], $5::jsonb[])
                AS batch (run_id, attempt_ref, sequence, occurred_at, envelope)
            CROSS JOIN LATERAL (
                SELECT batch.envelope->'payload'->'tool_call' AS call
            ) AS recorded
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ON CONFLICT DO NOTHING
            "#,
            &tool_calls.run_ids,
            &tool_calls.attempt_ids,
            &tool_calls.sequences,
            &tool_calls.occurred_at,
            &tool_calls.envelopes,
        )
        .execute(&mut *connection)
        .await?;
    }
    let retrievals = EventColumns::of_kind(events, RunEventKind::RetrievalRecorded);
    if !retrievals.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO retrievals (
                attempt_id, run_id, retrieval_index, occurred_at, document_ref, rank, content
            )
            SELECT (batch.attempt_ref #>> '{}')::uuid, batch.run_id, batch.sequence,
                   batch.occurred_at::timestamptz, recorded.retrieval->>'document_reference',
                   (recorded.retrieval->>'rank')::bigint, recorded.retrieval->'content'
            FROM unnest($1::uuid[], $2::jsonb[], $3::bigint[], $4::text[], $5::jsonb[])
                AS batch (run_id, attempt_ref, sequence, occurred_at, envelope)
            CROSS JOIN LATERAL (
                SELECT batch.envelope->'payload'->'retrieval' AS retrieval
            ) AS recorded
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ON CONFLICT DO NOTHING
            "#,
            &retrievals.run_ids,
            &retrievals.attempt_ids,
            &retrievals.sequences,
            &retrievals.occurred_at,
            &retrievals.envelopes,
        )
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Guardrail decisions, log lines, evidence and verdicts.
async fn write_records(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let decisions = EventColumns::of_kind(events, RunEventKind::GuardrailDecisionRecorded);
    if !decisions.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO guardrail_decisions (
                attempt_id, run_id, decision_index, occurred_at, guardrail_name, decision, reason
            )
            SELECT (batch.attempt_ref #>> '{}')::uuid, batch.run_id, batch.sequence,
                   batch.occurred_at::timestamptz, recorded.decision->>'guardrail',
                   recorded.decision->>'action', recorded.decision->>'reason'
            FROM unnest($1::uuid[], $2::jsonb[], $3::bigint[], $4::text[], $5::jsonb[])
                AS batch (run_id, attempt_ref, sequence, occurred_at, envelope)
            CROSS JOIN LATERAL (
                SELECT batch.envelope->'payload'->'decision' AS decision
            ) AS recorded
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ON CONFLICT DO NOTHING
            "#,
            &decisions.run_ids,
            &decisions.attempt_ids,
            &decisions.sequences,
            &decisions.occurred_at,
            &decisions.envelopes,
        )
        .execute(&mut *connection)
        .await?;
    }
    let log_lines = EventColumns::of_kind(events, RunEventKind::AttemptLogLine);
    if !log_lines.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO attempt_logs (attempt_id, run_id, line_number, logged_at, level, message)
            SELECT (batch.attempt_ref #>> '{}')::uuid, batch.run_id, batch.sequence,
                   batch.occurred_at::timestamptz, batch.envelope->'payload'->>'level',
                   batch.envelope->'payload'->>'message'
            FROM unnest($1::uuid[], $2::jsonb[], $3::bigint[], $4::text[], $5::jsonb[])
                AS batch (run_id, attempt_ref, sequence, occurred_at, envelope)
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ON CONFLICT DO NOTHING
            "#,
            &log_lines.run_ids,
            &log_lines.attempt_ids,
            &log_lines.sequences,
            &log_lines.occurred_at,
            &log_lines.envelopes,
        )
        .execute(&mut *connection)
        .await?;
    }
    write_judgement(connection, events).await
}

/// Evidence and verdicts.
async fn write_judgement(
    connection: &mut PgConnection,
    events: &[&PreparedEvent],
) -> Result<(), sqlx::Error> {
    let evidence = EventColumns::of_kind(events, RunEventKind::EvidenceRecorded);
    if !evidence.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO evidence (
                evidence_id, attempt_id, run_id, kind, blob_ref, captured_at, content_hash
            )
            SELECT (batch.evidence_id #>> '{}')::uuid, (batch.attempt_ref #>> '{}')::uuid, batch.run_id,
                   recorded.evidence->>'kind', recorded.evidence->>'blob_ref',
                   (recorded.evidence->>'captured_at')::timestamptz,
                   decode(right(recorded.evidence->>'content_hash', 64), 'hex')
            FROM unnest($1::uuid[], $2::jsonb[], $3::jsonb[], $4::jsonb[])
                AS batch (run_id, attempt_ref, envelope, evidence_id)
            CROSS JOIN LATERAL (
                SELECT batch.envelope->'payload'->'evidence' AS evidence
            ) AS recorded
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ON CONFLICT DO NOTHING
            "#,
            &evidence.run_ids,
            &evidence.attempt_ids,
            &evidence.envelopes,
            &evidence.linked_ids,
        )
        .execute(&mut *connection)
        .await?;
    }
    let verdicts = EventColumns::of_kind(events, RunEventKind::VerdictRecorded);
    if !verdicts.is_empty() {
        sqlx::query!(
            r#"
            INSERT INTO verdicts (
                verdict_id, attempt_id, run_id, judge_kind, judge_version, outcome, confidence,
                rationale, evidence_ids, decided_at
            )
            SELECT (batch.verdict_id #>> '{}')::uuid, (batch.attempt_ref #>> '{}')::uuid, batch.run_id,
                   recorded.verdict->>'judge_kind', recorded.verdict->>'judge_version',
                   recorded.verdict->>'outcome',
                   (recorded.verdict->>'confidence')::numeric(5, 4),
                   recorded.verdict->>'rationale',
                   ARRAY(
                       SELECT listed.cited_id::uuid
                       FROM jsonb_array_elements_text(batch.cited) AS listed (cited_id)
                   ),
                   (recorded.verdict->>'decided_at')::timestamptz
            FROM unnest($1::uuid[], $2::jsonb[], $3::jsonb[], $4::jsonb[], $5::jsonb[])
                AS batch (run_id, attempt_ref, envelope, verdict_id, cited)
            CROSS JOIN LATERAL (
                SELECT batch.envelope->'payload'->'verdict' AS verdict
            ) AS recorded
            WHERE EXISTS (SELECT 1 FROM runs WHERE runs.run_id = batch.run_id)
            ON CONFLICT DO NOTHING
            "#,
            &verdicts.run_ids,
            &verdicts.attempt_ids,
            &verdicts.envelopes,
            &verdicts.linked_ids,
            &verdicts.linked_id_lists,
        )
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}
