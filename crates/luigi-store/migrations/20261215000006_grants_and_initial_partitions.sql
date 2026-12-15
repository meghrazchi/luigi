-- Grants for the three roles (ADR-0012) and the first monthly partitions.
--
-- luigi_app: INSERT and SELECT on the append-only tables, never UPDATE, DELETE or TRUNCATE.
-- Projections are rebuildable, so it has full DML there; evidence and verdicts are immutable
-- once written, so it has no UPDATE on them. Inserting through a partitioned parent checks the
-- parent's grants only, so partitions created later need no extra grants.
-- luigi_readonly: SELECT only. luigi_migrator: DDL through its CREATE rights on the schema.

REVOKE ALL ON event_ids, events, audit_log FROM PUBLIC;
GRANT SELECT, INSERT ON event_ids, events, audit_log TO luigi_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    runs, attempts, conversation_turns, sampling_parameters, tool_calls, retrievals,
    guardrail_decisions, attempt_logs, findings, cost_records
TO luigi_app;
GRANT SELECT, INSERT, DELETE ON evidence, verdicts TO luigi_app;

GRANT SELECT ON
    event_ids, events, audit_log, runs, attempts, conversation_turns, sampling_parameters,
    tool_calls, retrievals, guardrail_decisions, attempt_logs, evidence, verdicts, findings,
    cost_records
TO luigi_readonly;

-- `luigi doctor` reads the migration level as any of the three roles.
GRANT SELECT ON _sqlx_migrations TO luigi_migrator, luigi_app, luigi_readonly;

-- The previous month (late events near a month boundary), the current month and two months
-- ahead, in UTC. The server keeps creating partitions ahead with `ensure_partitions`.
SELECT luigi_ensure_monthly_partitions(
    partitioned_table,
    ((date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month'))::date,
    3
)
FROM unnest(ARRAY[
    'events', 'attempts', 'conversation_turns', 'tool_calls', 'retrievals',
    'guardrail_decisions', 'attempt_logs', 'evidence'
]) AS partitioned_table;
