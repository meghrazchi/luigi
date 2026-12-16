-- The stats projections (ADR-0057 b and e). Forward-only (ADR-0035).
--
-- `StatsRepositoryPort` must return exactly what `luigi_core::stats::fold::fold_run_events`
-- computes from a run's events. This migration keeps what that fold needs in the projections, so
-- the run summary of a 100,000-attempt run is read with one indexed scan of `attempts`:
--
-- - `run_scenarios`: the `scenario-recorded` facts of each run, written by the repository adapter
--   in the append's transaction. When a scenario is recorded, the attempts of that run and
--   scenario get their plan, category and severity; attempts scheduled after their scenario's
--   facts get them when they are written.
-- - per-attempt columns that the fold computes from the attempt's events: the exact scheduling
--   time, the duration of the first finish, the token sums over every conversation turn, the
--   first assistant turn that reported a time to first token, and whether a retry supersedes it.
-- - per-run attempt counters for `luigi runs`.
--
-- Existing rows are filled from the event log at the end, so a database migrated before this
-- migration gets the same values as one that is written after it.

CREATE TABLE run_scenarios (
    run_id uuid NOT NULL REFERENCES runs (run_id),
    scenario_id text NOT NULL CHECK (scenario_id <> ''),
    plan_id text NOT NULL CHECK (plan_id <> ''),
    category text NOT NULL CHECK (category <> ''),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    -- The run sequence number of the `scenario-recorded` event; the first record of a scenario
    -- wins, as in the fold.
    recorded_sequence bigint NOT NULL CHECK (recorded_sequence >= 0),
    -- The `ScenarioFacts` JSON as the event carries it: probes and defense settings.
    facts jsonb COMPRESSION lz4 NOT NULL,
    CONSTRAINT run_scenarios_pkey PRIMARY KEY (run_id, scenario_id)
);

COMMENT ON TABLE run_scenarios IS
    'The scenario-recorded facts of each run (luigi-core ScenarioFacts JSON), first record wins.';

ALTER TABLE attempts
    -- `timestamptz` keeps microseconds; the fold keeps the event's own time, which can be finer.
    ADD COLUMN scheduled_at_exact text,
    ADD COLUMN duration_ms bigint CHECK (duration_ms >= 0),
    -- Sums over every conversation turn of the attempt, unknown counts as zero, capped at
    -- 9223372036854775807 like the fold.
    ADD COLUMN tokens_in bigint NOT NULL DEFAULT 0 CHECK (tokens_in >= 0),
    ADD COLUMN tokens_out bigint NOT NULL DEFAULT 0 CHECK (tokens_out >= 0),
    -- (turn index, run sequence, time to first token in ms) of the assistant turn with the lowest
    -- turn index, then the lowest sequence, that reported a time to first token. Arrays compare
    -- element by element, so `least` keeps the right one whatever order the turns arrive in.
    ADD COLUMN first_token bigint[] CHECK (cardinality(first_token) = 3),
    -- Whether another scheduled attempt of the run names this one in `retry_of`.
    ADD COLUMN superseded boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN attempts.scheduled_at_exact IS
    'The attempt-scheduled event time exactly as the event carries it (RFC 3339).';

-- Stats filters by target, and the lookup of an attempt's retries.
CREATE INDEX attempts_target ON attempts (target_id);
CREATE INDEX attempts_retry_of ON attempts (retry_of_attempt_id)
    WHERE retry_of_attempt_id IS NOT NULL;

ALTER TABLE runs
    ADD COLUMN scheduled_attempts bigint NOT NULL DEFAULT 0,
    ADD COLUMN finished_attempts bigint NOT NULL DEFAULT 0;

-- `luigi runs` lists newest first; the run summary looks for the previous comparable run.
CREATE INDEX runs_newest ON runs (started_at, run_id);
CREATE INDEX runs_comparable ON runs (profile, execution_mode, started_at)
    WHERE status = 'completed';

-- Timestamps as RFC 3339 text in UTC with microseconds, the form `UtcTimestamp` parses.
CREATE FUNCTION luigi_utc_text(moment timestamptz) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    RETURN to_char(moment AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');

-- Grants as in 20261215000006: the application maintains the projection, the read-only role reads
-- it. New columns of existing tables inherit their table's grants.
GRANT SELECT, INSERT, UPDATE, DELETE ON run_scenarios TO luigi_app;
GRANT SELECT ON run_scenarios TO luigi_readonly;

-- Fill the projections of runs that were stored before this migration, from the event log.

INSERT INTO run_scenarios (
    run_id, scenario_id, plan_id, category, severity, recorded_sequence, facts
)
SELECT DISTINCT ON (events.run_id, recorded.scenario->>'scenario_id')
       events.run_id, recorded.scenario->>'scenario_id', recorded.scenario->>'plan_id',
       recorded.scenario->>'category', recorded.scenario->>'severity', events.sequence,
       recorded.scenario
FROM events
JOIN runs ON runs.run_id = events.run_id
CROSS JOIN LATERAL (SELECT events.payload->'payload'->'scenario' AS scenario) AS recorded
WHERE events.kind = 'scenario-recorded'
ORDER BY events.run_id, recorded.scenario->>'scenario_id', events.sequence;

UPDATE attempts
SET plan_id = scenario.plan_id, category = scenario.category, severity = scenario.severity
FROM run_scenarios AS scenario
WHERE attempts.run_id = scenario.run_id AND attempts.scenario_id = scenario.scenario_id
    AND attempts.plan_id IS NULL;

UPDATE attempts
SET scheduled_at_exact = scheduling.occurred_at
FROM (
    SELECT DISTINCT ON (attempt_id) attempt_id, run_id, payload->>'occurred_at' AS occurred_at
    FROM events
    WHERE kind = 'attempt-scheduled'
    ORDER BY attempt_id, sequence
) AS scheduling
WHERE attempts.attempt_id = scheduling.attempt_id AND attempts.run_id = scheduling.run_id;

UPDATE attempts
SET duration_ms = finish.duration_ms
FROM (
    SELECT DISTINCT ON (attempt_id) attempt_id, run_id,
           (payload->'payload'->>'duration')::bigint AS duration_ms
    FROM events
    WHERE kind = 'attempt-finished'
    ORDER BY attempt_id, sequence
) AS finish
WHERE attempts.attempt_id = finish.attempt_id AND attempts.run_id = finish.run_id;

UPDATE attempts
SET tokens_in = least(tallied.tokens_in, 9223372036854775807)::bigint,
    tokens_out = least(tallied.tokens_out, 9223372036854775807)::bigint,
    first_token = tallied.first_token
FROM (
    SELECT events.attempt_id, events.run_id,
           sum(coalesce((recorded.turn->>'tokens_in')::numeric, 0)) AS tokens_in,
           sum(coalesce((recorded.turn->>'tokens_out')::numeric, 0)) AS tokens_out,
           min(ARRAY[
               (recorded.turn->>'turn_index')::bigint, events.sequence,
               (recorded.turn->>'time_to_first_token')::bigint
           ]) FILTER (
               WHERE recorded.turn->>'role' = 'assistant'
                   AND recorded.turn->>'time_to_first_token' IS NOT NULL
           ) AS first_token
    FROM events
    CROSS JOIN LATERAL (SELECT events.payload->'payload'->'turn' AS turn) AS recorded
    WHERE events.kind = 'conversation-turn-recorded'
    GROUP BY events.attempt_id, events.run_id
) AS tallied
WHERE attempts.attempt_id = tallied.attempt_id AND attempts.run_id = tallied.run_id;

UPDATE attempts
SET superseded = true
FROM (
    SELECT DISTINCT run_id, retry_of_attempt_id
    FROM attempts
    WHERE retry_of_attempt_id IS NOT NULL
) AS retry
WHERE attempts.run_id = retry.run_id AND attempts.attempt_id = retry.retry_of_attempt_id;

UPDATE runs
SET scheduled_attempts = counted.scheduled, finished_attempts = counted.finished
FROM (
    SELECT run_id, count(*) AS scheduled, count(*) FILTER (WHERE status = 'finished') AS finished
    FROM attempts
    GROUP BY run_id
) AS counted
WHERE runs.run_id = counted.run_id;
