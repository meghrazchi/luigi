-- The append-only event log: the source of truth for every run (ADR-0012, ADR-0055 d).
--
-- Idempotent appends. PostgreSQL requires the partition key in every unique constraint of a
-- partitioned table, so `events` alone can only promise that (event_id, occurred_at) is unique.
-- The small, non-partitioned `event_ids` table holds every event id exactly once and is the
-- dedupe guard. An append writes both in one statement:
--
--     WITH batch AS (SELECT ... FROM unnest($1::uuid[], ...)),
--          fresh AS (INSERT INTO event_ids (event_id, run_id, sequence, occurred_at)
--                    SELECT event_id, run_id, sequence, occurred_at FROM batch
--                    ON CONFLICT (event_id) DO NOTHING
--                    RETURNING event_id)
--     INSERT INTO events (...) SELECT ... FROM batch JOIN fresh USING (event_id);
--
-- A replayed batch inserts nothing and is not an error. A different event that reuses a
-- run's sequence number violates `event_ids_run_sequence_unique` and fails loudly, because
-- that is a bug in the writer, not a replay. The foreign key from `events` to `event_ids`
-- guarantees no event bypasses the guard. `events` also keeps the (event_id, occurred_at)
-- primary key, so `ON CONFLICT (event_id, occurred_at) DO NOTHING` is a valid second line of
-- defence.
--
-- Retention drops whole `events` partitions; the matching `event_ids` rows (about 60 bytes
-- each) stay, so a very late replay of a dropped event is still recognised.

CREATE TABLE event_ids (
    event_id uuid PRIMARY KEY,
    run_id uuid NOT NULL,
    sequence bigint NOT NULL CHECK (sequence >= 0),
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT event_ids_run_sequence_unique UNIQUE (run_id, sequence)
);

CREATE TABLE events (
    event_id uuid NOT NULL REFERENCES event_ids (event_id),
    run_id uuid NOT NULL,
    attempt_id uuid,
    sequence bigint NOT NULL CHECK (sequence >= 0),
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9-]{0,63}$'),
    payload jsonb COMPRESSION lz4 NOT NULL,
    CONSTRAINT events_pkey PRIMARY KEY (event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX events_occurred_at_brin ON events USING brin (occurred_at);
CREATE INDEX events_run_sequence ON events (run_id, sequence);
CREATE INDEX events_attempt ON events (attempt_id) WHERE attempt_id IS NOT NULL;

CREATE TRIGGER event_ids_reject_modification
    BEFORE UPDATE OR DELETE ON event_ids
    FOR EACH ROW EXECUTE FUNCTION luigi_reject_modification('event_ids');
CREATE TRIGGER event_ids_reject_truncate
    BEFORE TRUNCATE ON event_ids
    FOR EACH STATEMENT EXECUTE FUNCTION luigi_reject_modification('event_ids');
CREATE TRIGGER events_reject_modification
    BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION luigi_reject_modification('events');
CREATE TRIGGER events_reject_truncate
    BEFORE TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION luigi_reject_modification('events');
