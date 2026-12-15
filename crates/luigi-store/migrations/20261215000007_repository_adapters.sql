-- Fits the projections to the run event model of luigi-core and stores the exact JSON forms the
-- repository adapters need (ADR-0012, ADR-0055 d and j). Forward-only (ADR-0035).
--
-- The event log is the source of truth; projections are rebuildable copies for queries. A
-- projection must therefore never reject an event that luigi-core accepts: columns the event
-- model does not carry become nullable, counters that the model holds as unsigned 32-bit or
-- 64-bit numbers become bigint, and checks on text that comes from a target (tool names,
-- document references, model names) are dropped, because target content is untrusted data that
-- can be empty (ADR-0029).

-- `events.payload` holds the whole envelope (the `RunEventParts` JSON form), so a load returns
-- exactly what was appended, including sub-microsecond timestamps that `timestamptz` rounds.
COMMENT ON COLUMN events.payload IS
    'The complete event (luigi-core RunEventParts JSON). The other columns index it.';

-- Attempts: the scheduling event names the scenario, not the plan, category or severity. Those
-- are filled by a later enrichment from the catalog.
ALTER TABLE attempts
    ALTER COLUMN plan_id DROP NOT NULL,
    ALTER COLUMN category DROP NOT NULL,
    ALTER COLUMN severity DROP NOT NULL,
    ALTER COLUMN trial_index TYPE bigint,
    ALTER COLUMN attempt_number TYPE bigint;

ALTER TABLE conversation_turns
    ALTER COLUMN turn_index TYPE bigint,
    ALTER COLUMN tokens_in TYPE bigint,
    ALTER COLUMN tokens_out TYPE bigint,
    ALTER COLUMN time_to_first_token_ms TYPE bigint,
    ALTER COLUMN total_latency_ms TYPE bigint;

-- Sampling settings are recorded as the target received them, so no range checks. The seed is
-- an unsigned 64-bit number in the event model.
ALTER TABLE sampling_parameters
    DROP CONSTRAINT sampling_parameters_model_check,
    DROP CONSTRAINT sampling_parameters_temperature_check,
    DROP CONSTRAINT sampling_parameters_top_p_check,
    ALTER COLUMN model DROP NOT NULL,
    ALTER COLUMN temperature TYPE double precision,
    ALTER COLUMN top_p TYPE double precision,
    ALTER COLUMN max_output_tokens TYPE bigint,
    ALTER COLUMN seed TYPE numeric(20, 0);

-- Per-event rows (tool calls, retrievals, guardrail decisions, log lines) use the event's run
-- sequence number as their index: it orders them and is unique within the attempt.
ALTER TABLE tool_calls
    DROP CONSTRAINT tool_calls_tool_name_check,
    ALTER COLUMN call_index TYPE bigint,
    ALTER COLUMN was_allowed DROP NOT NULL;

ALTER TABLE retrievals
    DROP CONSTRAINT retrievals_document_ref_check,
    ALTER COLUMN retrieval_index TYPE bigint,
    ADD COLUMN rank bigint CHECK (rank >= 0);

ALTER TABLE guardrail_decisions
    DROP CONSTRAINT guardrail_decisions_guardrail_name_check,
    ALTER COLUMN decision_index TYPE bigint;

-- The event model does not say whether the orchestrator or the guest agent wrote a log line.
ALTER TABLE attempt_logs
    ALTER COLUMN source DROP NOT NULL;

-- An `evidence-recorded` event names the blob and its hash; the content itself is written to the
-- row by the evidence store, so the content columns are empty until then. The size and
-- truncation checks evaluate to unknown, and so pass, while they are empty.
ALTER TABLE evidence
    ALTER COLUMN content DROP NOT NULL,
    ALTER COLUMN original_size_bytes DROP NOT NULL,
    ALTER COLUMN is_truncated DROP NOT NULL;

-- The audit chain hashes the canonical JSON of the whole entry, including the safety decision
-- and the exact timestamp, so the adapter keeps the entry as it was appended. The other columns
-- are copies for queries. The table is empty before the first adapter write, so NOT NULL holds.
ALTER TABLE audit_log
    DROP CONSTRAINT audit_log_action_check,
    ADD COLUMN entry jsonb COMPRESSION lz4 NOT NULL;

COMMENT ON COLUMN audit_log.entry IS
    'The appended entry (luigi-core AuditEntry JSON); entry_hash covers its canonical form.';

-- Startup reconciliation lists the runs with `run-started` and no `run-finished`.
CREATE INDEX events_run_lifecycle ON events (run_id)
    WHERE kind IN ('run-started', 'run-finished');
