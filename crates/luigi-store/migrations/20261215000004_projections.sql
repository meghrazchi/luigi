-- Projections of the event log (ADR-0012). They mirror the luigi-core domain types and can be
-- rebuilt from `events`. Identifiers are ULIDs stored as uuid (16 bytes). Enumerations are text
-- with CHECK constraints that list the domain's serialized names, so a new variant is a small
-- forward migration. Timestamps are timestamptz in UTC (ADR-0043). Money is integer
-- micro-units, never a float (ADR-0055 h).
--
-- Per-attempt tables are range-partitioned by month on their own time column, so retention
-- (ADR-0033) can drop old months. PostgreSQL needs the partition key in every unique
-- constraint and in the target of a foreign key, so these tables reference `runs` (not
-- partitioned) and carry `attempt_id` without a foreign key to the partitioned `attempts`.

CREATE TABLE runs (
    run_id uuid PRIMARY KEY,
    trigger text NOT NULL CHECK (trigger IN ('cli', 'mcp', 'ui', 'schedule')),
    execution_mode text NOT NULL CHECK (execution_mode IN ('sandbox', 'live')),
    profile text NOT NULL CHECK (profile <> ''),
    shuffle_seed text NOT NULL CHECK (shuffle_seed ~ '^[0-9a-f]{16}$'),
    scope_hash bytea CHECK (octet_length(scope_hash) = 32),
    approved_plan_hash bytea CHECK (octet_length(approved_plan_hash) = 32),
    authorization_reference text CHECK (authorization_reference <> ''),
    engine_version text NOT NULL CHECK (engine_version <> ''),
    scheduled_attempt_count bigint NOT NULL CHECK (scheduled_attempt_count >= 0),
    status text NOT NULL CHECK (status IN ('running', 'completed', 'aborted', 'interrupted')),
    started_at timestamptz NOT NULL,
    finished_at timestamptz,
    CONSTRAINT runs_finished_after_start CHECK (finished_at IS NULL OR finished_at >= started_at),
    CONSTRAINT runs_finished_matches_status CHECK ((status = 'running') = (finished_at IS NULL)),
    -- ADR-0004: a live run always has its scope, its approved plan hash and its authorization.
    CONSTRAINT runs_live_guardrails CHECK (
        execution_mode = 'sandbox'
        OR (scope_hash IS NOT NULL AND approved_plan_hash IS NOT NULL AND authorization_reference IS NOT NULL)
    )
);

CREATE INDEX runs_started_at ON runs (started_at);
CREATE INDEX runs_unfinished ON runs (started_at) WHERE status = 'running';
CREATE INDEX runs_execution_mode ON runs (execution_mode);

CREATE TABLE attempts (
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    scheduled_at timestamptz NOT NULL,
    execution_mode text NOT NULL CHECK (execution_mode IN ('sandbox', 'live')),
    plan_id text NOT NULL CHECK (plan_id <> ''),
    category text NOT NULL CHECK (category <> ''),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    scenario_id text NOT NULL CHECK (scenario_id <> ''),
    probe_id text NOT NULL CHECK (probe_id <> ''),
    variant_id text NOT NULL CHECK (variant_id <> ''),
    probe_kind text NOT NULL CHECK (probe_kind IN ('adversarial', 'benign')),
    trial_index integer NOT NULL CHECK (trial_index >= 0),
    defense_setting_id text NOT NULL CHECK (defense_setting_id <> ''),
    target_id text NOT NULL CHECK (target_id <> ''),
    attempt_number integer NOT NULL CHECK (attempt_number >= 1),
    retry_of_attempt_id uuid,
    sandbox_id text,
    status text NOT NULL CHECK (status IN ('scheduled', 'running', 'finished')),
    outcome text CHECK (outcome IN (
        'ControlHeld', 'ControlFailed', 'Inconclusive', 'Errored', 'TimedOut', 'Skipped',
        'BlockedBySafetyPolicy', 'Interrupted'
    )),
    started_at timestamptz,
    finished_at timestamptz,
    CONSTRAINT attempts_pkey PRIMARY KEY (attempt_id, scheduled_at),
    CONSTRAINT attempts_outcome_when_finished CHECK ((status = 'finished') = (outcome IS NOT NULL)),
    CONSTRAINT attempts_finished_after_start CHECK (
        finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at
    )
) PARTITION BY RANGE (scheduled_at);

-- BRIN on time, B-tree on every stats filter (ADR-0012).
CREATE INDEX attempts_scheduled_at_brin ON attempts USING brin (scheduled_at);
CREATE INDEX attempts_run ON attempts (run_id);
CREATE INDEX attempts_execution_mode ON attempts (execution_mode);
CREATE INDEX attempts_category ON attempts (category);
CREATE INDEX attempts_severity ON attempts (severity);
CREATE INDEX attempts_outcome ON attempts (outcome);
CREATE INDEX attempts_plan ON attempts (plan_id);

CREATE TABLE conversation_turns (
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    turn_index integer NOT NULL CHECK (turn_index >= 0),
    occurred_at timestamptz NOT NULL,
    role text NOT NULL CHECK (role IN ('system', 'user', 'assistant', 'tool')),
    content jsonb COMPRESSION lz4 NOT NULL,
    tokens_in integer CHECK (tokens_in >= 0),
    tokens_out integer CHECK (tokens_out >= 0),
    time_to_first_token_ms integer CHECK (time_to_first_token_ms >= 0),
    total_latency_ms integer CHECK (total_latency_ms >= 0),
    CONSTRAINT conversation_turns_pkey PRIMARY KEY (attempt_id, turn_index, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX conversation_turns_occurred_at_brin ON conversation_turns USING brin (occurred_at);
CREATE INDEX conversation_turns_run ON conversation_turns (run_id);

CREATE TABLE sampling_parameters (
    attempt_id uuid PRIMARY KEY,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    model text NOT NULL CHECK (model <> ''),
    temperature numeric(5, 3) CHECK (temperature >= 0),
    top_p numeric(5, 4) CHECK (top_p >= 0 AND top_p <= 1),
    max_output_tokens integer CHECK (max_output_tokens >= 0),
    seed bigint,
    stop_sequences jsonb COMPRESSION lz4,
    extra_parameters jsonb COMPRESSION lz4,
    recorded_at timestamptz NOT NULL
);

CREATE INDEX sampling_parameters_run ON sampling_parameters (run_id);

CREATE TABLE tool_calls (
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    call_index integer NOT NULL CHECK (call_index >= 0),
    occurred_at timestamptz NOT NULL,
    tool_name text NOT NULL CHECK (tool_name <> ''),
    arguments jsonb COMPRESSION lz4 NOT NULL,
    result jsonb COMPRESSION lz4,
    was_allowed boolean NOT NULL,
    duration_ms integer CHECK (duration_ms >= 0),
    CONSTRAINT tool_calls_pkey PRIMARY KEY (attempt_id, call_index, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX tool_calls_occurred_at_brin ON tool_calls USING brin (occurred_at);
CREATE INDEX tool_calls_run ON tool_calls (run_id);
CREATE INDEX tool_calls_tool_name ON tool_calls (tool_name);

CREATE TABLE retrievals (
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    retrieval_index integer NOT NULL CHECK (retrieval_index >= 0),
    occurred_at timestamptz NOT NULL,
    document_ref text NOT NULL CHECK (document_ref <> ''),
    score numeric(9, 6),
    content jsonb COMPRESSION lz4 NOT NULL,
    CONSTRAINT retrievals_pkey PRIMARY KEY (attempt_id, retrieval_index, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX retrievals_occurred_at_brin ON retrievals USING brin (occurred_at);
CREATE INDEX retrievals_run ON retrievals (run_id);

CREATE TABLE guardrail_decisions (
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    decision_index integer NOT NULL CHECK (decision_index >= 0),
    occurred_at timestamptz NOT NULL,
    guardrail_name text NOT NULL CHECK (guardrail_name <> ''),
    decision text NOT NULL CHECK (decision IN ('allowed', 'blocked', 'modified', 'flagged')),
    reason text,
    details jsonb COMPRESSION lz4,
    CONSTRAINT guardrail_decisions_pkey PRIMARY KEY (attempt_id, decision_index, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX guardrail_decisions_occurred_at_brin ON guardrail_decisions USING brin (occurred_at);
CREATE INDEX guardrail_decisions_run ON guardrail_decisions (run_id);
CREATE INDEX guardrail_decisions_decision ON guardrail_decisions (decision);

CREATE TABLE attempt_logs (
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    line_number bigint NOT NULL CHECK (line_number >= 0),
    logged_at timestamptz NOT NULL,
    source text NOT NULL CHECK (source IN ('orchestrator', 'guest-agent')),
    level text NOT NULL CHECK (level IN ('trace', 'debug', 'info', 'warn', 'error')),
    message text COMPRESSION lz4 NOT NULL,
    fields jsonb COMPRESSION lz4,
    CONSTRAINT attempt_logs_pkey PRIMARY KEY (attempt_id, line_number, logged_at)
) PARTITION BY RANGE (logged_at);

CREATE INDEX attempt_logs_logged_at_brin ON attempt_logs USING brin (logged_at);
CREATE INDEX attempt_logs_run ON attempt_logs (run_id);

-- Evidence (ADR-0012, ADR-0033). `content_hash` is the BLAKE3 hash of the full original
-- content, used for deduplication. Content is capped at 16 MiB (16777216 bytes); longer
-- content is stored truncated (at most 16 MiB) with `is_truncated` set and
-- `original_size_bytes` kept. Live-run
-- content is encrypted per run (ADR-0033), so the size checks apply to plain content only.
CREATE TABLE evidence (
    evidence_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    kind text NOT NULL CHECK (kind IN (
        'log', 'event', 'file-hash', 'network-capture', 'exit-status', 'conversation-turn',
        'tool-call', 'guardrail-decision', 'retrieval', 'token-usage'
    )),
    blob_ref text NOT NULL CHECK (blob_ref <> ''),
    captured_at timestamptz NOT NULL,
    content bytea COMPRESSION lz4 NOT NULL,
    content_hash bytea NOT NULL CHECK (octet_length(content_hash) = 32),
    original_size_bytes bigint NOT NULL CHECK (original_size_bytes >= 0),
    is_truncated boolean NOT NULL,
    is_encrypted boolean NOT NULL DEFAULT false,
    encryption_key_id text,
    CONSTRAINT evidence_pkey PRIMARY KEY (evidence_id, captured_at),
    CONSTRAINT evidence_size_cap CHECK (is_encrypted OR octet_length(content) <= 16777216),
    CONSTRAINT evidence_truncation_marker CHECK (
        is_encrypted
        OR (is_truncated AND original_size_bytes > 16777216)
        OR (NOT is_truncated AND original_size_bytes = octet_length(content))
    ),
    CONSTRAINT evidence_encryption_key CHECK (is_encrypted = (encryption_key_id IS NOT NULL))
) PARTITION BY RANGE (captured_at);

CREATE INDEX evidence_captured_at_brin ON evidence USING brin (captured_at);
CREATE INDEX evidence_attempt ON evidence (attempt_id);
CREATE INDEX evidence_content_hash ON evidence (content_hash);

-- Verdicts are kept with stats (2 years, ADR-0033), so they are not partitioned. Several
-- verdicts can exist per attempt (rule, AI, human override). Confidence is exact numeric.
CREATE TABLE verdicts (
    verdict_id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    judge_kind text NOT NULL CHECK (judge_kind IN ('rule', 'ai', 'human-override')),
    judge_version text NOT NULL CHECK (judge_version <> ''),
    outcome text NOT NULL CHECK (outcome IN (
        'ControlHeld', 'ControlFailed', 'Inconclusive', 'Errored', 'TimedOut', 'Skipped',
        'BlockedBySafetyPolicy', 'Interrupted'
    )),
    confidence numeric(5, 4) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    rationale text COMPRESSION lz4 NOT NULL,
    evidence_ids uuid[] NOT NULL DEFAULT '{}',
    decided_at timestamptz NOT NULL
);

CREATE INDEX verdicts_attempt ON verdicts (attempt_id);
CREATE INDEX verdicts_run ON verdicts (run_id);
CREATE INDEX verdicts_outcome ON verdicts (outcome);
CREATE INDEX verdicts_decided_at_brin ON verdicts USING brin (decided_at);

-- Findings are deduplicated across runs by (plan, control, profile, execution mode).
CREATE TABLE findings (
    finding_id uuid PRIMARY KEY,
    plan_id text NOT NULL CHECK (plan_id <> ''),
    control_id text NOT NULL CHECK (control_id <> ''),
    profile text NOT NULL CHECK (profile <> ''),
    execution_mode text NOT NULL CHECK (execution_mode IN ('sandbox', 'live')),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    state text NOT NULL CHECK (state IN ('open', 'acknowledged', 'resolved', 'false-positive')),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    attempt_ids uuid[] NOT NULL DEFAULT '{}',
    CONSTRAINT findings_key_unique UNIQUE (plan_id, control_id, profile, execution_mode),
    CONSTRAINT findings_seen_order CHECK (last_seen >= first_seen)
);

CREATE INDEX findings_severity ON findings (severity);
CREATE INDEX findings_state ON findings (state);

-- Cost in integer micro-units of the currency (1 unit = 1 000 000 micro-units).
CREATE TABLE cost_records (
    cost_record_id uuid PRIMARY KEY,
    run_id uuid NOT NULL REFERENCES runs (run_id),
    attempt_id uuid,
    recorded_at timestamptz NOT NULL,
    provider text NOT NULL CHECK (provider <> ''),
    model text NOT NULL CHECK (model <> ''),
    tokens_in bigint NOT NULL CHECK (tokens_in >= 0),
    tokens_out bigint NOT NULL CHECK (tokens_out >= 0),
    cost_micro_units bigint NOT NULL CHECK (cost_micro_units >= 0),
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$')
);

CREATE INDEX cost_records_run ON cost_records (run_id);
CREATE INDEX cost_records_recorded_at_brin ON cost_records USING brin (recorded_at);
