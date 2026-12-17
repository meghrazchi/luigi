-- Findings triage (ADR-0066 b). A triage change is a fact: who set which state on which
-- finding, when and why. Append-only like `events`, `audit_log` and `abort_requests`: rows are
-- never updated or deleted, and the current state of a finding is its newest row (by
-- `recorded_at`, then `record_id`). A finding without a row is `open`.
--
-- The key is the finding of the API: plan, technique (NULL when the probe names none) and
-- execution mode, because sandbox and live results are never mixed (ADR-0004). There is no
-- foreign key: findings are computed from the attempts, not stored. The reason is plain text
-- typed by a person, never text from a target (ADR-0029); `accepted-risk` and
-- `false-positive` need one. Forward-only (ADR-0035).
CREATE TABLE finding_triage (
    record_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    plan_id text NOT NULL CHECK (plan_id <> ''),
    technique_id text CHECK (technique_id <> ''),
    execution_mode text NOT NULL CHECK (execution_mode IN ('sandbox', 'live')),
    state text NOT NULL CHECK (state IN (
        'open', 'acknowledged', 'accepted-risk', 'fixed', 'false-positive'
    )),
    actor text NOT NULL CHECK (actor <> '' AND char_length(actor) <= 200),
    recorded_at timestamptz NOT NULL,
    reason text CHECK (reason <> '' AND char_length(reason) <= 2000),
    CONSTRAINT finding_triage_reason_required CHECK (
        state NOT IN ('accepted-risk', 'false-positive') OR reason IS NOT NULL
    )
);

CREATE INDEX finding_triage_key
    ON finding_triage (plan_id, technique_id, execution_mode, recorded_at DESC, record_id DESC);
CREATE INDEX finding_triage_execution_mode ON finding_triage (execution_mode);

CREATE TRIGGER finding_triage_reject_modification
    BEFORE UPDATE OR DELETE ON finding_triage
    FOR EACH ROW EXECUTE FUNCTION luigi_reject_modification('finding_triage');
CREATE TRIGGER finding_triage_reject_truncate
    BEFORE TRUNCATE ON finding_triage
    FOR EACH STATEMENT EXECUTE FUNCTION luigi_reject_modification('finding_triage');

REVOKE ALL ON finding_triage FROM PUBLIC;
GRANT SELECT, INSERT ON finding_triage TO luigi_app;
GRANT SELECT ON finding_triage TO luigi_readonly;
