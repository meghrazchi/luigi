-- The audit log with its BLAKE3 hash chain (ADR-0021, ADR-0055 b). Append-only like `events`.
-- `previous_hash` of the first entry is 32 zero bytes. `entry_hash` is the BLAKE3 hash of
-- `previous_hash` followed by the canonical JSON of the entry, computed in luigi-core.
-- Audit records are kept by retention, so the table is not partitioned.
CREATE TABLE audit_log (
    sequence bigint PRIMARY KEY CHECK (sequence >= 1),
    entry_id uuid NOT NULL UNIQUE,
    occurred_at timestamptz NOT NULL,
    actor text NOT NULL CHECK (actor <> ''),
    action text NOT NULL CHECK (action <> ''),
    target text,
    details jsonb COMPRESSION lz4 NOT NULL,
    previous_hash bytea NOT NULL CHECK (octet_length(previous_hash) = 32),
    entry_hash bytea NOT NULL UNIQUE CHECK (octet_length(entry_hash) = 32),
    CONSTRAINT audit_log_genesis CHECK (
        sequence <> 1 OR previous_hash = '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
    )
);

CREATE INDEX audit_log_occurred_at_brin ON audit_log USING brin (occurred_at);

CREATE TRIGGER audit_log_reject_modification
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION luigi_reject_modification('audit_log');
CREATE TRIGGER audit_log_reject_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION luigi_reject_modification('audit_log');
