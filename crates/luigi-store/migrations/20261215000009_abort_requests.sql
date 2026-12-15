-- Cross-process abort requests (ADR-0057 h, ADR-0034). `luigi abort <run-id>` appends a row; the
-- process that executes the run polls for one and aborts through its run control.
--
-- Append-only like `events` and `audit_log`: a request is a fact, never updated or deleted, so
-- a second request for the same run is a second row. There is no foreign key to `runs`,
-- because `runs` is a rebuildable projection; the CLI checks that the run exists and is still
-- running before it appends a request. Forward-only (ADR-0035).
CREATE TABLE abort_requests (
    request_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id uuid NOT NULL,
    requested_at timestamptz NOT NULL,
    requested_by text NOT NULL CHECK (requested_by <> '')
);

CREATE INDEX abort_requests_run_id ON abort_requests (run_id);

CREATE TRIGGER abort_requests_reject_modification
    BEFORE UPDATE OR DELETE ON abort_requests
    FOR EACH ROW EXECUTE FUNCTION luigi_reject_modification('abort_requests');
CREATE TRIGGER abort_requests_reject_truncate
    BEFORE TRUNCATE ON abort_requests
    FOR EACH STATEMENT EXECUTE FUNCTION luigi_reject_modification('abort_requests');

REVOKE ALL ON abort_requests FROM PUBLIC;
GRANT SELECT, INSERT ON abort_requests TO luigi_app;
GRANT SELECT ON abort_requests TO luigi_readonly;
