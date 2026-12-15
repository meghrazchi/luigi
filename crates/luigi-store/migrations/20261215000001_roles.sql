-- Roles from ADR-0012. Forward-only migration (ADR-0035).
--
-- Roles are cluster-global, while every Luigi database (and every test database) runs this
-- migration on its own. The block therefore checks whether each role exists and also catches
-- the error raised when another database creates the same role at the same moment, so two
-- migrations that run in parallel on one server never fail each other.
--
-- The roles are created NOLOGIN. A deployment grants them to its own login roles, for example
-- `CREATE ROLE luigi_server LOGIN PASSWORD ... IN ROLE luigi_app`, so no password ever lives in
-- a migration. Per-role settings (statement timeout, idle-in-transaction timeout, UTC) are set
-- only by the migration that created the role, which keeps the shared catalog row from being
-- written by several migrations at once.
--
-- Running this migration needs the CREATEROLE attribute (or a superuser), so the first
-- `luigi db migrate` runs as the database owner.
DO $roles$
DECLARE
    role_name text;
    role_settings jsonb;
    setting_name text;
    setting_value text;
BEGIN
    FOR role_name, role_settings IN
        SELECT wanted.role_name, wanted.role_settings
        FROM (VALUES
            ('luigi_migrator', '{"statement_timeout": "15min", "lock_timeout": "30s", "idle_in_transaction_session_timeout": "5min", "timezone": "UTC"}'::jsonb),
            ('luigi_app', '{"statement_timeout": "30s", "lock_timeout": "10s", "idle_in_transaction_session_timeout": "60s", "timezone": "UTC"}'::jsonb),
            ('luigi_readonly', '{"statement_timeout": "60s", "idle_in_transaction_session_timeout": "60s", "default_transaction_read_only": "on", "timezone": "UTC"}'::jsonb)
        ) AS wanted (role_name, role_settings)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = role_name) THEN
            BEGIN
                EXECUTE format('CREATE ROLE %I NOLOGIN', role_name);
                FOR setting_name, setting_value IN SELECT key, value FROM jsonb_each_text(role_settings) LOOP
                    EXECUTE format('ALTER ROLE %I SET %I = %L', role_name, setting_name, setting_value);
                END LOOP;
            EXCEPTION
                WHEN duplicate_object OR unique_violation THEN
                    -- Another database created the role in parallel: nothing left to do.
                    NULL;
            END;
        END IF;
    END LOOP;
END
$roles$;

-- Every session in this database uses UTC (ADR-0043). The pool also sets it per connection.
DO $database_settings$
BEGIN
    EXECUTE format('ALTER DATABASE %I SET timezone = %L', current_database(), 'UTC');
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO luigi_migrator, luigi_app, luigi_readonly', current_database());
    EXECUTE format('GRANT CREATE ON DATABASE %I TO luigi_migrator', current_database());
END
$database_settings$;

GRANT USAGE, CREATE ON SCHEMA public TO luigi_migrator;
GRANT USAGE ON SCHEMA public TO luigi_app, luigi_readonly;
