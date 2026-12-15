-- Monthly range partitions (ADR-0012) and the append-only guard (ADR-0012, ADR-0021).

-- Creates the monthly partitions of one Luigi table, from the month that contains `from_month`
-- up to `months_ahead` months later (both ends included). Existing partitions are kept, so the
-- function can run at every start and from a daily job. Returns how many partitions it created.
--
-- Partition bounds are UTC midnights on the first of each month (ADR-0043). A row whose time
-- falls in a month without a partition is rejected by PostgreSQL with SQLSTATE 23514
-- ("no partition of relation ... found for row"); there is deliberately no DEFAULT partition,
-- because rows parked there would block creating the real partition later.
--
-- SECURITY DEFINER lets `luigi_app` keep partitions ahead of time without holding DDL rights.
-- The function only accepts the fixed list of Luigi tables and pins its search_path.
CREATE FUNCTION luigi_ensure_monthly_partitions(
    parent_table text,
    from_month date,
    months_ahead integer
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
SET timezone = 'UTC'
AS $function$
DECLARE
    first_month date;
    month_start date;
    month_end date;
    partition_name text;
    month_offset integer;
    created_count integer := 0;
BEGIN
    IF parent_table IS NULL OR from_month IS NULL OR months_ahead IS NULL THEN
        RAISE EXCEPTION 'luigi_ensure_monthly_partitions needs a table, a month and a month count'
            USING ERRCODE = 'null_value_not_allowed';
    END IF;
    IF parent_table <> ALL (ARRAY[
        'events', 'attempts', 'conversation_turns', 'tool_calls', 'retrievals',
        'guardrail_decisions', 'attempt_logs', 'evidence'
    ]) THEN
        RAISE EXCEPTION '% is not a monthly partitioned Luigi table', parent_table
            USING ERRCODE = 'invalid_parameter_value',
                  HINT = 'Use one of: events, attempts, conversation_turns, tool_calls, retrievals, guardrail_decisions, attempt_logs, evidence.';
    END IF;
    IF months_ahead < 0 OR months_ahead > 120 THEN
        RAISE EXCEPTION 'months_ahead must be between 0 and 120, got %', months_ahead
            USING ERRCODE = 'invalid_parameter_value',
                  HINT = 'Partitions are kept a few months ahead; run the job again later for more.';
    END IF;

    first_month := date_trunc('month', from_month)::date;
    FOR month_offset IN 0..months_ahead LOOP
        month_start := (first_month + make_interval(months => month_offset))::date;
        month_end := (month_start + interval '1 month')::date;
        partition_name := format('%s_y%sm%s', parent_table, to_char(month_start, 'YYYY'), to_char(month_start, 'MM'));
        IF to_regclass(format('public.%I', partition_name)) IS NULL THEN
            EXECUTE format(
                'CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
                partition_name,
                parent_table,
                month_start::text || ' 00:00:00+00',
                month_end::text || ' 00:00:00+00'
            );
            created_count := created_count + 1;
        END IF;
    END LOOP;
    RETURN created_count;
END
$function$;

REVOKE ALL ON FUNCTION luigi_ensure_monthly_partitions(text, date, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION luigi_ensure_monthly_partitions(text, date, integer) TO luigi_migrator, luigi_app;

-- Rejects UPDATE, DELETE and TRUNCATE on append-only tables. The grants already deny these to
-- `luigi_app`; the trigger also stops the table owner and anyone else who has the rights.
-- The first trigger argument is the table name shown in the error (a partition would
-- otherwise report its own name).
CREATE FUNCTION luigi_reject_modification()
RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION '% is append-only: % is not allowed', TG_ARGV[0], TG_OP
        USING ERRCODE = 'restrict_violation',
              HINT = 'Append a new row that records the change instead.';
END
$function$;
