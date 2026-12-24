-- brewmdm-migration: 314
-- from-digest: 2fb820f18c6e5af1733f30c4d8a9c330f714ab0334e1f078e8c3972660918476
-- to-digest: 479f09ae1e1a50b4b3fad12ec04d173b2cf51fc95f4287e1a63f51a1791d7079
-- A refresh inserts thousands of assessments at a time. Keep the original
-- ledger rows and writer xid, but do the registry lookup and insert once
-- per statement. UPDATE stays row-level: a key can change, and a pair of
-- transition tables does not identify which old row belongs to a new one.
CREATE FUNCTION public.record_cohort_movement_batch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    fields text;
    destination text;
BEGIN
    IF TG_RELID NOT IN ('public.advisory_package_assessments'::regclass,
                        'public.advisory_findings'::regclass,
                        'public.posture_rule_result_states'::regclass)
       OR TG_LEVEL <> 'STATEMENT' OR TG_WHEN <> 'AFTER' OR TG_OP NOT IN ('INSERT','DELETE') THEN
        RAISE EXCEPTION 'unexpected cohort source or operation';
    END IF;
    IF NOT EXISTS (SELECT FROM changed_rows) THEN
        RETURN NULL;
    END IF;

    -- All three keys contain only UUID and text fields. Building the JSON
    -- array in registry order gives mdm_cohort_key_hash's exact input.
    SELECT string_agg(format('r.%I', k.col), ', ' ORDER BY k.pos) INTO STRICT fields
    FROM public.mdm_cohort_source_registry AS s,
         unnest(s.key_columns) WITH ORDINALITY AS k(col,pos)
    WHERE s.source_name = TG_TABLE_NAME
    GROUP BY s.source_name;

    destination := CASE WHEN TG_OP = 'INSERT' THEN 'new_key, new_row' ELSE 'old_key, old_row' END;
    EXECUTE format($insert$
        INSERT INTO public.mdm_cohort_source_movements(source_name, operation, %s)
        SELECT $1, $2,
            sha256(convert_to(jsonb_build_array(%s)::text, 'UTF8')),
            sha256(convert_to(to_jsonb(r)::text, 'UTF8'))
        FROM changed_rows AS r
    $insert$, destination, fields) USING TG_TABLE_NAME, TG_OP;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.record_cohort_movement_batch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_cohort_movement_batch() TO brewmdm_receipt_maintenance;

DROP TRIGGER mdm_cohort_source_movement ON public.advisory_package_assessments;
CREATE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.advisory_package_assessments
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.advisory_package_assessments
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.advisory_package_assessments
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();

DROP TRIGGER mdm_cohort_source_movement ON public.advisory_findings;
CREATE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.advisory_findings
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.advisory_findings
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.advisory_findings
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();

DROP TRIGGER mdm_cohort_source_movement ON public.posture_rule_result_states;
CREATE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.posture_rule_result_states
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.posture_rule_result_states
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.posture_rule_result_states
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
