-- brewmdm-migration: 320
-- from-digest: 2d3a3e25d1dc5ccd879054259c29f01bb3867e503b6e7c20b54c409fe9d3eb47
-- to-digest: 42eee4ef556104907060bb3dc97f48820ef289a5edb799de51025b25e595b293
-- Bulk profile withdrawals write commands, queue positions, ownership,
-- receipts, actions and audits. Record their insert and delete transitions
-- in sets. Updates still need the original pairing of old and new rows.
CREATE OR REPLACE FUNCTION public.record_cohort_movement_batch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    fields text;
    destination text;
BEGIN
    IF TG_RELID NOT IN ('public.advisory_package_assessments'::regclass,
                        'public.advisory_findings'::regclass,
                        'public.posture_rule_result_states'::regclass,
                        'public.mdm_commands'::regclass,
                        'public.mdm_enrolment_queue'::regclass,
                        'public.mdm_profile_command_ownership'::regclass,
                        'public.mdm_profile_intent_receipts'::regclass,
                        'public.mdm_profile_route_actions'::regclass,
                        'public.mdm_profile_route_audit'::regclass)
       OR TG_LEVEL <> 'STATEMENT' OR TG_WHEN <> 'AFTER' OR TG_OP NOT IN ('INSERT','DELETE') THEN
        RAISE EXCEPTION 'unexpected cohort source or operation';
    END IF;
    IF NOT EXISTS (SELECT FROM changed_rows) THEN
        RETURN NULL;
    END IF;

    -- All keys contain only UUID and text fields. Building the JSON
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

-- Command results write queue then actions, Authenticate does the reverse.
-- Both lock device rows first (LockTargetMutationScope), as do bulk withdrawals
-- (LockTargetMutationSet). Wait there before taking any trigger locks. EXCLUSIVE
-- conflicts with SELECT FOR UPDATE but allows ordinary SELECT.
LOCK TABLE public.mdm_devices IN EXCLUSIVE MODE;

-- Drain retiring generations at their first write (audit). Authenticate
-- updates actions before clearing the queue. Enqueue writes commands before
-- queue positions, then ownership and receipts. Readers can continue.
LOCK TABLE public.mdm_profile_route_audit,
           public.mdm_profile_route_actions,
           public.mdm_commands,
           public.mdm_enrolment_queue,
           public.mdm_profile_command_ownership,
           public.mdm_profile_intent_receipts IN SHARE ROW EXCLUSIVE MODE;

CREATE OR REPLACE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.mdm_commands
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.mdm_commands
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.mdm_commands
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();

CREATE OR REPLACE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.mdm_enrolment_queue
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.mdm_enrolment_queue
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.mdm_enrolment_queue
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();

CREATE OR REPLACE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.mdm_profile_command_ownership
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.mdm_profile_command_ownership
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.mdm_profile_command_ownership
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();

CREATE OR REPLACE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.mdm_profile_intent_receipts
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.mdm_profile_intent_receipts
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.mdm_profile_intent_receipts
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();

CREATE OR REPLACE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.mdm_profile_route_actions
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.mdm_profile_route_actions
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.mdm_profile_route_actions
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();

CREATE OR REPLACE TRIGGER mdm_cohort_source_movement AFTER UPDATE ON public.mdm_profile_route_audit
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_insert AFTER INSERT ON public.mdm_profile_route_audit
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
CREATE TRIGGER mdm_cohort_source_movement_delete AFTER DELETE ON public.mdm_profile_route_audit
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION public.record_cohort_movement_batch();
