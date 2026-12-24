-- brewmdm-migration: 053
-- from-digest: 8854f407b2a3b682fa6a27bffbca97b14a4b19d580288b28630cb5132664febb
-- to-digest: 0e0a1713304cdbed2678c199fea280c5bf3c934af73a7228bb855c3b5c70d789
-- Authored configuration custody, not publication or delivery history. No
-- pre-cutover backfill: the first real change observes its locked predecessor.
-- No live-row FK: retained source custody must survive deliberate resource removal.
CREATE TABLE brewfile_source_revisions (
    brewfile_id uuid NOT NULL,
    configuration_revision bigint NOT NULL CHECK (configuration_revision > 0),
    name text NOT NULL CHECK (name <> ''),
    source bytea NOT NULL,
    source_digest bytea NOT NULL CHECK (octet_length(source_digest) = 32),
    authoritative boolean NOT NULL,
    target_group_id uuid,
    target_group_revision bigint,
    target_group_priority integer,
    target_device_id uuid,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    observation_kind text NOT NULL CHECK (observation_kind IN ('predecessor-at-edit','authored-change')),
    PRIMARY KEY (brewfile_id, configuration_revision)
);
REVOKE ALL ON brewfile_source_revisions FROM PUBLIC;
GRANT SELECT ON brewfile_source_revisions TO brewmdm_app;
CREATE FUNCTION refuse_brewfile_source_revision_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Brewfile source revisions are immutable';
END;
$$;
REVOKE ALL ON FUNCTION refuse_brewfile_source_revision_mutation() FROM PUBLIC;
CREATE TRIGGER brewfile_source_revisions_immutable BEFORE UPDATE OR DELETE ON brewfile_source_revisions
    FOR EACH ROW EXECUTE FUNCTION refuse_brewfile_source_revision_mutation();
CREATE TRIGGER brewfile_source_revisions_no_truncate BEFORE TRUNCATE ON brewfile_source_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_brewfile_source_revision_mutation();

CREATE FUNCTION retain_brewfile_source_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.configuration_revision = OLD.configuration_revision THEN
        RETURN NEW;
    END IF;
    INSERT INTO public.brewfile_source_revisions
        (brewfile_id,configuration_revision,name,source,source_digest,authoritative,target_group_id,target_group_revision,target_group_priority,target_device_id,observation_kind)
    VALUES (OLD.id,OLD.configuration_revision,OLD.name,OLD.source,OLD.source_digest,OLD.authoritative,OLD.target_group_id,OLD.target_group_revision,OLD.target_group_priority,OLD.target_device_id,'predecessor-at-edit')
    ON CONFLICT (brewfile_id,configuration_revision) DO NOTHING;
    INSERT INTO public.brewfile_source_revisions
        (brewfile_id,configuration_revision,name,source,source_digest,authoritative,target_group_id,target_group_revision,target_group_priority,target_device_id,observation_kind)
    VALUES (NEW.id,NEW.configuration_revision,NEW.name,NEW.source,NEW.source_digest,NEW.authoritative,NEW.target_group_id,NEW.target_group_revision,NEW.target_group_priority,NEW.target_device_id,'authored-change');
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION retain_brewfile_source_revision() FROM PUBLIC;
CREATE TRIGGER brewfiles_retain_source_revision AFTER UPDATE ON brewfiles
    FOR EACH ROW EXECUTE FUNCTION retain_brewfile_source_revision();

-- Admit only the new typed event without relaxing any previous event shape.
DO $source_audit$
DECLARE constraint_name text; previous text;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY['audit_events_event_type_check','audit_events_actor_subject_check','audit_events_check','audit_events_check2'] LOOP
        SELECT pg_get_expr(conbin,conrelid) INTO STRICT previous FROM pg_constraint
        WHERE conrelid='audit_events'::regclass AND conname=constraint_name;
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I',constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK (CASE WHEN event_type = ''brewfile.source-revised'' THEN true ELSE (%s) END)',constraint_name,previous);
    END LOOP;
END $source_audit$;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_brewfile_source_revised_check CHECK (
    event_type <> 'brewfile.source-revised' OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['sessionId','previousRevision','configurationRevision','sourceDigest']
        AND data - ARRAY['sessionId','previousRevision','configurationRevision','sourceDigest'] = '{}'::jsonb
        AND jsonb_typeof(data->'sessionId') = 'string'
        AND data->>'sessionId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND jsonb_typeof(data->'previousRevision') = 'number'
        AND jsonb_typeof(data->'configurationRevision') = 'number'
        AND (data->>'previousRevision')::numeric > 0
        AND trunc((data->>'previousRevision')::numeric) = (data->>'previousRevision')::numeric
        AND (data->>'configurationRevision')::numeric = (data->>'previousRevision')::numeric + 1
        AND (data->>'configurationRevision')::numeric <= 9007199254740991
        AND jsonb_typeof(data->'sourceDigest') = 'string'
        AND data->>'sourceDigest' ~ '^[0-9a-f]{64}$'
    ) IS TRUE
);
-- Cohort classification: authored draft custody is not an input to the current
-- reader graph. No endpoint, membership, policy publication or DDM projection
-- reads this table. It is deliberately not a cohort source or own-write exemption.
