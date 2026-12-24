-- Session UUIDs are historical receipts without a foreign key, preserving
-- the ordinary session retention path.
-- The role belongs to an immutable issued profile, never an endpoint name,
-- operator role, mutable default or a historical enrolment UUID.
CREATE TABLE mdm_cohort_profile_roles (
    issuance_id uuid PRIMARY KEY REFERENCES mdm_profile_issuance_receipts(id),
    role text NOT NULL CHECK (role IN ('laptop','server')),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    session_id uuid NOT NULL,
    annotated_at timestamptz NOT NULL
);

CREATE TABLE mdm_cohort_previews (
    id uuid PRIMARY KEY,
    actor_user_id uuid NOT NULL REFERENCES users(id),
    session_id uuid NOT NULL,
    request jsonb NOT NULL CHECK (jsonb_typeof(request)='object'),
    source_digest bytea NOT NULL CHECK (octet_length(source_digest)=32),
    decisions jsonb NOT NULL CHECK (jsonb_typeof(decisions)='object'),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>created_at)
);

CREATE TABLE mdm_cohort_publications (
    id uuid PRIMARY KEY,
    preview_id uuid NOT NULL UNIQUE REFERENCES mdm_cohort_previews(id),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    session_id uuid NOT NULL,
    override_reason text CHECK (override_reason IS NULL OR length(btrim(override_reason))>0),
    published_at timestamptz NOT NULL
);

-- A row retains both desired revisions and the evaluated delta. Observation is
-- read separately from workload-owned, current-generation evidence.
CREATE TABLE mdm_cohort_publication_decisions (
    publication_id uuid NOT NULL REFERENCES mdm_cohort_publications(id),
    workload_id uuid NOT NULL,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
    authentication_generation uuid,
    workload_kind text NOT NULL CHECK (workload_kind IN ('profile','declaration','app','update-policy')),
    target_class text NOT NULL CHECK (target_class IN ('included','excluded','unknown','conflicting')),
    delta text NOT NULL CHECK (delta IN ('add','change','withdraw','unchanged')),
    previous_revision text,
    desired_revision text,
    explanation jsonb NOT NULL CHECK (jsonb_typeof(explanation)='object'),
    PRIMARY KEY(publication_id,workload_id,enrolment_id),
    CHECK ((target_class<>'included' OR desired_revision IS NOT NULL) AND (target_class<>'excluded' OR desired_revision IS NULL))
);
CREATE INDEX mdm_cohort_publication_decisions_target_idx ON mdm_cohort_publication_decisions(enrolment_id,publication_id,workload_id);

CREATE FUNCTION refuse_mdm_cohort_receipt_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'cohort receipts are immutable';
END;
$$;
CREATE TRIGGER mdm_cohort_profile_roles_immutable BEFORE UPDATE OR DELETE ON mdm_cohort_profile_roles FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_previews_immutable BEFORE UPDATE OR DELETE ON mdm_cohort_previews FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_publications_immutable BEFORE UPDATE OR DELETE ON mdm_cohort_publications FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_publication_decisions_immutable BEFORE UPDATE OR DELETE ON mdm_cohort_publication_decisions FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
REVOKE ALL ON mdm_cohort_profile_roles,mdm_cohort_previews,mdm_cohort_publications,mdm_cohort_publication_decisions FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_cohort_profile_roles,mdm_cohort_previews,mdm_cohort_publications,mdm_cohort_publication_decisions TO brewmdm_app;

-- Publication accepts real immutable workload revisions and exact target work.
-- Native delivery is asynchronous and is never implied by these receipts.
ALTER TABLE mdm_cohort_previews ADD COLUMN source_snapshot pg_snapshot NOT NULL;
ALTER TABLE mdm_cohort_publications ADD COLUMN credential_id uuid NOT NULL;
CREATE TABLE mdm_cohort_desired_revisions (
 id uuid PRIMARY KEY,
 publication_id uuid NOT NULL REFERENCES mdm_cohort_publications(id),
 workload_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('profile','declaration','app','update-policy')),
 revision text NOT NULL,
 body jsonb NOT NULL CHECK(jsonb_typeof(body)='object'),
 UNIQUE(publication_id,workload_id)
);
CREATE TABLE mdm_cohort_desired_heads (
 workload_id uuid PRIMARY KEY,
 revision_id uuid NOT NULL REFERENCES mdm_cohort_desired_revisions(id),
 publication_id uuid NOT NULL REFERENCES mdm_cohort_publications(id)
);
CREATE TABLE mdm_cohort_outbox (
 id uuid PRIMARY KEY,
 revision_id uuid NOT NULL REFERENCES mdm_cohort_desired_revisions(id),
 enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
 authentication_generation uuid,
 desired_present boolean NOT NULL,
 state text NOT NULL CHECK(state IN ('pending','materialised','blocked','superseded')),
 native_id uuid,
 reason text,
 updated_at timestamptz NOT NULL,
 UNIQUE(revision_id,enrolment_id)
);
CREATE INDEX mdm_cohort_outbox_pending_idx ON mdm_cohort_outbox(state,updated_at,id);
CREATE TRIGGER mdm_cohort_desired_revisions_immutable BEFORE UPDATE OR DELETE ON mdm_cohort_desired_revisions FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
REVOKE ALL ON mdm_cohort_desired_revisions,mdm_cohort_desired_heads,mdm_cohort_outbox FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_cohort_desired_revisions,mdm_cohort_desired_heads,mdm_cohort_outbox TO brewmdm_app;
GRANT UPDATE(revision_id,publication_id) ON mdm_cohort_desired_heads TO brewmdm_app;
GRANT UPDATE(state,native_id,reason,updated_at) ON mdm_cohort_outbox TO brewmdm_app;

CREATE TABLE mdm_cohort_source_registry (
 source_name text PRIMARY KEY,
 key_columns text[] NOT NULL
);
CREATE TABLE mdm_cohort_source_movements (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 source_name text NOT NULL REFERENCES mdm_cohort_source_registry(source_name),
 operation text NOT NULL CHECK(operation IN ('INSERT','UPDATE','DELETE')),
 old_key bytea,
 new_key bytea,
 old_row bytea,
 new_row bytea,
 writer_xid xid8 NOT NULL DEFAULT pg_current_xact_id()
);
CREATE INDEX mdm_cohort_source_movements_xid_idx ON mdm_cohort_source_movements(writer_xid);
CREATE FUNCTION mdm_cohort_row_hash(value jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$ SELECT sha256(convert_to(value::text,'UTF8')) $$;
CREATE FUNCTION mdm_cohort_key_hash(value jsonb,columns text[]) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$ SELECT sha256(convert_to((SELECT jsonb_agg(value->column_name ORDER BY ordinal) FROM unnest(columns) WITH ORDINALITY item(column_name,ordinal))::text,'UTF8')) $$;
CREATE FUNCTION record_mdm_cohort_source_movement() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
 before_value jsonb;
 after_value jsonb;
 columns text[];
BEGIN
 SELECT registry.key_columns INTO STRICT columns FROM public.mdm_cohort_source_registry registry WHERE registry.source_name=TG_TABLE_NAME;
 IF TG_OP<>'INSERT' THEN before_value:=to_jsonb(OLD); END IF;
 IF TG_OP<>'DELETE' THEN after_value:=to_jsonb(NEW); END IF;
 INSERT INTO public.mdm_cohort_source_movements(source_name,operation,old_key,new_key,old_row,new_row)
 VALUES(TG_TABLE_NAME,TG_OP,public.mdm_cohort_key_hash(before_value,columns),public.mdm_cohort_key_hash(after_value,columns),public.mdm_cohort_row_hash(before_value),public.mdm_cohort_row_hash(after_value));
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION record_mdm_cohort_source_movement() FROM PUBLIC;
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_custodian_assignments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_custodian_assignments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_custodian_assignments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_custodian_assignments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_fact_heads',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_fact_heads'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_fact_heads FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_fact_heads FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_fact_observations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_fact_observations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_fact_observations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_fact_observations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_group_memberships',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_group_memberships'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_group_memberships FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_group_memberships FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_group_revisions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_group_revisions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_group_revisions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_group_revisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_group_rules',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_group_rules'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_group_rules FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_group_rules FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_groups',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_groups'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_groups FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_groups FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_homebrew_compliance_state',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_homebrew_compliance_state'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_homebrew_compliance_state FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_homebrew_compliance_state FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_homebrew_inventory_current_packages',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_homebrew_inventory_current_packages'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_homebrew_inventory_current_packages FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_homebrew_inventory_current_packages FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'device_homebrew_inventory_heads',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.device_homebrew_inventory_heads'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON device_homebrew_inventory_heads FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON device_homebrew_inventory_heads FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'endpoint_liveness_runtime_policy',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.endpoint_liveness_runtime_policy'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON endpoint_liveness_runtime_policy FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON endpoint_liveness_runtime_policy FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'external_device_metadata_correlations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.external_device_metadata_correlations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON external_device_metadata_correlations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON external_device_metadata_correlations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'external_device_metadata_provider_configurations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.external_device_metadata_provider_configurations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON external_device_metadata_provider_configurations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON external_device_metadata_provider_configurations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'external_device_metadata_records',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.external_device_metadata_records'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON external_device_metadata_records FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON external_device_metadata_records FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'external_device_metadata_snapshots',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.external_device_metadata_snapshots'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON external_device_metadata_snapshots FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON external_device_metadata_snapshots FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'external_device_metadata_sync_runs',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.external_device_metadata_sync_runs'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON external_device_metadata_sync_runs FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON external_device_metadata_sync_runs FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'managed_endpoints',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.managed_endpoints'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON managed_endpoints FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON managed_endpoints FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_device_operations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_device_operations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_device_operations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_device_operations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_devices',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_devices'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_devices FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_devices FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_onboarding_attempts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_onboarding_attempts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_onboarding_attempts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_onboarding_attempts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_onboarding_candidates',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_onboarding_candidates'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_onboarding_candidates FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_onboarding_candidates FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_onboarding_head',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_onboarding_head'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_onboarding_head FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_onboarding_head FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_onboarding_key_custody',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_onboarding_key_custody'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_onboarding_key_custody FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_onboarding_key_custody FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_onboarding_records',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_onboarding_records'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_onboarding_records FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_onboarding_records FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_profile_assignments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_profile_assignments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_profile_assignments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_profile_assignments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_profiles',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_profiles'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_profiles FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_profiles FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_sync_state',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_sync_state'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_sync_state FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_sync_state FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_ade_token_custody',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_ade_token_custody'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_token_custody FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_token_custody FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_agent_device_correlations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_agent_device_correlations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_agent_device_correlations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_agent_device_correlations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_agent_package_deliveries',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_agent_package_deliveries'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_agent_package_deliveries FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_agent_package_deliveries FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_bootstrap_token_alarms',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_bootstrap_token_alarms'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_bootstrap_token_alarms FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_bootstrap_token_alarms FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_bootstrap_token_watches',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_bootstrap_token_watches'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_bootstrap_token_watches FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_bootstrap_token_watches FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_certificate_auth_associations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_certificate_auth_associations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_certificate_auth_associations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_certificate_auth_associations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_cohort_desired_heads',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_cohort_desired_heads'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_cohort_desired_heads FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_cohort_desired_heads FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_cohort_profile_roles',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_cohort_profile_roles'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_cohort_profile_roles FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_cohort_profile_roles FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_command_queue_alarms',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_command_queue_alarms'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_command_queue_alarms FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_command_queue_alarms FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_command_result_history',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_command_result_history'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_command_result_history FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_command_result_history FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_command_results',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_command_results'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_command_results FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_command_results FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_commands',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_commands'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_commands FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_commands FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_correlation_resolutions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_correlation_resolutions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_correlation_resolutions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_correlation_resolutions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declaration_assets',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declaration_assets'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declaration_assets FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declaration_assets FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declaration_assignments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declaration_assignments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declaration_assignments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declaration_assignments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declaration_operator_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declaration_operator_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declaration_operator_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declaration_operator_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declaration_revisions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declaration_revisions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declaration_revisions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declaration_revisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declaration_status_facts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declaration_status_facts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declaration_status_facts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declaration_status_facts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declaration_status_ingest',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declaration_status_ingest'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declaration_status_ingest FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declaration_status_ingest FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declaration_status_reports',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declaration_status_reports'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declaration_status_reports FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declaration_status_reports FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_declarations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_declarations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_declarations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_declarations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_device_escrow',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_device_escrow'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_device_escrow FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_device_escrow FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_device_locations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_device_locations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_device_locations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_device_locations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_devices',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_devices'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_devices FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_devices FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_enrolment_declaration_manifests',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_enrolment_declaration_manifests'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_enrolment_declaration_manifests FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_enrolment_declaration_manifests FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_enrolment_declarative_state',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_enrolment_declarative_state'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_enrolment_declarative_state FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_enrolment_declarative_state FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_enrolment_device_facts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_enrolment_device_facts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_enrolment_device_facts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_enrolment_device_facts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_enrolment_queue',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_enrolment_queue'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_enrolment_queue FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_enrolment_queue FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_enrolment_retirement_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_enrolment_retirement_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_enrolment_retirement_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_enrolment_retirement_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_enrolments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_enrolments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_enrolments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_enrolments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_enterprise_application_deliveries',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_enterprise_application_deliveries'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_enterprise_application_deliveries FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_enterprise_application_deliveries FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_filevault_escrow_keys',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_filevault_escrow_keys'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_filevault_escrow_keys FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_filevault_escrow_keys FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_filevault_prk_escrow',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_filevault_prk_escrow'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_filevault_prk_escrow FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_filevault_prk_escrow FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_filevault_reveal_challenge_bindings',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_filevault_reveal_challenge_bindings'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_filevault_reveal_challenge_bindings FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_filevault_reveal_challenge_bindings FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_filevault_rotations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_filevault_rotations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_filevault_rotations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_filevault_rotations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_filevault_status',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_filevault_status'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_filevault_status FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_filevault_status FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_instance_credentials',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_instance_credentials'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_instance_credentials FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_instance_credentials FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_inventory_facts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_inventory_facts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_inventory_facts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_inventory_facts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_issued_access_rights',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_issued_access_rights'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_issued_access_rights FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_issued_access_rights FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_issued_access_rights_archive',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_issued_access_rights_archive'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_issued_access_rights_archive FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_issued_access_rights_archive FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_issued_profile_identities',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_issued_profile_identities'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_issued_profile_identities FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_issued_profile_identities FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_issued_profile_rights',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_issued_profile_rights'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_issued_profile_rights FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_issued_profile_rights FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_assignment_revisions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_assignment_revisions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_assignment_revisions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_assignment_revisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_assignments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_assignments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_assignments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_assignments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_conflicts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_conflicts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_conflicts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_conflicts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_control',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_control'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_control FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_control FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_control_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_control_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_control_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_control_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_device_state',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_device_state'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_device_state FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_device_state FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_enrolment_citations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_enrolment_citations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_enrolment_citations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_enrolment_citations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_evaluations',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_evaluations'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_evaluations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_evaluations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_generation_entries',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_generation_entries'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_generation_entries FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_generation_entries FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_group_priorities',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_group_priorities'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_group_priorities FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_group_priorities FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_group_priority_revisions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_group_priority_revisions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_group_priority_revisions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_group_priority_revisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_triggers',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_triggers'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_triggers FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_triggers FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_layer_units',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_layer_units'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_layer_units FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_layer_units FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_assignments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_assignments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_assignments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_assignments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_command_ownership',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_command_ownership'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_command_ownership FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_command_ownership FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_deliveries',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_deliveries'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_deliveries FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_deliveries FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_delivery_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_delivery_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_delivery_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_delivery_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_document_payload_owners',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_document_payload_owners'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_document_payload_owners FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_document_payload_owners FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_document_payloads',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_document_payloads'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_document_payloads FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_document_payloads FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_document_profile_owners',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_document_profile_owners'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_document_profile_owners FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_document_profile_owners FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_document_revisions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_document_revisions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_document_revisions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_document_revisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_documents',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_documents'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_documents FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_documents FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_intent_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_intent_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_intent_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_intent_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_issuance_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_issuance_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_issuance_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_issuance_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_manifest_witnesses',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_manifest_witnesses'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_manifest_witnesses FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_manifest_witnesses FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_removal_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_removal_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_removal_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_removal_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_route_actions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_route_actions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_route_actions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_route_actions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profile_route_audit',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profile_route_audit'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profile_route_audit FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profile_route_audit FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_profiles',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_profiles'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_profiles FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_profiles FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_push_custody',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_push_custody'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_push_custody FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_push_custody FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_push_dispatch',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_push_dispatch'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_push_dispatch FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_push_dispatch FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_push_onboarding_sessions',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_push_onboarding_sessions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_push_onboarding_sessions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_push_onboarding_sessions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_remote_operation_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_remote_operation_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_remote_operation_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_remote_operation_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_retired_device_channels',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_retired_device_channels'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_retired_device_channels FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_retired_device_channels FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_retired_profile_lineages',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_retired_profile_lineages'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_retired_profile_lineages FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_retired_profile_lineages FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_retirement_enrolments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_retirement_enrolments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_retirement_enrolments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_retirement_enrolments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_retirement_identities',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_retirement_identities'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_retirement_identities FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_retirement_identities FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_return_to_service_plans',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_return_to_service_plans'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_return_to_service_plans FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_return_to_service_plans FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_return_to_service_wifi',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_return_to_service_wifi'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_return_to_service_wifi FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_return_to_service_wifi FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_scep_challenges',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_scep_challenges'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_scep_challenges FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_scep_challenges FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_scep_identities',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_scep_identities'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_scep_identities FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_scep_identities FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_sealed_command_bodies',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_sealed_command_bodies'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_sealed_command_bodies FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_sealed_command_bodies FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_software_update_catalogue_snapshots',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_software_update_catalogue_snapshots'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_software_update_catalogue_snapshots FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_software_update_catalogue_snapshots FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_software_update_catalogue_state',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_software_update_catalogue_state'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_software_update_catalogue_state FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_software_update_catalogue_state FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'mdm_users',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.mdm_users'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_users FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_users FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'policy_device_heads',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.policy_device_heads'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON policy_device_heads FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON policy_device_heads FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();

REVOKE ALL ON mdm_cohort_source_registry,mdm_cohort_source_movements FROM PUBLIC;
GRANT SELECT ON mdm_cohort_source_registry,mdm_cohort_source_movements TO brewmdm_app;
REVOKE TRUNCATE ON device_custodian_assignments,device_fact_heads,device_fact_observations,device_group_memberships,device_group_revisions,device_group_rules,device_groups,device_homebrew_compliance_state,device_homebrew_inventory_current_packages,device_homebrew_inventory_heads,endpoint_liveness_runtime_policy,external_device_metadata_correlations,external_device_metadata_provider_configurations,external_device_metadata_records,external_device_metadata_snapshots,external_device_metadata_sync_runs,managed_endpoints,mdm_ade_device_operations,mdm_ade_devices,mdm_ade_onboarding_attempts,mdm_ade_onboarding_candidates,mdm_ade_onboarding_head,mdm_ade_onboarding_key_custody,mdm_ade_onboarding_records,mdm_ade_profile_assignments,mdm_ade_profiles,mdm_ade_sync_state,mdm_ade_token_custody,mdm_agent_device_correlations,mdm_agent_package_deliveries,mdm_bootstrap_token_alarms,mdm_bootstrap_token_watches,mdm_certificate_auth_associations,mdm_cohort_desired_heads,mdm_cohort_profile_roles,mdm_command_queue_alarms,mdm_command_result_history,mdm_command_results,mdm_commands,mdm_correlation_resolutions,mdm_declaration_assets,mdm_declaration_assignments,mdm_declaration_operator_receipts,mdm_declaration_revisions,mdm_declaration_status_facts,mdm_declaration_status_ingest,mdm_declaration_status_reports,mdm_declarations,mdm_device_escrow,mdm_device_locations,mdm_devices,mdm_enrolment_declaration_manifests,mdm_enrolment_declarative_state,mdm_enrolment_device_facts,mdm_enrolment_queue,mdm_enrolment_retirement_receipts,mdm_enrolments,mdm_enterprise_application_deliveries,mdm_filevault_escrow_keys,mdm_filevault_prk_escrow,mdm_filevault_reveal_challenge_bindings,mdm_filevault_rotations,mdm_filevault_status,mdm_instance_credentials,mdm_inventory_facts,mdm_issued_access_rights,mdm_issued_access_rights_archive,mdm_issued_profile_identities,mdm_issued_profile_rights,mdm_layer_assignment_revisions,mdm_layer_assignments,mdm_layer_conflicts,mdm_layer_control,mdm_layer_control_receipts,mdm_layer_device_state,mdm_layer_enrolment_citations,mdm_layer_evaluations,mdm_layer_generation_entries,mdm_layer_group_priorities,mdm_layer_group_priority_revisions,mdm_layer_triggers,mdm_layer_units,mdm_profile_assignments,mdm_profile_command_ownership,mdm_profile_deliveries,mdm_profile_delivery_receipts,mdm_profile_document_payload_owners,mdm_profile_document_payloads,mdm_profile_document_profile_owners,mdm_profile_document_revisions,mdm_profile_documents,mdm_profile_intent_receipts,mdm_profile_issuance_receipts,mdm_profile_manifest_witnesses,mdm_profile_removal_receipts,mdm_profile_route_actions,mdm_profile_route_audit,mdm_profiles,mdm_push_custody,mdm_push_dispatch,mdm_push_onboarding_sessions,mdm_remote_operation_receipts,mdm_retired_device_channels,mdm_retired_profile_lineages,mdm_retirement_enrolments,mdm_retirement_identities,mdm_return_to_service_plans,mdm_return_to_service_wifi,mdm_scep_challenges,mdm_scep_identities,mdm_sealed_command_bodies,mdm_software_update_catalogue_snapshots,mdm_software_update_catalogue_state,mdm_users,policy_device_heads FROM brewmdm_app,brewmdm_delivery,brewmdm_mdm_assets;

CREATE FUNCTION prune_mdm_cohort_source_movements(page_items bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE removed bigint;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'ledger cleanup requires a fresh read committed snapshot'; END IF;
 IF page_items<=0 THEN RAISE EXCEPTION 'invalid ledger prune page'; END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('brewmdm.cohort-source-retention/v1',0)) THEN RETURN 0; END IF;
 WITH expired AS (
 SELECT movement.id FROM public.mdm_cohort_source_movements movement
 WHERE NOT EXISTS(SELECT 1 FROM public.mdm_cohort_previews preview WHERE preview.expires_at>clock_timestamp() AND NOT pg_visible_in_snapshot(movement.writer_xid,preview.source_snapshot))
 ORDER BY movement.id LIMIT page_items
 ), deleted AS (DELETE FROM public.mdm_cohort_source_movements movement USING expired WHERE movement.id=expired.id RETURNING movement.id)
 SELECT count(*) INTO removed FROM deleted;
 RETURN removed;
END;
$$;
REVOKE ALL ON FUNCTION prune_mdm_cohort_source_movements(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prune_mdm_cohort_source_movements(bigint) TO brewmdm_app;

ALTER TABLE mdm_cohort_publication_decisions DROP CONSTRAINT mdm_cohort_publication_decisions_pkey;
ALTER TABLE mdm_cohort_publication_decisions ADD COLUMN device_id uuid NOT NULL;
ALTER TABLE mdm_cohort_publication_decisions ALTER COLUMN enrolment_id DROP NOT NULL;
ALTER TABLE mdm_cohort_publication_decisions ADD PRIMARY KEY(publication_id,workload_id,device_id);

-- App SELECT/INSERT privilege does not authorize SHARE on every immutable
-- source. This closed definer performs only the approved NOWAIT lock set; it
-- grants neither DML nor a caller-controlled identifier surface.
CREATE FUNCTION lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 LOCK TABLE public.device_custodian_assignments,public.device_fact_heads,public.device_fact_observations,public.device_group_memberships,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_assignment_completions,public.mdm_ade_assignment_intents,public.mdm_ade_bridge_admissions,public.mdm_ade_bridge_assignment_receipts,public.mdm_ade_bridge_authentications,public.mdm_ade_bridge_events,public.mdm_ade_bridge_observations,public.mdm_ade_bridge_readbacks,public.mdm_ade_bridge_renewals,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_enrolment_bridges,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profile_provenance,public.mdm_ade_profiles,public.mdm_ade_sync_attempts,public.mdm_ade_sync_receipts,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_reveal_challenge_bindings,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_users,public.policy_device_heads IN SHARE MODE NOWAIT;
END;
$$;
REVOKE ALL ON FUNCTION lock_mdm_cohort_sources() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lock_mdm_cohort_sources() TO brewmdm_app;

ALTER TABLE mdm_layer_assignments ADD COLUMN cohort_workload_id uuid;
GRANT UPDATE(cohort_workload_id) ON mdm_layer_assignments TO brewmdm_app;
CREATE FUNCTION retain_mdm_cohort_claim_ownership() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF OLD.cohort_workload_id IS NOT NULL AND NEW.cohort_workload_id IS DISTINCT FROM OLD.cohort_workload_id THEN RAISE EXCEPTION 'cohort claim ownership is immutable'; END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_cohort_claim_ownership BEFORE UPDATE ON mdm_layer_assignments FOR EACH ROW EXECUTE FUNCTION retain_mdm_cohort_claim_ownership();

ALTER TABLE mdm_cohort_outbox ADD COLUMN observation_state text NOT NULL DEFAULT 'unknown' CHECK(observation_state IN ('unknown','present','absent'));
ALTER TABLE mdm_cohort_outbox ADD COLUMN observation_report_id uuid;
ALTER TABLE mdm_cohort_outbox ADD COLUMN observation_at timestamptz;
ALTER TABLE mdm_cohort_outbox ADD COLUMN observation_reason text;
ALTER TABLE mdm_cohort_outbox ADD COLUMN observation_checked_at timestamptz;
GRANT UPDATE(observation_state,observation_report_id,observation_at,observation_reason,observation_checked_at) ON mdm_cohort_outbox TO brewmdm_app;

ALTER TABLE mdm_cohort_publications ADD COLUMN sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE;
CREATE TRIGGER mdm_cohort_previews_no_truncate BEFORE TRUNCATE ON mdm_cohort_previews FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_publications_no_truncate BEFORE TRUNCATE ON mdm_cohort_publications FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_decisions_no_truncate BEFORE TRUNCATE ON mdm_cohort_publication_decisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_desired_revisions_no_truncate BEFORE TRUNCATE ON mdm_cohort_desired_revisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();

ALTER TABLE mdm_cohort_outbox ADD COLUMN delivery_state text NOT NULL DEFAULT 'unknown' CHECK(delivery_state IN ('unknown','pending','queued','delivered','failed'));
GRANT UPDATE(delivery_state) ON mdm_cohort_outbox TO brewmdm_app;
ALTER TABLE mdm_cohort_outbox ADD COLUMN observation_projection_id uuid;
GRANT UPDATE(observation_projection_id) ON mdm_cohort_outbox TO brewmdm_app;

ALTER TABLE mdm_cohort_desired_revisions ADD CONSTRAINT mdm_cohort_body_identity CHECK((body #>> '{proposal,id}'=workload_id::text AND body #>> '{proposal,kind}'=kind AND body #>> '{proposal,revision}'=revision) IS TRUE);
CREATE FUNCTION retain_mdm_cohort_workload_kind() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE old_kind text; new_kind text;
BEGIN
 SELECT kind INTO STRICT old_kind FROM public.mdm_cohort_desired_revisions WHERE id=OLD.revision_id;
 SELECT kind INTO STRICT new_kind FROM public.mdm_cohort_desired_revisions WHERE id=NEW.revision_id;
 IF old_kind<>new_kind THEN RAISE EXCEPTION 'cohort workload kind is immutable'; END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_cohort_workload_kind BEFORE UPDATE ON mdm_cohort_desired_heads FOR EACH ROW EXECUTE FUNCTION retain_mdm_cohort_workload_kind();

-- Definition heads are authored material only. Execution follows the exact
-- target grant and typed immutable native custody receipt.
ALTER TABLE mdm_cohort_desired_revisions ADD UNIQUE(id,workload_id);
ALTER TABLE mdm_cohort_outbox ADD COLUMN workload_id uuid NOT NULL;
ALTER TABLE mdm_cohort_outbox ALTER COLUMN authentication_generation SET NOT NULL;
ALTER TABLE mdm_cohort_outbox ADD FOREIGN KEY(revision_id,workload_id) REFERENCES mdm_cohort_desired_revisions(id,workload_id);
ALTER TABLE mdm_cohort_outbox ADD UNIQUE(id,workload_id,revision_id,enrolment_id,authentication_generation,desired_present);
ALTER TABLE mdm_cohort_outbox ADD UNIQUE(id,workload_id,enrolment_id,authentication_generation);
CREATE TABLE mdm_cohort_native_receipts (
 id uuid PRIMARY KEY,
 outbox_id uuid NOT NULL,
 workload_id uuid NOT NULL,
 enrolment_id uuid NOT NULL,
 authentication_generation uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('profile','declaration','app','update-policy')),
 operation text NOT NULL CHECK(operation IN ('include','withdraw','reuse','already-absent')),
 predecessor_id uuid,
 assignment_id uuid,
 assignment_revision bigint,
 declaration_id uuid,
 declaration_revision_id uuid,
 delivery_id uuid,
 command_id uuid,
 queue_id uuid,
 material_digest text NOT NULL,
 UNIQUE(id,workload_id,enrolment_id),
 FOREIGN KEY(outbox_id,workload_id,enrolment_id,authentication_generation) REFERENCES mdm_cohort_outbox(id,workload_id,enrolment_id,authentication_generation),
 FOREIGN KEY(predecessor_id,workload_id,enrolment_id) REFERENCES mdm_cohort_native_receipts(id,workload_id,enrolment_id),
 CHECK ((kind='app' AND assignment_id IS NULL AND assignment_revision IS NULL AND declaration_id IS NULL AND declaration_revision_id IS NULL AND ((delivery_id IS NOT NULL AND command_id IS NOT NULL AND queue_id IS NOT NULL) OR (operation='already-absent' AND delivery_id IS NULL AND command_id IS NULL AND queue_id IS NULL)))
 OR (kind='profile' AND declaration_id IS NULL AND declaration_revision_id IS NULL AND delivery_id IS NULL AND command_id IS NULL AND queue_id IS NULL AND ((assignment_id IS NOT NULL AND assignment_revision IS NOT NULL) OR (operation='already-absent' AND assignment_id IS NULL AND assignment_revision IS NULL)))
 OR (kind IN ('declaration','update-policy') AND assignment_revision IS NULL AND delivery_id IS NULL AND command_id IS NULL AND queue_id IS NULL AND ((assignment_id IS NOT NULL AND declaration_id IS NOT NULL AND declaration_revision_id IS NOT NULL) OR (operation='already-absent' AND assignment_id IS NULL AND declaration_id IS NULL AND declaration_revision_id IS NULL))))
);
CREATE TABLE mdm_cohort_target_heads (
 workload_id uuid NOT NULL,
 enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
 effective_revision_id uuid NOT NULL,
 authority_outbox_id uuid NOT NULL,
 authentication_generation uuid NOT NULL,
 desired_present boolean NOT NULL,
 native_receipt_id uuid,
 PRIMARY KEY(workload_id,enrolment_id),
 FOREIGN KEY(authority_outbox_id,workload_id,effective_revision_id,enrolment_id,authentication_generation,desired_present) REFERENCES mdm_cohort_outbox(id,workload_id,revision_id,enrolment_id,authentication_generation,desired_present),
 FOREIGN KEY(native_receipt_id,workload_id,enrolment_id) REFERENCES mdm_cohort_native_receipts(id,workload_id,enrolment_id)
);
ALTER TABLE mdm_cohort_outbox ADD UNIQUE(id,workload_id,revision_id,enrolment_id,authentication_generation);
ALTER TABLE mdm_cohort_publication_decisions ADD COLUMN effective_revision_id uuid;
ALTER TABLE mdm_cohort_publication_decisions ADD COLUMN authority_outbox_id uuid;
ALTER TABLE mdm_cohort_publication_decisions ADD COLUMN authority_generation uuid;
ALTER TABLE mdm_cohort_publication_decisions ADD FOREIGN KEY(effective_revision_id,workload_id) REFERENCES mdm_cohort_desired_revisions(id,workload_id);
ALTER TABLE mdm_cohort_publication_decisions ADD FOREIGN KEY(authority_outbox_id,workload_id,effective_revision_id,enrolment_id,authority_generation) REFERENCES mdm_cohort_outbox(id,workload_id,revision_id,enrolment_id,authentication_generation);
CREATE FUNCTION retain_mdm_cohort_grant_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF (NEW.id,NEW.revision_id,NEW.workload_id,NEW.enrolment_id,NEW.authentication_generation,NEW.desired_present) IS DISTINCT FROM (OLD.id,OLD.revision_id,OLD.workload_id,OLD.enrolment_id,OLD.authentication_generation,OLD.desired_present) THEN RAISE EXCEPTION 'cohort grant identity is immutable'; END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_cohort_grant_identity BEFORE UPDATE ON mdm_cohort_outbox FOR EACH ROW EXECUTE FUNCTION retain_mdm_cohort_grant_identity();
CREATE TRIGGER mdm_cohort_grant_no_delete BEFORE DELETE ON mdm_cohort_outbox FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_target_no_delete BEFORE DELETE ON mdm_cohort_target_heads FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_native_immutable BEFORE UPDATE OR DELETE ON mdm_cohort_native_receipts FOR EACH ROW EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
REVOKE ALL ON mdm_cohort_target_heads,mdm_cohort_native_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_cohort_target_heads,mdm_cohort_native_receipts TO brewmdm_app;
GRANT UPDATE(effective_revision_id,authority_outbox_id,authentication_generation,desired_present,native_receipt_id) ON mdm_cohort_target_heads TO brewmdm_app;

INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_cohort_desired_revisions',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_cohort_desired_revisions'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_cohort_desired_revisions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_cohort_desired_revisions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
REVOKE TRUNCATE ON mdm_cohort_desired_revisions FROM brewmdm_app,brewmdm_delivery,brewmdm_mdm_assets;

INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_cohort_native_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_cohort_native_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_cohort_native_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_cohort_native_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
REVOKE TRUNCATE ON mdm_cohort_native_receipts FROM brewmdm_app,brewmdm_delivery,brewmdm_mdm_assets;

INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_cohort_outbox',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_cohort_outbox'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_cohort_outbox FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_cohort_outbox FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
REVOKE TRUNCATE ON mdm_cohort_outbox FROM brewmdm_app,brewmdm_delivery,brewmdm_mdm_assets;

INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_cohort_target_heads',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_cohort_target_heads'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_cohort_target_heads FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_cohort_target_heads FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
REVOKE TRUNCATE ON mdm_cohort_target_heads FROM brewmdm_app,brewmdm_delivery,brewmdm_mdm_assets;

ALTER TABLE mdm_declaration_assignments ADD COLUMN cohort_workload_id uuid;
GRANT UPDATE(cohort_workload_id) ON mdm_declaration_assignments TO brewmdm_app;
CREATE TRIGGER mdm_cohort_declaration_custody BEFORE UPDATE ON mdm_declaration_assignments FOR EACH ROW EXECUTE FUNCTION retain_mdm_cohort_claim_ownership();
CREATE FUNCTION validate_mdm_cohort_native_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.mdm_cohort_outbox o JOIN public.mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE o.id=NEW.outbox_id AND r.kind=NEW.kind AND r.revision=NEW.material_digest) THEN RAISE EXCEPTION 'native receipt differs from accepted material'; END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_cohort_native_identity BEFORE INSERT ON mdm_cohort_native_receipts FOR EACH ROW EXECUTE FUNCTION validate_mdm_cohort_native_identity();
ALTER TABLE mdm_cohort_publication_decisions ADD CHECK((effective_revision_id IS NULL AND authority_outbox_id IS NULL AND authority_generation IS NULL) OR (effective_revision_id IS NOT NULL AND authority_outbox_id IS NOT NULL AND authority_generation IS NOT NULL AND enrolment_id IS NOT NULL));
ALTER TABLE mdm_cohort_native_receipts ADD CHECK(assignment_revision IS NULL OR assignment_revision>0);

-- ADE provenance, observation history and current projections are conservative
-- sources, including negative witnesses and every new FK parent. Cohort writers
-- have no expected own writes to these relations; movement is never exempted.
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT source.name,array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM (VALUES ('mdm_ade_assignment_completions'),('mdm_ade_assignment_intents'),
 ('mdm_ade_bridge_admissions'),('mdm_ade_bridge_assignment_receipts'),
 ('mdm_ade_bridge_authentications'),('mdm_ade_bridge_events'),
 ('mdm_ade_bridge_observations'),('mdm_ade_bridge_readbacks'),
 ('mdm_ade_bridge_renewals'),('mdm_ade_enrolment_bridges'),
 ('mdm_ade_profile_provenance'),('mdm_ade_sync_attempts'),('mdm_ade_sync_receipts')) source(name)
 JOIN pg_index index_record ON index_record.indrelid=('public.'||source.name)::regclass AND index_record.indisprimary
 CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 GROUP BY source.name;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_assignment_completions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_assignment_completions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_assignment_intents FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_assignment_intents FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_admissions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_admissions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_assignment_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_assignment_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_authentications FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_authentications FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_events FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_events FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_observations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_observations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_readbacks FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_readbacks FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_renewals FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_renewals FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_enrolment_bridges FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_enrolment_bridges FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_profile_provenance FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_profile_provenance FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_sync_attempts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_sync_attempts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_sync_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_sync_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();

-- Apps sources extend the conservative cohort fence after their schema exists.
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_app_management_ownership',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_app_management_ownership'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_app_management_ownership FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_app_management_ownership FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_assignments',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_assignments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_assignments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_assignments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_custody_events',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_custody_events'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_custody_events FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_custody_events FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_custody_heads',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_custody_heads'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_custody_heads FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_custody_heads FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_custody_records',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_custody_records'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_custody_records FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_custody_records FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_job_assignments',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_job_assignments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_job_assignments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_job_assignments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_jobs',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_jobs'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_jobs FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_jobs FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_notifications',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_notifications'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_notifications FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_notifications FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_units',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_units'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_units FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_units FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_webhook_auth_receipts',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_webhook_auth_receipts'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_webhook_auth_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_webhook_auth_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_webhook_eligibility',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_webhook_eligibility'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_webhook_eligibility FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_webhook_eligibility FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'mdm_apps_books_webhook_endpoints',array_agg(attribute.attname::text ORDER BY item.ordinality) FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality) JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum WHERE index_record.indrelid='public.mdm_apps_books_webhook_endpoints'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_apps_books_webhook_endpoints FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_apps_books_webhook_endpoints FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();

-- Only expired, unpublished previews have no retained publication receipt value.
-- Keep the publication/receipt guard unchanged and app DELETE ungranted.
CREATE FUNCTION guard_mdm_cohort_preview_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' AND current_setting('transaction_isolation')='read committed' THEN
  -- Publish and preview creation hold the shared side before reading/creating
  -- a transcript. Never wait after taking a preview row lock.
  IF pg_try_advisory_xact_lock(hashtextextended('brewmdm.cohort-source-retention/v1',0)) THEN
   IF OLD.expires_at<=clock_timestamp() AND NOT EXISTS(SELECT 1 FROM public.mdm_cohort_publications WHERE preview_id=OLD.id) THEN RETURN OLD; END IF;
  END IF;
 END IF;
 RAISE EXCEPTION 'cohort preview is retained or immutable';
END;
$$;
REVOKE ALL ON FUNCTION guard_mdm_cohort_preview_mutation() FROM PUBLIC;
DROP TRIGGER mdm_cohort_previews_immutable ON mdm_cohort_previews;
CREATE TRIGGER mdm_cohort_previews_immutable BEFORE UPDATE OR DELETE ON mdm_cohort_previews FOR EACH ROW EXECUTE FUNCTION guard_mdm_cohort_preview_mutation();

-- One existing page budget covers both stores; no new role capability or bound.
CREATE OR REPLACE FUNCTION prune_mdm_cohort_source_movements(page_items bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE previews_removed bigint; movements_removed bigint;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'ledger cleanup requires a fresh read committed snapshot'; END IF;
 IF page_items<=0 THEN RAISE EXCEPTION 'invalid ledger prune page'; END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('brewmdm.cohort-source-retention/v1',0)) THEN RETURN 0; END IF;
 -- Each statement takes a fresh READ COMMITTED snapshot after the retention
 -- handshake. Its exclusive lock excludes both publication and new previews.
 WITH expired AS (
  SELECT preview.id FROM public.mdm_cohort_previews preview
  WHERE preview.expires_at<=clock_timestamp() AND NOT EXISTS(SELECT 1 FROM public.mdm_cohort_publications publication WHERE publication.preview_id=preview.id)
  ORDER BY preview.expires_at,preview.id LIMIT page_items
 ), deleted AS (DELETE FROM public.mdm_cohort_previews preview USING expired WHERE preview.id=expired.id RETURNING preview.id)
 SELECT count(*) INTO previews_removed FROM deleted;
 WITH expired AS (
  SELECT movement.id FROM public.mdm_cohort_source_movements movement
  WHERE NOT EXISTS(SELECT 1 FROM public.mdm_cohort_previews preview WHERE preview.expires_at>clock_timestamp() AND NOT pg_visible_in_snapshot(movement.writer_xid,preview.source_snapshot))
  ORDER BY movement.id LIMIT (page_items-previews_removed)
 ), deleted AS (DELETE FROM public.mdm_cohort_source_movements movement USING expired WHERE movement.id=expired.id RETURNING movement.id)
 SELECT count(*) INTO movements_removed FROM deleted;
 RETURN previews_removed+movements_removed;
END;
$$;
