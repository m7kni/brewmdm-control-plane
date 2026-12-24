-- brewmdm-migration: 052
-- from-digest: d7d20e1c9b17ff56dded73e250ed4a18b323a67a821fca0dee9fc71ecc5502f3
-- to-digest: 8854f407b2a3b682fa6a27bffbca97b14a4b19d580288b28630cb5132664febb
-- Apps and Books contains only references and licence facts. No bearer token,
-- Apple response body or webhook body is retained.
CREATE TABLE mdm_apps_books_units (
    id uuid PRIMARY KEY,
    library_uid text NOT NULL UNIQUE CHECK (library_uid <> ''),
    mdm_info jsonb NOT NULL CHECK (jsonb_typeof(mdm_info) = 'object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE mdm_apps_books_jobs (
    id uuid PRIMARY KEY,
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
    event_id text,
    release_reason text,
    operation text NOT NULL CHECK (operation IN ('ASSOCIATE','DISASSOCIATE')),
    state text NOT NULL CHECK (state IN ('prepared','pending','complete','failed','abandoned')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    accepted_at timestamptz,
    completed_at timestamptz,
    UNIQUE (unit_id,event_id),
    UNIQUE (id,unit_id),
    CHECK ((state IN ('prepared','abandoned')) = (event_id IS NULL)),
    CHECK ((accepted_at IS NULL) = (event_id IS NULL)),
    CHECK ((completed_at IS NOT NULL) = (state IN ('complete','failed','abandoned'))),
    CHECK ((state='abandoned') = (release_reason IS NOT NULL)),
    CHECK (release_reason IS NULL OR release_reason IN ('not-sent','rejected'))
);
CREATE TABLE mdm_apps_books_job_assignments (
    job_id uuid NOT NULL,
    unit_id uuid NOT NULL,
    adam_id text NOT NULL CHECK (adam_id <> ''),
    pricing_param text NOT NULL CHECK (pricing_param <> ''),
    serial_number text NOT NULL CHECK (serial_number <> ''),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','succeeded','failed')),
    PRIMARY KEY (job_id,adam_id,pricing_param,serial_number),
    FOREIGN KEY (job_id,unit_id) REFERENCES mdm_apps_books_jobs(id,unit_id)
);
CREATE INDEX mdm_apps_books_job_assignment_target ON mdm_apps_books_job_assignments(unit_id,adam_id,pricing_param,serial_number);
CREATE TABLE mdm_apps_books_assignments (
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
    adam_id text NOT NULL,
    pricing_param text NOT NULL,
    serial_number text NOT NULL,
    assigned boolean NOT NULL,
    uncertain boolean NOT NULL DEFAULT false,
    confirmed_by_job_id uuid NOT NULL,
    confirmed_at timestamptz NOT NULL,
    unassigned_at timestamptz,
    grace_until timestamptz,
    PRIMARY KEY (unit_id,adam_id,pricing_param,serial_number),
    FOREIGN KEY (confirmed_by_job_id,unit_id) REFERENCES mdm_apps_books_jobs(id,unit_id),
    CHECK ((assigned AND unassigned_at IS NULL AND grace_until IS NULL) OR
           (NOT assigned AND unassigned_at IS NOT NULL AND grace_until > unassigned_at))
);
CREATE TABLE mdm_apps_books_notifications (
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
    notification_id text NOT NULL CHECK (notification_id <> ''),
    body_sha256 bytea NOT NULL CHECK (octet_length(body_sha256) = 32),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (unit_id,notification_id)
);
-- This is a one-way custody latch. A later omitted app or new authentication
-- generation must never silently enable imperative app commands again.
CREATE TABLE mdm_app_management_ownership (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
    bundle_identifier text NOT NULL CHECK (bundle_identifier <> ''),
    declaration_identifier text NOT NULL CHECK (declaration_identifier <> ''),
    authentication_generation uuid NOT NULL,
    report_id uuid NOT NULL REFERENCES mdm_declaration_status_reports(id),
    confirmed_at timestamptz NOT NULL,
    PRIMARY KEY (enrolment_id,bundle_identifier)
);
GRANT SELECT,INSERT ON mdm_apps_books_units,mdm_apps_books_jobs,mdm_apps_books_job_assignments,mdm_apps_books_assignments,mdm_apps_books_notifications TO brewmdm_app;
-- PostgreSQL requires UPDATE on one selected column for SELECT FOR UPDATE.
-- Grant only the unit primary key; ownership and library bindings stay read-only.
GRANT UPDATE(id) ON mdm_apps_books_units TO brewmdm_app;
GRANT UPDATE(event_id,release_reason,state,accepted_at,completed_at) ON mdm_apps_books_jobs TO brewmdm_app;
GRANT UPDATE(state) ON mdm_apps_books_job_assignments TO brewmdm_app;
GRANT UPDATE(assigned,uncertain,confirmed_by_job_id,confirmed_at,unassigned_at,grace_until) ON mdm_apps_books_assignments TO brewmdm_app;
GRANT SELECT,INSERT ON mdm_app_management_ownership TO brewmdm_app;

-- Dedicated immutable ciphertext records; no singleton credential inference.
CREATE TABLE mdm_apps_books_custody_heads (
 unit_id uuid PRIMARY KEY REFERENCES mdm_apps_books_units(id),
 revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0),
 credential_version uuid,
 eligibility_revision bigint NOT NULL DEFAULT 0 CHECK(eligibility_revision>=0),
 quarantined boolean NOT NULL DEFAULT false
);
CREATE TABLE mdm_apps_books_custody_records (
 id uuid PRIMARY KEY,
 unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
 instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity(instance_id),
 kind text NOT NULL CHECK(kind IN ('import-candidate','runtime-token','webhook-secret')),
 library_uid text NOT NULL,
 mdm_info jsonb NOT NULL CHECK(jsonb_typeof(mdm_info)='object'),
 expected_revision bigint NOT NULL CHECK(expected_revision>=0),
 source_candidate uuid REFERENCES mdm_apps_books_custody_records(id),
 supported_expiry timestamptz,
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 provider_expiry timestamptz,
 verified_at timestamptz,
 endpoint_id uuid,
 sealed bytea NOT NULL CHECK(octet_length(sealed)>0),
 imported_by uuid NOT NULL REFERENCES users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(id,unit_id),
 CHECK ((kind='runtime-token')=(source_candidate IS NOT NULL)),
 CHECK ((kind='runtime-token')=(provider_expiry IS NOT NULL AND verified_at IS NOT NULL)),
 CHECK ((kind='webhook-secret')=(endpoint_id IS NOT NULL))
);
ALTER TABLE mdm_apps_books_custody_heads ADD CONSTRAINT mdm_apps_books_custody_head_version_fkey FOREIGN KEY(credential_version,unit_id) REFERENCES mdm_apps_books_custody_records(id,unit_id);
CREATE TABLE mdm_apps_books_webhook_eligibility (
 version_id uuid PRIMARY KEY,
 unit_id uuid NOT NULL,
 endpoint_id uuid NOT NULL,
 registration_id uuid NOT NULL UNIQUE,
 state text NOT NULL CHECK(state IN ('staged','sending','active','draining','retired')),
 not_before timestamptz NOT NULL CHECK(isfinite(not_before)),
 deadline timestamptz NOT NULL CHECK(isfinite(deadline)),
 credential_version uuid NOT NULL,
 FOREIGN KEY(version_id,unit_id) REFERENCES mdm_apps_books_custody_records(id,unit_id),
 FOREIGN KEY(credential_version,unit_id) REFERENCES mdm_apps_books_custody_records(id,unit_id),
 CHECK(deadline>not_before)
);
CREATE UNIQUE INDEX mdm_apps_books_webhook_active ON mdm_apps_books_webhook_eligibility(unit_id) WHERE state='active';
CREATE TABLE mdm_apps_books_custody_events (
 id uuid PRIMARY KEY,
 unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
 kind text NOT NULL CHECK(kind IN ('activated','verification-admitted','quarantined','webhook-staged','webhook-sending','webhook-active','webhook-retired')),
 version_id uuid,
 actor_id uuid NOT NULL REFERENCES users(id),
 revision bigint NOT NULL,
 eligibility_revision bigint NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(version_id,unit_id) REFERENCES mdm_apps_books_custody_records(id,unit_id)
);
CREATE FUNCTION mdm_apps_books_immutable_record() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'apps and books custody records are immutable'; END $$;
REVOKE ALL ON FUNCTION mdm_apps_books_immutable_record() FROM PUBLIC;
CREATE TRIGGER mdm_apps_books_custody_records_immutable BEFORE UPDATE OR DELETE ON mdm_apps_books_custody_records FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_immutable_record();
CREATE TRIGGER mdm_apps_books_custody_events_immutable BEFORE UPDATE OR DELETE ON mdm_apps_books_custody_events FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_immutable_record();
REVOKE ALL ON mdm_apps_books_custody_heads,mdm_apps_books_custody_records,mdm_apps_books_webhook_eligibility,mdm_apps_books_custody_events FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_apps_books_custody_heads,mdm_apps_books_custody_records,mdm_apps_books_webhook_eligibility,mdm_apps_books_custody_events TO brewmdm_app;
GRANT UPDATE(revision,credential_version,eligibility_revision,quarantined) ON mdm_apps_books_custody_heads TO brewmdm_app;
GRANT UPDATE(state,deadline) ON mdm_apps_books_webhook_eligibility TO brewmdm_app;
CREATE TABLE mdm_apps_books_webhook_endpoints (
 id uuid PRIMARY KEY,
 unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
 revision bigint NOT NULL DEFAULT 1 CHECK(revision=1),
 UNIQUE(id,unit_id)
);
ALTER TABLE mdm_apps_books_webhook_eligibility ADD CONSTRAINT mdm_apps_books_endpoint_binding_fkey FOREIGN KEY(endpoint_id,unit_id) REFERENCES mdm_apps_books_webhook_endpoints(id,unit_id);
CREATE TRIGGER mdm_apps_books_webhook_endpoints_immutable BEFORE UPDATE OR DELETE ON mdm_apps_books_webhook_endpoints FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_immutable_record();
REVOKE ALL ON mdm_apps_books_webhook_endpoints FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_apps_books_webhook_endpoints TO brewmdm_app;
-- Per-version ABA witness is advanced on its own row, never by taking an
-- earlier unit/head lock from a row-trigger suffix.
ALTER TABLE mdm_apps_books_webhook_eligibility ADD COLUMN revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0);
CREATE FUNCTION mdm_apps_books_eligibility_movement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN NEW.revision:=OLD.revision+1; RETURN NEW; END $$;
REVOKE ALL ON FUNCTION mdm_apps_books_eligibility_movement() FROM PUBLIC;
CREATE TRIGGER mdm_apps_books_eligibility_movement BEFORE UPDATE ON mdm_apps_books_webhook_eligibility FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_eligibility_movement();
CREATE FUNCTION mdm_apps_books_fence_eligibility() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN LOCK TABLE public.mdm_apps_books_webhook_eligibility IN SHARE MODE NOWAIT; END $$;
REVOKE ALL ON FUNCTION mdm_apps_books_fence_eligibility() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_apps_books_fence_eligibility() TO brewmdm_app;
CREATE FUNCTION mdm_apps_books_head_movement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.credential_version IS DISTINCT FROM OLD.credential_version OR NEW.quarantined IS DISTINCT FROM OLD.quarantined THEN NEW.revision:=OLD.revision+1; END IF;
 IF NEW.quarantined IS DISTINCT FROM OLD.quarantined THEN NEW.eligibility_revision:=OLD.eligibility_revision+1; END IF;
 IF NEW.revision<OLD.revision OR NEW.eligibility_revision<OLD.eligibility_revision THEN RAISE EXCEPTION 'custody revision cannot decrease'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION mdm_apps_books_head_movement() FROM PUBLIC;
CREATE TRIGGER mdm_apps_books_head_movement BEFORE UPDATE ON mdm_apps_books_custody_heads FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_head_movement();

-- Successful test notifications retain only bounded typed acceptance evidence.
CREATE TABLE mdm_apps_books_webhook_auth_receipts (
 unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
 notification_id text NOT NULL CHECK(notification_id<>''),
 version_id uuid NOT NULL,
 endpoint_id uuid NOT NULL,
 registration_id uuid NOT NULL REFERENCES mdm_apps_books_webhook_eligibility(registration_id),
 eligibility_revision bigint NOT NULL CHECK(eligibility_revision>=0),
 version_revision bigint NOT NULL CHECK(version_revision>=0),
 body_sha256 bytea NOT NULL CHECK(octet_length(body_sha256)=32),
 accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(unit_id,notification_id),
 FOREIGN KEY(version_id,unit_id) REFERENCES mdm_apps_books_custody_records(id,unit_id),
 FOREIGN KEY(endpoint_id,unit_id) REFERENCES mdm_apps_books_webhook_endpoints(id,unit_id)
);
CREATE TRIGGER mdm_apps_books_webhook_auth_receipts_immutable BEFORE UPDATE OR DELETE ON mdm_apps_books_webhook_auth_receipts FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_immutable_record();
REVOKE ALL ON mdm_apps_books_webhook_auth_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_apps_books_webhook_auth_receipts TO brewmdm_app;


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

CREATE OR REPLACE FUNCTION lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 LOCK TABLE public.device_custodian_assignments,public.device_fact_heads,public.device_fact_observations,public.device_group_memberships,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profiles,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_reveal_challenge_bindings,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_users,public.policy_device_heads IN SHARE MODE NOWAIT;
END;
$$;
REVOKE ALL ON FUNCTION lock_mdm_cohort_sources() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lock_mdm_cohort_sources() TO brewmdm_app;
