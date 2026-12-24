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
