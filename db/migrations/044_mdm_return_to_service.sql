-- brewmdm-migration: 044
-- from-digest: 295269f456531bf821d7c5cfdd245ff37f69a25024e4d215c292d39f231146d8
-- to-digest: 0c1c4fc3dbc3f30ebc830f1820313250189fda3f6c913ccea298dd342500b381
-- Consumer only: no ADE backfill, owner authoring route or production plan seed.
ALTER TABLE mdm_enrolments ADD CONSTRAINT mdm_enrolments_id_channel_unique UNIQUE (id, device_channel_id);
CREATE TABLE mdm_return_to_service_plans (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    enrolment_id uuid NOT NULL,
    device_channel_id varchar(255) NOT NULL,
    approved_certificate_sha256 bytea NOT NULL CHECK (octet_length(approved_certificate_sha256) = 32),
    approved_by uuid NOT NULL REFERENCES users(id),
    -- Immutable approval-session snapshot, not a cascade to expiring sessions.
    approved_session_id uuid NOT NULL CHECK (approved_session_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    approved_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'approved' CHECK (state IN ('approved','consumed','revoked','expired','voided')),
    terminal_at timestamptz,
    consumed_body_sha256 bytea CHECK (octet_length(consumed_body_sha256) = 32),
    app_preservation boolean NOT NULL DEFAULT false,
    preserve_data_plan boolean NOT NULL DEFAULT false,
    should_retry_enrollment boolean NOT NULL DEFAULT false,
    wifi_sha256 bytea CHECK (octet_length(wifi_sha256) = 32),
    FOREIGN KEY (enrolment_id,device_channel_id) REFERENCES mdm_enrolments(id,device_channel_id),
    CHECK (isfinite(approved_at) AND isfinite(expires_at) AND expires_at > approved_at),
    -- Generated policy bound from checkin/return-to-service-limits.v1.json;
    -- the consumer contract test checks the exact source value.
    CHECK (expires_at <= approved_at + make_interval(secs => 604800)),
    CHECK ((state = 'approved' AND terminal_at IS NULL AND consumed_body_sha256 IS NULL)
        OR (state <> 'approved' AND terminal_at IS NOT NULL AND isfinite(terminal_at)
            AND terminal_at >= approved_at AND ((state = 'consumed') = (consumed_body_sha256 IS NOT NULL))))
);
-- Narrow UPDATE grants permit terminal transitions, never revival or edits to
-- terminal history. FOR UPDATE itself does not invoke this transition guard.
CREATE FUNCTION mdm_return_to_service_terminal_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state <> 'approved' THEN
        RAISE EXCEPTION 'RTS plan transition refused' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION mdm_return_to_service_terminal_transition() FROM PUBLIC;
CREATE TRIGGER mdm_return_to_service_terminal_transition BEFORE UPDATE ON mdm_return_to_service_plans
FOR EACH ROW EXECUTE FUNCTION mdm_return_to_service_terminal_transition();
CREATE UNIQUE INDEX mdm_return_to_service_one_open_plan ON mdm_return_to_service_plans(enrolment_id) WHERE state='approved';
CREATE INDEX mdm_return_to_service_channel ON mdm_return_to_service_plans(device_channel_id,id);
CREATE TABLE mdm_return_to_service_wifi (
    plan_id uuid PRIMARY KEY REFERENCES mdm_return_to_service_plans(id),
    record_id uuid NOT NULL UNIQUE,
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16)
);
REVOKE ALL ON mdm_return_to_service_plans,mdm_return_to_service_wifi FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_return_to_service_plans,mdm_return_to_service_wifi TO brewmdm_app;
-- State is also the narrow grant needed for FOR UPDATE. Approval/option/custody
-- metadata cannot be rewritten; terminal plan history cannot be deleted.
GRANT UPDATE (state,terminal_at,consumed_body_sha256) ON mdm_return_to_service_plans TO brewmdm_app;
GRANT DELETE ON mdm_return_to_service_wifi TO brewmdm_app;

DO $rts_audit$
DECLARE old_expression text; constraint_name text;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY['audit_events_event_type_check','audit_events_actor_subject_check','audit_events_check','audit_events_check2'] LOOP
        SELECT pg_get_expr(conbin,conrelid) INTO STRICT old_expression FROM pg_constraint
        WHERE conrelid='audit_events'::regclass AND conname=constraint_name;
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I',constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK ((event_type NOT IN (''mdm.return-to-service.answered'',''mdm.return-to-service.voided'') AND (%s)) OR event_type IN (''mdm.return-to-service.answered'',''mdm.return-to-service.voided'')) NOT VALID',constraint_name,old_expression);
    END LOOP;
END $rts_audit$;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_return_to_service_check CHECK (
    event_type NOT IN ('mdm.return-to-service.answered','mdm.return-to-service.voided') OR (
        actor_user_id IS NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data)='object'
        AND data ?& ARRAY['schemaVersion','actorKind','planId','enabled','reason','bootstrapIncluded','fullEraseFallback']
        AND data - ARRAY['schemaVersion','actorKind','planId','enabled','reason','bootstrapIncluded','fullEraseFallback']='{}'::jsonb
        AND data->'schemaVersion'='1'::jsonb AND data->>'actorKind'='mdm-enrolment'
        AND (data->'planId'='null'::jsonb OR (jsonb_typeof(data->'planId')='string'
            AND ((data->>'planId')::uuid)::text=data->>'planId'
            AND (data->>'planId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid))
        AND jsonb_typeof(data->'enabled')='boolean'
        AND jsonb_typeof(data->'bootstrapIncluded')='boolean'
        AND jsonb_typeof(data->'fullEraseFallback')='boolean'
        AND data->>'reason' IN ('consumed','no-plan','expired','revoked','voided','already-consumed','digest-mismatch','ineligible','authenticate')
        AND ((data->'enabled'='true'::jsonb) = (data->>'reason'='consumed'))
        AND (data->'enabled'='true'::jsonb OR (data->'bootstrapIncluded'='false'::jsonb AND data->'fullEraseFallback'='false'::jsonb))
        AND (event_type='mdm.return-to-service.voided') = (data->>'reason'='authenticate')
        AND (data->>'reason' NOT IN ('consumed','authenticate') OR data->'planId'<>'null'::jsonb)
    ) IS TRUE
) NOT VALID;
