-- brewmdm-migration: 249
-- from-digest: 85714d7ee14567f4394aafa15169255108c66f77bd8218c8d7a6581495fe7a5c
-- to-digest: 278d6015d8f7e8ef262f631c152f2d417bec59c85ec03fdc729e7a46209ed7b0
-- Agent enrolment preauthorisations (#2679), DeleteUser on a Mac (#2945),
-- companion notice serving (#1575), scheduled report CSV opt-in (#2936), the
-- Apple beta programme catalogue (#1721), the beta revision binding serial check
-- (#2841), device purchasing details (#2943) and tap trust storage (#244).
-- Plain DDL, shared by the fresh schema and migration 249. No backfill: no
-- existing credential gains the new scope, existing rows keep their values and
-- every new column starts null or false.

-- #2679
-- An agent credential may mint single-use enrolment preauthorisations only with
-- its own closed scope. Scopes are written once, when an Owner mints the
-- credential, so no existing credential has it.
ALTER TABLE api_token_scopes DROP CONSTRAINT api_token_scopes_scope_check;
ALTER TABLE api_token_scopes ADD CONSTRAINT api_token_scopes_scope_check
    CHECK (scope IN ('fleet-config:export','fleet-config:plan','fleet-config:apply','agent:operations','agent:enrolment-profiles','agent:device-secrets','agent:enrolment-preauthorizations','fleet:read','vulnerabilities:read','policy:read'));

-- The Owner fixes the bounds when minting the credential; an agent request can
-- only repeat them. The placement check is the one on the authorisation itself.
CREATE TABLE api_token_preauthorization_grants (
    token_id uuid PRIMARY KEY REFERENCES api_tokens (id) ON DELETE CASCADE,
    target_group_id uuid NOT NULL REFERENCES device_groups (id) ON DELETE RESTRICT,
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    placement text CHECK (placement IS NULL OR (octet_length(placement) BETWEEN 1 AND 256 AND placement !~ U&'[\0001-\001F\007F-\009F]')),
    maximum_lifetime_seconds integer NOT NULL CHECK (maximum_lifetime_seconds BETWEEN 60 AND 86400)
);
REVOKE ALL ON api_token_preauthorization_grants FROM PUBLIC;
GRANT SELECT, INSERT ON api_token_preauthorization_grants TO brewmdm_app;

-- An authorisation an agent minted names the exact credential use that admitted
-- it and has no browser session. One use mints at most one authorisation.
ALTER TABLE preauthorized_enrollment_authorizations ALTER COLUMN minted_by_session_id DROP NOT NULL;
ALTER TABLE preauthorized_enrollment_authorizations
    ADD COLUMN agent_use_id uuid UNIQUE REFERENCES api_token_audit_events (id);
ALTER TABLE preauthorized_enrollment_authorizations ADD CONSTRAINT preauthorized_enrollment_authorizations_mint_actor_check
    CHECK (num_nonnulls(minted_by_session_id, agent_use_id) = 1);

-- #2945
-- DeleteUser joins the token-free remote-operation vocabulary. Every other
-- clause is copied from fragment 1655; the account name never enters audit data.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_remote_operation_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_remote_operation_check CHECK (
    event_type <> 'mdm.remote-operation.requested'
    OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion','commandUuid','command']
        AND data - ARRAY['schemaVersion','commandUuid','command'] = '{}'::jsonb
        AND data->'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data->'commandUuid') = 'string'
        AND ((data->>'commandUuid')::uuid)::text = data->>'commandUuid'
        AND (data->>'commandUuid')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data->'command') = 'string'
        AND data->>'command' IN ('RestartDevice','ShutDownDevice','EnableRemoteDesktop','DisableRemoteDesktop','UnlockUserAccount','DeleteUser','DeviceConfigured','RemoveApplication')
    ) IS TRUE
) NOT VALID;

-- #1575
-- Companion notices are served by the application role. An Owner agent
-- credential has no browser session; its use is linked through the existing
-- agent resource effects ledger in the send transaction.
ALTER TABLE device_messages ALTER COLUMN created_by_session_id DROP NOT NULL;

GRANT SELECT (id, title, body, deadline_text, recipient_count, members_without_agent,
              created_at, expires_at, withdrawn_at, idempotency_digest, request_fingerprint),
      INSERT (id, target_kind, target_id, target_name, title, body, deadline_text,
              recipient_count, members_without_agent, created_by_user_id,
              created_by_session_id, created_at, expires_at, idempotency_digest,
              request_fingerprint)
    ON device_messages TO brewmdm_app;

GRANT SELECT (message_id, device_id, delivered_at), INSERT (message_id, device_id),
      UPDATE (delivered_at)
    ON device_message_recipients TO brewmdm_app;

GRANT SELECT (message_id, device_id, local_uid, displayed_at, acknowledged_at),
      INSERT (message_id, device_id, local_uid, displayed_at, acknowledged_at),
      UPDATE (acknowledged_at)
    ON device_message_receipts TO brewmdm_app;

-- #2936
-- A schedule may opt in to attaching the report CSV. Existing schedules send
-- no file.
ALTER TABLE report_schedules ADD COLUMN attach_csv boolean NOT NULL DEFAULT false;

-- #1721
-- Apple beta programme catalogue refresh state and sealed material access.
-- This does not change existing publication, assignment or device issuance.
-- This does not change existing publication, assignment, or device issuance.
CREATE TABLE mdm_beta_catalogue_refresh_state (
    server_id text PRIMARY KEY CHECK (server_id <> ''),
    credential_revision uuid NOT NULL,
    attempt bigint NOT NULL CHECK (attempt > 0),
    last_completed_at timestamptz,
    last_authoritative_at timestamptz,
    outcome text CHECK (outcome IN ('available','empty','disabled','failed'))
);

REVOKE ALL ON mdm_beta_catalogue_refresh_state FROM PUBLIC;
GRANT SELECT, INSERT (server_id, credential_revision, attempt),
    UPDATE (credential_revision, attempt, last_completed_at, last_authoritative_at, outcome)
    ON mdm_beta_catalogue_refresh_state TO brewmdm_app;
GRANT INSERT (id, server_id, credential_revision, operating_system, seeding_period,
    dek_generation, aad_version, nonce, ciphertext, tag), UPDATE (withdrawn_at)
    ON mdm_beta_publication_material TO brewmdm_app;

-- Select one sealed row only. The caller has no SELECT grant on these five
-- columns and must still authenticate the ciphertext for the exact record ID.
CREATE FUNCTION mdm_beta_sealed_material(expected_server text, expected_credential uuid, expected_material uuid)
RETURNS TABLE (dek_generation integer, aad_version smallint, nonce bytea, ciphertext bytea, tag bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    PERFORM 1 FROM public.mdm_instance_credentials AS c
    WHERE c.credential_kind = 'ade-token'
      AND c.secret_reference = 'postgres:mdm-ade-token'
      AND c.server_uuid = expected_server
      AND c.secret_version_locator = expected_credential::text
      AND c.expires_at > clock_timestamp()
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT m.dek_generation, m.aad_version, m.nonce, m.ciphertext, m.tag
    FROM public.mdm_beta_publication_material AS m
    WHERE m.server_id = expected_server AND m.credential_revision = expected_credential
      AND m.id = expected_material AND m.withdrawn_at IS NULL
    FOR SHARE;
END;
$$;
REVOKE ALL ON FUNCTION mdm_beta_sealed_material(text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_beta_sealed_material(text, uuid, uuid) TO brewmdm_app;

-- #2841
-- Check the choice's device on every new binding, including app-role writes
-- outside OfferRevision. Existing bindings remain historical evidence.
CREATE FUNCTION mdm_beta_revision_binding_require_choice_serial()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    choice_serial text;
    matched_channel text;
BEGIN
    -- Match the writer order: choice, device, then enrolment. Recheck the
    -- enrolment's channel after locking the device, in case the link changed.
    SELECT serial_number INTO choice_serial
    FROM public.mdm_beta_publication_choices
    WHERE id = NEW.choice_id
    FOR SHARE;

    SELECT device.device_channel_id INTO matched_channel
    FROM public.mdm_devices AS device
    WHERE device.device_channel_id = (
        SELECT enrolment.device_channel_id
        FROM public.mdm_enrolments AS enrolment
        WHERE enrolment.id = NEW.enrolment_id
    ) AND device.serial_number = choice_serial
    FOR SHARE OF device;

    PERFORM 1
    FROM public.mdm_enrolments AS enrolment
    WHERE enrolment.id = NEW.enrolment_id
      AND enrolment.device_channel_id = matched_channel
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'beta revision binding choice serial does not match enrolment device'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'mdm_beta_revision_bindings_choice_serial_match';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION mdm_beta_revision_binding_require_choice_serial() FROM PUBLIC;

CREATE TRIGGER mdm_beta_revision_bindings_choice_serial_match
BEFORE INSERT ON mdm_beta_revision_bindings
FOR EACH ROW EXECUTE FUNCTION mdm_beta_revision_binding_require_choice_serial();

-- #2943
-- Purchasing is operator data on the existing device record, not inventory.
ALTER TABLE device_details
    ADD COLUMN purchase_date date,
    ADD COLUMN supplier text,
    ADD COLUMN order_number text,
    ADD COLUMN warranty_end date,
    ADD COLUMN lease_end date,
    ADD COLUMN purchase_price numeric CHECK (purchase_price >= 0 AND purchase_price < 'Infinity'::numeric);

GRANT UPDATE (purchase_date, supplier, order_number, warranty_end, lease_end, purchase_price) ON device_details TO brewmdm_app;

-- Widen only the safe field-name projection. Historical events stay as written.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_device_details_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_device_details_check CHECK (
    CASE
        WHEN event_type <> 'device.details.changed' THEN true
        WHEN jsonb_typeof(data) = 'object' AND jsonb_typeof(data->'fields') = 'array' THEN (
            actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_array_length(data->'fields') BETWEEN 1 AND 11
            AND data->'fields' <@ '["assetTag", "custodian", "department", "leaseEnd", "location", "notes", "orderNumber", "price", "purchaseDate", "supplier", "warrantyEnd"]'::jsonb
            AND CASE data->>'source'
                WHEN 'console' THEN
                    data ?& ARRAY['schemaVersion','source','fields']
                    AND data - ARRAY['schemaVersion','source','fields'] = '{}'::jsonb
                WHEN 'import' THEN
                    data ?& ARRAY['schemaVersion','source','fields','importId']
                    AND data - ARRAY['schemaVersion','source','fields','importId'] = '{}'::jsonb
                    AND jsonb_typeof(data->'importId') = 'string'
                    AND (data->>'importId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'importId' <> '00000000-0000-0000-0000-000000000000'
                ELSE false
            END
        ) IS TRUE
        ELSE false
    END
) NOT VALID;

-- #244
-- Policy-term tap remotes, apart from Brewfile contributions (which carry their
-- own source), and the authenticated tap trust report bound to the exact issued
-- bundle.
CREATE TABLE policy_tap_trust_terms (
    baseline_revision bigint NOT NULL REFERENCES policy_baselines (revision),
    tap_identity text NOT NULL CHECK (tap_identity <> ''),
    git_remote_url text NOT NULL CHECK (git_remote_url <> ''),
    PRIMARY KEY (baseline_revision, tap_identity)
);
CREATE TABLE tap_trust_application_reports (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    effective_revision bigint NOT NULL,
    authenticated_envelope_digest bytea NOT NULL CHECK (octet_length(authenticated_envelope_digest) = 32),
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('verified', 'unavailable')),
    applied_taps jsonb,
    CHECK ((state = 'verified') = (applied_taps IS NOT NULL)),
    PRIMARY KEY (device_id, effective_revision),
    FOREIGN KEY (device_id, effective_revision) REFERENCES policy_effective_bundles (device_id, effective_revision)
);
REVOKE ALL ON policy_tap_trust_terms, tap_trust_application_reports FROM PUBLIC;
GRANT SELECT, INSERT ON policy_tap_trust_terms, tap_trust_application_reports TO brewmdm_app;
