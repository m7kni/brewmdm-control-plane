-- brewmdm-migration: 290
-- from-digest: f5d41f162c32716a92c651e4f6c336b0fc914c30c1228aa6884f5f04f30ada8a
-- to-digest: 2d25608b2c263b2140b396ac38a275e725c38b93c6a41d0805d98dcebc95acc5
-- #4378: lock iPhones and iPads to the organisation at automated enrolment. The
-- mdm.ade.activationLock runtime setting authorises the request. No person
-- confirms it, so the code, the admission and the audit all name the setting.

ALTER TABLE mdm_activation_lock_server_codes
    ADD COLUMN authority_kind text NOT NULL DEFAULT 'confirmed',
    ADD COLUMN setting_revision bigint,
    ALTER COLUMN owner_user_id DROP NOT NULL,
    ALTER COLUMN owner_session_id DROP NOT NULL,
    ALTER COLUMN owner_authority_sha256 DROP NOT NULL,
    ADD CONSTRAINT mdm_activation_lock_server_codes_authority_check CHECK (
        (authority_kind = 'confirmed' AND setting_revision IS NULL
            AND owner_user_id IS NOT NULL AND owner_session_id IS NOT NULL AND owner_authority_sha256 IS NOT NULL)
        OR (authority_kind = 'setting' AND setting_revision IS NOT NULL AND setting_revision > 0
            AND owner_user_id IS NULL AND owner_session_id IS NULL AND owner_authority_sha256 IS NULL));

-- closed: the Authenticate generation whose Setup Assistant hold has ended for
-- the setting, because the device was released or no request can be made. No
-- request is admitted for it afterwards. unavailable: the same, when the setting
-- applied and nothing had been sent to Apple. A later enrolment has another
-- generation, so nothing resets either.
ALTER TABLE mdm_setup_assistant_states
    ADD COLUMN activation_lock_closed_generation uuid,
    ADD COLUMN activation_lock_unavailable_generation uuid;
GRANT UPDATE (activation_lock_closed_generation, activation_lock_unavailable_generation)
    ON mdm_setup_assistant_states TO brewmdm_app;

-- awaiting_configuration stays true after a release until the device sends
-- another TokenUpdate, so nothing here says which existing devices still wait.
-- Close every existing hold: the setting applies to enrolments after this.
UPDATE mdm_setup_assistant_states SET activation_lock_closed_generation = hold_authentication_generation
WHERE hold_authentication_generation IS NOT NULL;

-- The generation of the Setup Assistant hold in which the setting may still ask
-- for a lock, or NULL. The worker, the admission, the held release and the
-- device record all ask this. A device with any DeviceConfigured in the current
-- enrolment has been released, delivered or not. One day bounds a device that
-- went away without a word: no automatic release holds a device for that long.
CREATE FUNCTION mdm_activation_lock_open_hold(p_enrolment_id uuid)
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT d.authentication_generation
    FROM public.mdm_setup_assistant_states s
    JOIN public.mdm_enrolments e ON e.id = s.enrolment_id
    JOIN public.mdm_devices d ON d.device_channel_id = e.device_channel_id
    WHERE s.enrolment_id = p_enrolment_id
      AND s.awaiting_configuration AND s.hold_started_at > clock_timestamp() - interval '1 day'
      AND s.hold_authentication_generation = d.authentication_generation
      AND s.activation_lock_closed_generation IS DISTINCT FROM d.authentication_generation
      AND e.ade AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
      AND e.enrolment_type = 'device' AND d.platform = 'ios'
      AND NOT EXISTS (SELECT 1 FROM public.mdm_enrolment_queue q JOIN public.mdm_commands c ON c.id = q.command_id
          WHERE q.enrolment_id = e.id AND c.request_type = 'DeviceConfigured')
      AND NOT EXISTS (SELECT 1 FROM public.mdm_ade_managed_migrations m
          WHERE m.enrolment_id = e.id AND m.authentication_generation = d.authentication_generation
            AND m.released_at IS NOT NULL)
$$;

-- mdm_activation_lock_server_code_admit for the enrolment setting. The binding
-- checks are the same. In place of an Owner's authority it requires the setting
-- to be on at the named revision, held until commit, and the device to be in an
-- open hold of the same Authenticate generation.
CREATE FUNCTION mdm_activation_lock_server_code_admit_by_setting(
    p_code_id uuid, p_confirmation_id uuid, p_enrolment_id uuid, p_linkage_server_id text,
    p_authentication_generation uuid, p_ade_credential_version uuid, p_serial_number text,
    p_setting_revision bigint, p_nonce bytea, p_ciphertext bytea, p_tag bytea)
RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    b record;
    admitted timestamptz := clock_timestamp();
BEGIN
    PERFORM 1 FROM public.runtime_settings r
    WHERE r.key = 'mdm.ade.activationLock' AND r.value = 'true'::jsonb AND r.revision = p_setting_revision
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Activation Lock enrolment setting is not current' USING ERRCODE = '55000';
    END IF;
    IF p_authentication_generation IS NULL
        OR public.mdm_activation_lock_open_hold(p_enrolment_id) IS DISTINCT FROM p_authentication_generation THEN
        RAISE EXCEPTION 'Activation Lock enrolment hold is not current' USING ERRCODE = '55000';
    END IF;
    SELECT * INTO b FROM public.mdm_activation_lock_server_binding(p_enrolment_id, p_linkage_server_id);
    IF NOT FOUND OR b.authentication_generation IS DISTINCT FROM p_authentication_generation
        OR b.ade_credential_version IS DISTINCT FROM p_ade_credential_version
        OR b.serial_number IS DISTINCT FROM p_serial_number THEN
        RAISE EXCEPTION 'Activation Lock server code binding is not current' USING ERRCODE = '55000';
    END IF;
    INSERT INTO public.mdm_activation_lock_server_codes
        (id, device_channel_id, enrolment_id, authentication_generation, product_family, ade_server_id,
         ade_credential_version, serial_number, org_device_id, listing_generation, linkage_generation,
         authority_kind, setting_revision, dek_generation, aad_version, nonce, ciphertext, tag, sealed_at)
    VALUES (p_code_id, b.device_channel_id, p_enrolment_id, b.authentication_generation, b.product_family,
        b.ade_server_id, b.ade_credential_version, b.serial_number, b.org_device_id, b.listing_generation,
        b.linkage_generation, 'setting', p_setting_revision, 1, 1, p_nonce, p_ciphertext, p_tag, admitted);
    INSERT INTO public.mdm_activation_lock_server_attempts
        (confirmation_id, server_code_id, previous_confirmation_id, admitted_at)
    VALUES (p_confirmation_id, p_code_id, NULL, admitted);
    RETURN admitted;
END;
$$;

-- What the setting did for the current enrolment, for the device record. NULL
-- when it did not apply. A later retry an Owner confirms does not change it. The
-- setting's code with an unavailable hold is a request that was stopped before
-- Apple saw it.
CREATE FUNCTION mdm_activation_lock_enrolment_outcome(p_enrolment_id uuid)
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT CASE
        WHEN k.authority_kind = 'setting' AND s.activation_lock_unavailable_generation = d.authentication_generation THEN 'unavailable'
        WHEN k.authority_kind = 'setting' THEN COALESCE(a.outcome, 'pending')
        WHEN k.id IS NOT NULL THEN NULL
        WHEN s.activation_lock_unavailable_generation = d.authentication_generation THEN 'unavailable'
        WHEN public.mdm_activation_lock_open_hold(e.id) IS NOT NULL
            AND EXISTS (SELECT 1 FROM public.runtime_settings r
                WHERE r.key = 'mdm.ade.activationLock' AND r.value = 'true'::jsonb) THEN 'pending'
        END
    FROM public.mdm_enrolments e
    JOIN public.mdm_devices d ON d.device_channel_id = e.device_channel_id
    LEFT JOIN public.mdm_setup_assistant_states s ON s.enrolment_id = e.id
    LEFT JOIN public.mdm_activation_lock_server_codes k ON k.enrolment_id = e.id
        AND k.device_channel_id = e.device_channel_id AND k.authentication_generation = d.authentication_generation
    LEFT JOIN public.mdm_activation_lock_server_attempts a ON a.server_code_id = k.id
        AND a.previous_confirmation_id IS NULL
    WHERE e.id = p_enrolment_id AND e.user_channel_id IS NULL
$$;

REVOKE ALL ON FUNCTION
    mdm_activation_lock_server_code_admit_by_setting(uuid, uuid, uuid, text, uuid, uuid, text, bigint, bytea, bytea, bytea),
    mdm_activation_lock_open_hold(uuid),
    mdm_activation_lock_enrolment_outcome(uuid)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    mdm_activation_lock_server_code_admit_by_setting(uuid, uuid, uuid, text, uuid, uuid, text, bigint, bytea, bytea, bytea),
    mdm_activation_lock_open_hold(uuid),
    mdm_activation_lock_enrolment_outcome(uuid)
TO brewmdm_app;

-- The admission and settlement events also admit the setting as the authority.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_activation_lock_server_code_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_activation_lock_server_code_check CHECK (
    event_type NOT IN ('mdm.activation-lock.server-code-admitted', 'mdm.activation-lock.server-code-settled') OR (
        actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data -> 'serverCodeId') = 'string'
        AND (data ->> 'serverCodeId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data ->> 'serverCodeId' <> '00000000-0000-0000-0000-000000000000'
        AND jsonb_typeof(data -> 'confirmationId') = 'string'
        AND (data ->> 'confirmationId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data ->> 'confirmationId' <> '00000000-0000-0000-0000-000000000000'
        -- A person or agent credential is the actor of its own request. The
        -- enrolment setting has none and names the revision it acted under. An
        -- interrupted attempt is settled by the server for either.
        AND CASE WHEN data ? 'settingRevision' THEN
                actor_user_id IS NULL
                AND jsonb_typeof(data -> 'settingRevision') = 'number'
                AND (data ->> 'settingRevision') COLLATE "C" ~ '^[1-9][0-9]{0,17}$'
                AND data ->> 'cause' IS DISTINCT FROM 'interrupted'
            WHEN event_type = 'mdm.activation-lock.server-code-settled' AND data ->> 'cause' = 'interrupted' THEN
                actor_user_id IS NULL
            ELSE
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            END
        AND CASE event_type
            WHEN 'mdm.activation-lock.server-code-admitted' THEN
                data ?& ARRAY['schemaVersion', 'serverCodeId', 'confirmationId', 'previousConfirmationId', 'adeCredentialVersion', 'lostMessageIncluded']
                AND data - ARRAY['schemaVersion', 'serverCodeId', 'confirmationId', 'previousConfirmationId', 'adeCredentialVersion', 'lostMessageIncluded', 'sessionId', 'agentCredentialId', 'agentUseId', 'settingRevision'] = '{}'::jsonb
                AND (jsonb_typeof(data -> 'previousConfirmationId') = 'null'
                    OR (jsonb_typeof(data -> 'previousConfirmationId') = 'string'
                        AND (data ->> 'previousConfirmationId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        AND data ->> 'previousConfirmationId' <> '00000000-0000-0000-0000-000000000000'
                        AND data ->> 'previousConfirmationId' <> data ->> 'confirmationId'))
                AND jsonb_typeof(data -> 'adeCredentialVersion') = 'string'
                AND (data ->> 'adeCredentialVersion') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data ->> 'adeCredentialVersion' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data -> 'lostMessageIncluded') = 'boolean'
                AND CASE WHEN data ? 'settingRevision' THEN
                        jsonb_typeof(data -> 'previousConfirmationId') = 'null'
                        AND NOT (data ?| ARRAY['sessionId', 'agentCredentialId', 'agentUseId'])
                    WHEN data ? 'sessionId' THEN
                        jsonb_typeof(data -> 'sessionId') = 'string'
                        AND (data ->> 'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        AND data ->> 'sessionId' <> '00000000-0000-0000-0000-000000000000'
                        AND NOT (data ?| ARRAY['agentCredentialId', 'agentUseId'])
                    ELSE
                        data ?& ARRAY['agentCredentialId', 'agentUseId']
                        AND jsonb_typeof(data -> 'agentCredentialId') = 'string'
                        AND (data ->> 'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        AND data ->> 'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'
                        AND jsonb_typeof(data -> 'agentUseId') = 'string'
                        AND (data ->> 'agentUseId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        AND data ->> 'agentUseId' <> '00000000-0000-0000-0000-000000000000'
                    END
            WHEN 'mdm.activation-lock.server-code-settled' THEN
                data ?& ARRAY['schemaVersion', 'serverCodeId', 'confirmationId', 'outcome', 'responseStatus', 'cause']
                AND data - ARRAY['schemaVersion', 'serverCodeId', 'confirmationId', 'outcome', 'responseStatus', 'cause', 'settingRevision'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'outcome') = 'string'
                AND data ->> 'outcome' IN ('enabled', 'refused', 'unknown')
                AND CASE data ->> 'outcome'
                    WHEN 'enabled' THEN
                        jsonb_typeof(data -> 'responseStatus') = 'string'
                        AND data ->> 'responseStatus' = 'SUCCESS'
                        AND jsonb_typeof(data -> 'cause') = 'null'
                    WHEN 'refused' THEN
                        jsonb_typeof(data -> 'responseStatus') = 'string'
                        AND data ->> 'responseStatus' IN ('NOT_ACCESSIBLE', 'ORG_NOT_SUPPORTED', 'DEVICE_NOT_SUPPORTED', 'DEVICE_ALREADY_LOCKED', 'FAILED')
                        AND jsonb_typeof(data -> 'cause') = 'null'
                    WHEN 'unknown' THEN
                        jsonb_typeof(data -> 'responseStatus') = 'null'
                        AND jsonb_typeof(data -> 'cause') = 'string'
                        AND data ->> 'cause' IN ('upstream', 'credential', 'guard-denied', 'not-sent', 'invalid-response', 'cancelled', 'interrupted')
                    ELSE false
                END
            ELSE false
        END
    ) IS TRUE
) NOT VALID;
