-- brewmdm-migration: 252
-- from-digest: 4f2e9806af3fee42db83985b20d8eaa22a087095d77ab1627329e60e0eef8bec
-- to-digest: 01763a9d8c6eaef10f0bf79a910b3773c9a19ce34d3b9dcf10031055405fe132
-- Activation Lock server-code
-- custody (#389), reusable enrolment tokens (#259), group version locks (#302),
-- the built-in service CA (#2948), Apple Business unassignment (#367),
-- first-enrolment hold end (#2884), device-group scoped role assignments (#2927),
-- one delivery route per signed package title (#1710) and package holds for fresh Macs (#3418). Backfills live only
-- in the matching migration step.

-- #389: scoped serving access to the Activation Lock server-code custody.
CREATE FUNCTION mdm_activation_lock_server_binding(p_enrolment_id uuid, p_linkage_server_id text)
RETURNS TABLE (
    device_channel_id varchar, authentication_generation uuid, product_family text,
    ade_server_id text, ade_credential_version uuid, serial_number varchar,
    org_device_id varchar, listing_generation bigint, linkage_generation bigint)
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    WITH m AS (
        SELECT e.device_channel_id, d.authentication_generation, o.product_family::text AS product_family,
            b.server_id::text AS ade_server_id, c.secret_version_locator::uuid AS ade_credential_version,
            b.serial_number, o.org_device_id, o.listed_generation, o.linked_generation,
            count(*) OVER () AS matches
        FROM public.mdm_enrolments e
        JOIN public.mdm_devices d ON d.device_channel_id = e.device_channel_id
        JOIN public.mdm_ade_enrolment_bridges b ON b.actual_enrolment_id = e.id AND b.state = 'active'
            AND b.device_channel_id = e.device_channel_id
        JOIN public.mdm_instance_credentials c ON c.credential_kind = 'ade-token'
            AND c.secret_reference = 'postgres:mdm-ade-token' AND c.server_uuid = b.server_id
        JOIN public.apple_business_org_devices o ON o.serial_number = b.serial_number
        JOIN public.apple_business_sync_state s ON s.singleton
        WHERE e.id = p_enrolment_id AND e.enrolment_type = 'device' AND e.ade AND e.supervised IS TRUE
          AND d.authentication_generation IS NOT NULL
          AND o.product_family IN ('iPhone', 'iPad')
          AND s.listing_complete_generation IS NOT NULL AND o.listed_generation >= s.listing_complete_generation
          AND s.linkage_server_id = p_linkage_server_id AND o.linked_server_id = p_linkage_server_id
          AND o.linked_generation >= s.linkage_complete_generation
    )
    SELECT m.device_channel_id, m.authentication_generation, m.product_family, m.ade_server_id,
        m.ade_credential_version, m.serial_number, m.org_device_id, m.listed_generation, m.linked_generation
    FROM m WHERE m.matches = 1
$$;

-- Commits the sealed code and its first admission in the caller's transaction,
-- before any provider call. The caller sealed the envelope for p_code_id and
-- names the binding it will act on; any difference from the current binding
-- refuses with 55000. A second code for the same channel refuses with 23505.
CREATE FUNCTION mdm_activation_lock_server_code_admit(
    p_code_id uuid, p_confirmation_id uuid, p_enrolment_id uuid, p_linkage_server_id text,
    p_authentication_generation uuid, p_ade_credential_version uuid, p_serial_number text,
    p_owner_user_id uuid, p_owner_session_id uuid, p_owner_authority_sha256 bytea,
    p_nonce bytea, p_ciphertext bytea, p_tag bytea)
RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    b record;
    admitted timestamptz := clock_timestamp();
BEGIN
    SELECT * INTO b FROM public.mdm_activation_lock_server_binding(p_enrolment_id, p_linkage_server_id);
    IF NOT FOUND OR b.authentication_generation IS DISTINCT FROM p_authentication_generation
        OR b.ade_credential_version IS DISTINCT FROM p_ade_credential_version
        OR b.serial_number IS DISTINCT FROM p_serial_number THEN
        RAISE EXCEPTION 'Activation Lock server code binding is not current' USING ERRCODE = '55000';
    END IF;
    INSERT INTO public.mdm_activation_lock_server_codes
        (id, device_channel_id, enrolment_id, authentication_generation, product_family, ade_server_id,
         ade_credential_version, serial_number, org_device_id, listing_generation, linkage_generation,
         owner_user_id, owner_session_id, owner_authority_sha256, dek_generation, aad_version, nonce,
         ciphertext, tag, sealed_at)
    VALUES (p_code_id, b.device_channel_id, p_enrolment_id, b.authentication_generation, b.product_family,
        b.ade_server_id, b.ade_credential_version, b.serial_number, b.org_device_id, b.listing_generation,
        b.linkage_generation, p_owner_user_id, p_owner_session_id, p_owner_authority_sha256, 1, 1,
        p_nonce, p_ciphertext, p_tag, admitted);
    INSERT INTO public.mdm_activation_lock_server_attempts
        (confirmation_id, server_code_id, previous_confirmation_id, admitted_at)
    VALUES (p_confirmation_id, p_code_id, NULL, admitted);
    RETURN admitted;
END;
$$;

-- A reconfirmed retry of an attempt Apple's answer left unknown. It reuses the
-- same sealed code and requires the same device, enrolment, Authenticate
-- generation, family, ADE server, ADE credential version, serial and
-- organisation device; listing and linkage generations may have advanced but
-- must still be current. The table's foreign key admits a successor only of an
-- 'unknown' outcome and its unique key only one successor.
CREATE FUNCTION mdm_activation_lock_server_attempt_retry(
    p_confirmation_id uuid, p_previous_confirmation_id uuid, p_enrolment_id uuid, p_linkage_server_id text)
RETURNS TABLE (server_code_id uuid, serial_number varchar, ade_credential_version uuid, admitted_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
#variable_conflict use_column
DECLARE
    c public.mdm_activation_lock_server_codes%ROWTYPE;
    b record;
    admitted timestamptz := clock_timestamp();
BEGIN
    SELECT k.* INTO c FROM public.mdm_activation_lock_server_attempts a
    JOIN public.mdm_activation_lock_server_codes k ON k.id = a.server_code_id
    WHERE a.confirmation_id = p_previous_confirmation_id AND k.enrolment_id = p_enrolment_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Activation Lock server code attempt is unknown' USING ERRCODE = '55000';
    END IF;
    SELECT * INTO b FROM public.mdm_activation_lock_server_binding(p_enrolment_id, p_linkage_server_id);
    IF NOT FOUND OR ROW(b.device_channel_id, b.authentication_generation, b.product_family, b.ade_server_id,
            b.ade_credential_version, b.serial_number, b.org_device_id)
        IS DISTINCT FROM ROW(c.device_channel_id, c.authentication_generation, c.product_family, c.ade_server_id,
            c.ade_credential_version, c.serial_number, c.org_device_id) THEN
        RAISE EXCEPTION 'Activation Lock server code binding is not current' USING ERRCODE = '55000';
    END IF;
    INSERT INTO public.mdm_activation_lock_server_attempts
        (confirmation_id, server_code_id, previous_confirmation_id, admitted_at)
    VALUES (p_confirmation_id, c.id, p_previous_confirmation_id, admitted);
    RETURN QUERY SELECT c.id, c.serial_number, c.ade_credential_version, admitted;
END;
$$;

-- Records Apple's answer once. False means the attempt was already settled or
-- does not exist; the table's trigger refuses any other rewrite.
CREATE FUNCTION mdm_activation_lock_server_attempt_settle(p_confirmation_id uuid, p_outcome text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    UPDATE public.mdm_activation_lock_server_attempts SET outcome = p_outcome, settled_at = clock_timestamp()
    WHERE confirmation_id = p_confirmation_id AND outcome IS NULL;
    RETURN FOUND;
END;
$$;

-- One enrolment's sealed server code and its latest attempt, for the audited
-- reveal and the console status. It works for any enrolment state: an
-- unenrolled, Activation-Locked device is the case custody exists for. The
-- caller authorises the reveal and audits it; this returns ciphertext only.
CREATE FUNCTION mdm_activation_lock_server_code_open(p_enrolment_id uuid)
RETURNS TABLE (
    server_code_id uuid, authentication_generation uuid, nonce bytea, ciphertext bytea, tag bytea,
    sealed_at timestamptz, latest_confirmation_id uuid, latest_outcome text, latest_settled_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT k.id, k.authentication_generation, k.nonce, k.ciphertext, k.tag, k.sealed_at,
        a.confirmation_id, a.outcome, a.settled_at
    FROM public.mdm_enrolments e
    JOIN public.mdm_activation_lock_server_codes k ON k.device_channel_id = e.device_channel_id
    LEFT JOIN LATERAL (
        SELECT x.confirmation_id, x.outcome, x.settled_at FROM public.mdm_activation_lock_server_attempts x
        WHERE x.server_code_id = k.id ORDER BY x.admitted_at DESC, x.confirmation_id DESC LIMIT 1
    ) a ON true
    WHERE e.id = p_enrolment_id AND k.dek_generation = 1 AND k.aad_version = 1
$$;

REVOKE ALL ON FUNCTION
    mdm_activation_lock_server_binding(uuid, text),
    mdm_activation_lock_server_code_admit(uuid, uuid, uuid, text, uuid, uuid, text, uuid, uuid, bytea, bytea, bytea, bytea),
    mdm_activation_lock_server_attempt_retry(uuid, uuid, uuid, text),
    mdm_activation_lock_server_attempt_settle(uuid, text),
    mdm_activation_lock_server_code_open(uuid)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    mdm_activation_lock_server_binding(uuid, text),
    mdm_activation_lock_server_code_admit(uuid, uuid, uuid, text, uuid, uuid, text, uuid, uuid, bytea, bytea, bytea, bytea),
    mdm_activation_lock_server_attempt_retry(uuid, uuid, uuid, text),
    mdm_activation_lock_server_attempt_settle(uuid, text),
    mdm_activation_lock_server_code_open(uuid)
TO brewmdm_app;

-- #259: reusable enrolment tokens.
-- Reusable enrolment tokens (#259): one pre-authorisation admits up to
-- maximum_uses device keys. A one-use authorisation keeps every existing rule.
-- 10000 uses and 31536000 seconds are the pinned device-authentication limits
-- (maximumReusableEnrollmentTokenUses, reusableEnrollmentTokenLifetimeSeconds).
ALTER TABLE preauthorized_enrollment_authorizations
    DROP CONSTRAINT preauthorized_enrollment_authorizations_maximum_uses_check,
    ADD CONSTRAINT preauthorized_enrollment_authorizations_maximum_uses_check
        CHECK (maximum_uses BETWEEN 1 AND 10000),
    DROP CONSTRAINT preauthorized_enrollment_authorizations_check1,
    ADD CONSTRAINT preauthorized_enrollment_authorizations_lifetime_check CHECK (
        expires_at > created_at
        AND expires_at <= created_at + CASE WHEN maximum_uses = 1
            THEN interval '86400 seconds' ELSE interval '31536000 seconds' END
    ),
    DROP CONSTRAINT preauthorized_enrollment_authorizations_check7,
    ADD CONSTRAINT preauthorized_enrollment_authorizations_reusable_check CHECK (
        (maximum_uses = 1 AND (
            (state = 'active' AND use_count = 0 AND reserved_at IS NULL AND consumed_at IS NULL
                AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
            OR (state = 'reserved' AND use_count = 0 AND reserved_at IS NOT NULL AND consumed_at IS NULL
                AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
            OR (state = 'consumed' AND use_count = 1 AND reserved_at IS NOT NULL AND consumed_at IS NOT NULL
                AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
            OR (state = 'revoked' AND use_count = 0 AND consumed_at IS NULL
                AND revoked_at IS NOT NULL AND revoked_by_user_id IS NOT NULL AND expired_at IS NULL)
            OR (state = 'expired' AND use_count = 0 AND consumed_at IS NULL
                AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NOT NULL)
        ))
        -- A reusable token is group-placed, never bound to one key and never
        -- reserved as a whole: each use carries its own key. It stays active
        -- while uses remain; consumed means every use is spent. Revocation and
        -- expiry may follow some spent uses.
        OR (maximum_uses > 1 AND target_group_id IS NOT NULL
            AND bound_device_key_fingerprint IS NULL AND bound_at IS NULL AND reserved_at IS NULL AND (
            (state = 'active' AND use_count < maximum_uses AND consumed_at IS NULL
                AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
            OR (state = 'consumed' AND use_count = maximum_uses AND consumed_at IS NOT NULL
                AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
            OR (state = 'revoked' AND use_count < maximum_uses AND consumed_at IS NULL
                AND revoked_at IS NOT NULL AND revoked_by_user_id IS NOT NULL AND expired_at IS NULL)
            OR (state = 'expired' AND use_count < maximum_uses AND consumed_at IS NULL
                AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NOT NULL)
        ))
    );

-- A reusable token has many uses and no prepare outcome. Each use records the
-- device key it is bound to; one key holds at most one live use of a token.
ALTER TABLE preauthorized_enrollment_authorization_uses
    DROP CONSTRAINT preauthorized_enrollment_authorization_use_authorization_id_key,
    DROP CONSTRAINT preauthorized_enrollment_authorization_us_authorization_id_fkey,
    ADD CONSTRAINT preauthorized_enrollment_authorization_us_authorization_id_fkey
        FOREIGN KEY (authorization_id) REFERENCES preauthorized_enrollment_authorizations (id) ON DELETE RESTRICT,
    ADD COLUMN key_fingerprint bytea
        CHECK (key_fingerprint IS NULL OR octet_length(key_fingerprint) = 32);

UPDATE preauthorized_enrollment_authorization_uses AS use_record
SET key_fingerprint = claim.key_fingerprint
FROM device_enrollment_claims AS claim
WHERE claim.id = use_record.claim_id
  AND use_record.key_fingerprint IS NULL
  AND octet_length(claim.key_fingerprint) = 32;

CREATE INDEX preauthorized_enrollment_authorization_uses_authorization_idx
    ON preauthorized_enrollment_authorization_uses (authorization_id);
CREATE UNIQUE INDEX preauthorized_enrollment_authorization_uses_live_key_idx
    ON preauthorized_enrollment_authorization_uses (authorization_id, key_fingerprint)
    WHERE state IN ('reserved', 'proof-verified', 'consumed');

-- A refused presentation of a reusable token records its distinct reason
-- (revoked, expired, exhausted) before any use exists, so those three events
-- may carry no use. Every other event keeps its existing use rule.
ALTER TABLE preauthorized_enrollment_prepare_audit_events
    DROP CONSTRAINT preauthorized_enrollment_prepare_audit_ev_authorization_id_fkey,
    ADD CONSTRAINT preauthorized_enrollment_prepare_audit_ev_authorization_id_fkey
        FOREIGN KEY (authorization_id) REFERENCES preauthorized_enrollment_authorizations (id) ON DELETE RESTRICT,
    DROP CONSTRAINT preauthorized_enrollment_prepare_audit_events_check,
    ADD CONSTRAINT preauthorized_enrollment_prepare_audit_events_check CHECK (
        (event_type IN ('binding-committed', 'terminal-without-binding') AND authorization_use_id IS NULL)
        OR event_type IN ('revoked', 'expired', 'exhausted')
        OR (event_type NOT IN ('binding-committed', 'terminal-without-binding', 'revoked', 'expired', 'exhausted')
            AND authorization_use_id IS NOT NULL)
    );

-- #302: audited group version locks.
-- One append-only row per change to a group's lock. The row with the highest
-- revision is the group's current lock; a NULL manifest is a withdrawal. The
-- revision is the compare-and-set token the console sends back. Deleting a
-- group removes its lock rows (its audit events stay).
CREATE TABLE public.version_lock_group_locks (
    id uuid PRIMARY KEY,
    group_id uuid NOT NULL REFERENCES public.device_groups (id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision > 0),
    manifest_digest bytea REFERENCES public.version_lock_manifests (manifest_digest),
    group_revision bigint NOT NULL CHECK (group_revision >= 0),
    actor_user_id uuid NOT NULL REFERENCES public.users (id),
    actor_session_id uuid,
    agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    created_at timestamptz NOT NULL,
    UNIQUE (group_id, revision),
    CHECK (num_nonnulls(actor_session_id, agent_use_id) = 1)
);
REVOKE ALL ON public.version_lock_group_locks FROM PUBLIC;
GRANT SELECT, INSERT ON public.version_lock_group_locks TO brewmdm_app;


ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_version_lock_group_lock_check CHECK (
    event_type NOT IN ('version-lock.group-lock.set', 'version-lock.group-lock.withdrawn') OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'groupId' = subject_id::text
        AND (data->>'groupLockId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND jsonb_typeof(data->'groupLockRevision') = 'number' AND data->'groupLockRevision' >= '1'::jsonb
        AND jsonb_typeof(data->'groupRevision') = 'number' AND data->'groupRevision' >= '0'::jsonb
        AND (data->>'manifestDigest') ~ '^[0-9a-f]{64}$'
        AND (NOT (data ? 'previousManifestDigest') OR (event_type = 'version-lock.group-lock.set' AND (data->>'previousManifestDigest') ~ '^[0-9a-f]{64}$'))
        AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
        AND COALESCE(data->>'sessionId', data->>'agentCredentialId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data - ARRAY['schemaVersion','groupId','groupLockId','groupLockRevision','groupRevision','manifestDigest','previousManifestDigest','sessionId','agentCredentialId'] = '{}'::jsonb
    ) IS TRUE
) NOT VALID;

-- #2948: the built-in service CA.
-- One row per issuing CA. pending: key sealed, CSR shown, waiting for the
-- Owner's signed certificate. active: signs device certificates (at most one).
-- retired: replaced, signs nothing new, still publishes its CRL and
-- certificate for the certificates it signed.
CREATE TABLE mdm_service_ca_issuers (
    id uuid PRIMARY KEY,
    state text NOT NULL CHECK (state IN ('pending','active','retired')),
    key_dek_generation bigint NOT NULL CHECK (key_dek_generation = 1),
    key_aad_version integer NOT NULL CHECK (key_aad_version = 1),
    key_nonce bytea NOT NULL CHECK (octet_length(key_nonce) = 12),
    key_ciphertext bytea NOT NULL CHECK (octet_length(key_ciphertext) > 0),
    key_tag bytea NOT NULL CHECK (octet_length(key_tag) = 16),
    public_key_der bytea NOT NULL CHECK (octet_length(public_key_der) > 0),
    csr_der bytea NOT NULL CHECK (octet_length(csr_der) > 0),
    issuer_der bytea,
    root_der bytea,
    requested_by_user_id uuid NOT NULL,
    requested_at timestamptz NOT NULL,
    activated_by_user_id uuid,
    activated_at timestamptz,
    retired_at timestamptz,
    CHECK ((state = 'pending') = (issuer_der IS NULL)),
    CHECK ((issuer_der IS NULL) = (root_der IS NULL)),
    CHECK ((issuer_der IS NULL) = (activated_at IS NULL)),
    CHECK ((activated_at IS NULL) = (activated_by_user_id IS NULL)),
    CHECK ((state = 'retired') = (retired_at IS NOT NULL))
);
CREATE UNIQUE INDEX mdm_service_ca_issuers_one_pending ON mdm_service_ca_issuers (state) WHERE state = 'pending';
CREATE UNIQUE INDEX mdm_service_ca_issuers_one_active ON mdm_service_ca_issuers (state) WHERE state = 'active';
REVOKE ALL ON mdm_service_ca_issuers FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_service_ca_issuers TO brewmdm_app;
GRANT UPDATE (state, issuer_der, root_der, activated_by_user_id, activated_at, retired_at) ON mdm_service_ca_issuers TO brewmdm_app;

-- #2948: the application role cannot delete an issuer. A pending request is
-- replaced by discarding it through this definer function; an active or retired
-- issuer keeps its key and the certificates and CRLs it signed.
CREATE FUNCTION discard_pending_mdm_service_ca_issuer() RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH discarded AS (
        DELETE FROM public.mdm_service_ca_issuers WHERE state = 'pending' RETURNING 1
    )
    SELECT count(*)::integer FROM discarded;
$$;
REVOKE ALL ON FUNCTION discard_pending_mdm_service_ca_issuer() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION discard_pending_mdm_service_ca_issuer() TO brewmdm_app;

-- #2948: an issuer moves pending to active to retired and never back. The
-- check constraints alone would let a retired issuer be set active again.
CREATE FUNCTION mdm_service_ca_issuers_forward_state() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.state IS DISTINCT FROM OLD.state
    AND NOT ((OLD.state = 'pending' AND NEW.state = 'active') OR (OLD.state = 'active' AND NEW.state = 'retired')) THEN
  RAISE EXCEPTION 'service CA issuer state moves only forward' USING ERRCODE = 'check_violation';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mdm_service_ca_issuers_forward_state() FROM PUBLIC;
CREATE TRIGGER mdm_service_ca_issuers_forward_state BEFORE UPDATE OF state ON mdm_service_ca_issuers
FOR EACH ROW EXECUTE FUNCTION mdm_service_ca_issuers_forward_state();

-- The current CRL of each active or retired issuing CA. The number grows with
-- every list; a concurrent refresh keeps the highest (ON CONFLICT ... WHERE).
CREATE TABLE mdm_service_ca_crls (
    issuer_id uuid PRIMARY KEY REFERENCES mdm_service_ca_issuers(id),
    number bigint NOT NULL CHECK (number > 0),
    this_update timestamptz NOT NULL,
    next_update timestamptz NOT NULL CHECK (next_update > this_update),
    der bytea NOT NULL CHECK (octet_length(der) > 0)
);
REVOKE ALL ON mdm_service_ca_crls FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_service_ca_crls TO brewmdm_app;
GRANT UPDATE (number, this_update, next_update, der) ON mdm_service_ca_crls TO brewmdm_app;

-- One row per certificate the built-in CA signed, so a removed enrolment's
-- certificates can be revoked and each CRL rebuilt from the database alone.
-- serial is the big-endian positive serial number (at most 20 octets).
CREATE TABLE mdm_service_ca_issued_certificates (
    serial bytea PRIMARY KEY CHECK (octet_length(serial) BETWEEN 1 AND 20),
    issuer_id uuid NOT NULL REFERENCES mdm_service_ca_issuers(id),
    enrolment_id uuid NOT NULL,            -- device or Mac user-channel enrolment
    configuration_id uuid NOT NULL,
    revision integer NOT NULL,
    generation integer NOT NULL,
    protocol text NOT NULL CHECK (protocol IN ('scep','acme')),
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL CHECK (not_after > not_before),
    issued_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revocation_reason integer CHECK (revocation_reason IN (0,1,4,5)),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL))
);
CREATE INDEX mdm_service_ca_issued_unrevoked_by_enrolment ON mdm_service_ca_issued_certificates (enrolment_id) WHERE revoked_at IS NULL;
CREATE INDEX mdm_service_ca_issued_revoked_by_issuer ON mdm_service_ca_issued_certificates (issuer_id, revoked_at) WHERE revoked_at IS NOT NULL;
REVOKE ALL ON mdm_service_ca_issued_certificates FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_service_ca_issued_certificates TO brewmdm_app;
GRANT UPDATE (revoked_at, revocation_reason) ON mdm_service_ca_issued_certificates TO brewmdm_app;

-- Slice 2: one-time issuance token per delivered generation (the built-in SCEP
-- challenge). Only its hash is stored; it is consumed in the same transaction
-- that records the issued certificate.
CREATE TABLE mdm_service_ca_issuance_tokens (
    token_sha256 bytea PRIMARY KEY CHECK (octet_length(token_sha256) = 32),
    enrolment_id uuid NOT NULL,
    configuration_id uuid NOT NULL,
    revision integer NOT NULL,
    generation integer NOT NULL,
    protocol text NOT NULL CHECK (protocol IN ('scep','acme')),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    UNIQUE (enrolment_id, configuration_id, generation)
);
REVOKE ALL ON mdm_service_ca_issuance_tokens FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_service_ca_issuance_tokens TO brewmdm_app;
GRANT UPDATE (consumed_at) ON mdm_service_ca_issuance_tokens TO brewmdm_app;


ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_service_ca_check CHECK (
    CASE WHEN event_type NOT IN ('mdm.service-ca.issuing-requested', 'mdm.service-ca.issuing-activated') THEN true ELSE (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'issuerId' = subject_id::text
        AND data - ARRAY['schemaVersion','issuerId'] = '{}'::jsonb
    ) IS TRUE END
) NOT VALID;

-- #367: Apple Business unassignment.
-- UNASSIGN_DEVICES names the service the devices leave, so it carries a server.
ALTER TABLE apple_business_activities DROP CONSTRAINT apple_business_activities_activity_type_check;
ALTER TABLE apple_business_activities ADD CONSTRAINT apple_business_activities_activity_type_check
    CHECK (activity_type IN ('ASSIGN_DEVICES', 'UNASSIGN_DEVICES', 'ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE', 'UPDATE_MDM_MIGRATION_DEADLINE', 'CANCEL_MDM_MIGRATION'));
ALTER TABLE apple_business_activities DROP CONSTRAINT apple_business_activities_check;
ALTER TABLE apple_business_activities ADD CONSTRAINT apple_business_activities_server_check
    CHECK ((activity_type IN ('ASSIGN_DEVICES', 'UNASSIGN_DEVICES', 'ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE')) = (mdm_server_id IS NOT NULL));

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_apple_business_activity_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_apple_business_activity_check CHECK (
    event_type NOT IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data -> 'activityType') = 'string'
        AND data ->> 'activityType' IN ('ASSIGN_DEVICES', 'UNASSIGN_DEVICES', 'ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE', 'UPDATE_MDM_MIGRATION_DEADLINE', 'CANCEL_MDM_MIGRATION')
        AND CASE event_type
            WHEN 'mdm.apple-business.activity-requested' THEN
                data ?& ARRAY['schemaVersion', 'activityType', 'deviceCount', 'migrationDeadline']
                AND data - ARRAY['schemaVersion', 'activityType', 'deviceCount', 'migrationDeadline'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'deviceCount') = 'number'
                AND data ->> 'deviceCount' ~ '^[1-9][0-9]{0,8}$'
                AND CASE WHEN data ->> 'activityType' IN ('ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE', 'UPDATE_MDM_MIGRATION_DEADLINE')
                    THEN jsonb_typeof(data -> 'migrationDeadline') = 'string' AND data ->> 'migrationDeadline' ~ 'Z$'
                    ELSE jsonb_typeof(data -> 'migrationDeadline') = 'null' END
            WHEN 'mdm.apple-business.activity-resolved' THEN
                data ?& ARRAY['schemaVersion', 'activityType', 'outcome', 'cause']
                AND data - ARRAY['schemaVersion', 'activityType', 'outcome', 'cause'] = '{}'::jsonb
                AND data ->> 'outcome' IN ('submitted', 'refused', 'unknown')
                AND CASE WHEN data ->> 'outcome' = 'submitted'
                    THEN jsonb_typeof(data -> 'cause') = 'null'
                    ELSE jsonb_typeof(data -> 'cause') = 'string'
                        AND data ->> 'cause' IN ('rejected', 'conflict', 'unauthorized', 'forbidden', 'not-found', 'rate-limited', 'credential', 'not-sent', 'upstream', 'invalid-response', 'cancelled') END
            ELSE false
        END
    ) IS TRUE
) NOT VALID;

-- #2884: ending a first-enrolment hold early.
CREATE TABLE mdm_device_channel_hold_end_receipts (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    target_issuance_id uuid NOT NULL REFERENCES mdm_profile_issuance_receipts(id),
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id),
    ended_at timestamptz NOT NULL CHECK (isfinite(ended_at)),
    identity_count integer NOT NULL CHECK (identity_count BETWEEN 1 AND 1024)
);
REVOKE ALL ON mdm_device_channel_hold_end_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_device_channel_hold_end_receipts TO brewmdm_app;


ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_first_hold_ended_check CHECK (
    event_type <> 'mdm.enrolment.first-hold-ended' OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND data ?& ARRAY['schemaVersion', 'targetIssuanceId', 'identityCount', 'endedAt']
        AND data - ARRAY['schemaVersion', 'targetIssuanceId', 'identityCount', 'endedAt'] = '{}'::jsonb
        AND jsonb_typeof(data -> 'targetIssuanceId') = 'string'
        AND data ->> 'targetIssuanceId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data ->> 'targetIssuanceId' <> '00000000-0000-0000-0000-000000000000'
        AND jsonb_typeof(data -> 'identityCount') = 'number'
        AND data ->> 'identityCount' ~ '^[1-9][0-9]{0,3}$'
        AND jsonb_typeof(data -> 'endedAt') = 'string'
        AND data ->> 'endedAt' ~ 'Z$'
    ) IS TRUE
) NOT VALID;

-- #2927: device-group scoped role assignments.
-- The scope of a person's role assignment.
CREATE TABLE user_device_group_scopes (
    user_id uuid PRIMARY KEY REFERENCES users (id),
    set_by_user_id uuid NOT NULL REFERENCES users (id),
    set_at timestamptz NOT NULL CHECK (isfinite(set_at)),
    CHECK (set_by_user_id <> user_id)
);

CREATE TABLE user_device_group_scope_groups (
    user_id uuid NOT NULL REFERENCES user_device_group_scopes (user_id) ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES device_groups (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

CREATE INDEX user_device_group_scope_groups_group_idx
    ON user_device_group_scope_groups (group_id, user_id);

REVOKE ALL ON user_device_group_scopes, user_device_group_scope_groups FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (set_by_user_id, set_at), DELETE ON user_device_group_scopes TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON user_device_group_scope_groups TO brewmdm_app;

-- The one rule, held once. LANGUAGE sql without SET clauses so the
-- planner can inline them into list queries. A NULL user (no person behind the
-- call) is unrestricted. Membership is the current published revision of each
-- scope group: agent endpoints, agentless enrolments, and an enrolment whose
-- verified or high correlation names an endpoint in scope.
CREATE FUNCTION device_scope_restricts(p_user uuid) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT EXISTS (
        SELECT 1
        FROM user_device_group_scopes AS scope
        JOIN users AS person ON person.id = scope.user_id
        WHERE scope.user_id = p_user AND person.role IS DISTINCT FROM 'owner')
$$;

CREATE FUNCTION device_scope_admits_endpoint(p_user uuid, p_endpoint uuid) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT NOT device_scope_restricts(p_user) OR EXISTS (
        SELECT 1
        FROM user_device_group_scope_groups AS scoped
        JOIN device_groups AS scope_group ON scope_group.id = scoped.group_id
        JOIN device_group_memberships AS member
          ON member.group_id = scope_group.id AND member.revision = scope_group.current_revision
        WHERE scoped.user_id = p_user AND member.endpoint_id = p_endpoint)
$$;

CREATE FUNCTION device_scope_admits_enrolment(p_user uuid, p_enrolment uuid) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT NOT device_scope_restricts(p_user) OR EXISTS (
        SELECT 1
        FROM user_device_group_scope_groups AS scoped
        JOIN device_groups AS scope_group ON scope_group.id = scoped.group_id
        JOIN device_group_enrolment_memberships AS member
          ON member.group_id = scope_group.id AND member.revision = scope_group.current_revision
        WHERE scoped.user_id = p_user AND member.enrolment_id = p_enrolment
    ) OR EXISTS (
        SELECT 1
        FROM mdm_enrolments AS enrolment
        JOIN mdm_agent_device_correlations AS correlation
          ON correlation.device_channel_id = enrolment.device_channel_id
         AND correlation.status IN ('verified', 'high')
        JOIN user_device_group_scope_groups AS scoped ON scoped.user_id = p_user
        JOIN device_groups AS scope_group ON scope_group.id = scoped.group_id
        JOIN device_group_memberships AS member
          ON member.group_id = scope_group.id AND member.revision = scope_group.current_revision
         AND member.endpoint_id = correlation.agent_device_id
        WHERE enrolment.id = p_enrolment)
$$;

REVOKE ALL ON FUNCTION device_scope_restricts(uuid), device_scope_admits_endpoint(uuid, uuid),
    device_scope_admits_enrolment(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION device_scope_restricts(uuid), device_scope_admits_endpoint(uuid, uuid),
    device_scope_admits_enrolment(uuid, uuid) TO brewmdm_app;

-- The audit fact (internal/audit/device_scope.go). Actor is the admin,
-- subject the person; data names group ids (sorted, distinct) or null for
-- fleet-wide. Never group names.
ALTER TABLE audit_events ADD CONSTRAINT audit_events_device_scope_check CHECK (
    event_type <> 'access.user.device-scope.changed' OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND subject_id <> actor_user_id
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion', 'deviceGroupIds']
        AND data - ARRAY['schemaVersion', 'deviceGroupIds'] = '{}'::jsonb
        AND data -> 'schemaVersion' = '1'::jsonb
        AND (jsonb_typeof(data -> 'deviceGroupIds') = 'null' OR (
            jsonb_typeof(data -> 'deviceGroupIds') = 'array'
            AND jsonb_array_length(data -> 'deviceGroupIds') > 0
            AND NOT jsonb_path_exists(data -> 'deviceGroupIds',
                '$[*] ? (@.type() != "string" || !(@ like_regex "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))')
        ))
    ) IS TRUE
) NOT VALID;

-- #1710: one delivery route per signed package title.
ALTER TABLE mdm_package_catalogue_items ADD COLUMN delivery_route text NOT NULL DEFAULT 'command'
    CHECK (delivery_route IN ('command', 'declaration', 'patcher'));
GRANT UPDATE (delivery_route) ON mdm_package_catalogue_items TO brewmdm_app;

-- The route fact. Modelled on audit_events_mdm_package_catalogue_retirement_check
-- (fragment 000000001666): browser session or agent credential plus agent use,
-- the item as subject, and both routes from the closed set, different.
-- Do not restate the catalogue audit marker: internal/schema
-- mdm_package_catalogue_migration_test.go allows it only in migrations
-- original, 162, 163 and 243.
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_delivery_route_check CHECK (
    event_type <> 'mdm.package-catalogue.delivery-route-changed' OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'itemId' = subject_id::text
        AND data - ARRAY['schemaVersion','itemId','deliveryRoute','previousDeliveryRoute','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
        AND data->>'deliveryRoute' IN ('command', 'declaration', 'patcher')
        AND data->>'previousDeliveryRoute' IN ('command', 'declaration', 'patcher')
        AND data->>'deliveryRoute' <> data->>'previousDeliveryRoute'
        AND CASE WHEN data ? 'sessionId' THEN
                (data->>'sessionId') = ((data->>'sessionId')::uuid)::text
                AND (data->>'sessionId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND NOT (data ?| ARRAY['agentCredentialId','agentUseId'])
            ELSE
                (data->>'agentCredentialId') = ((data->>'agentCredentialId')::uuid)::text
                AND (data->>'agentCredentialId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (data->>'agentUseId') = ((data->>'agentUseId')::uuid)::text
                AND (data->>'agentUseId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            END
    ) IS TRUE
) NOT VALID;

-- #3418: holds for agent-route package deliveries that wait for the step before them.
CREATE TABLE mdm_agent_package_holds (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    step text NOT NULL CHECK (step IN ('homebrew', 'agent')),
    manifest_url text NOT NULL UNIQUE CHECK (manifest_url LIKE 'https://%'),
    package_url text NOT NULL CHECK (package_url LIKE 'https://%'),
    package_sha256 bytea NOT NULL CHECK (octet_length(package_sha256) = 32),
    package_size bigint NOT NULL CHECK (package_size > 0),
    chunk_size integer CHECK (chunk_size > 0),
    chunk_sha256s jsonb NOT NULL CHECK (jsonb_typeof(chunk_sha256s) = 'array'),
    bundle_identifier text NOT NULL CHECK (length(bundle_identifier) BETWEEN 1 AND 255),
    expected_version text NOT NULL CHECK (length(expected_version) BETWEEN 1 AND 255),
    agent_use_id uuid REFERENCES api_token_audit_events(id),
    requested_at timestamptz NOT NULL CHECK (isfinite(requested_at)),
    ended_at timestamptz CHECK (ended_at IS NULL OR isfinite(ended_at)),
    outcome text CHECK (outcome IN ('released', 'superseded', 'expired')),
    CHECK ((ended_at IS NULL) = (outcome IS NULL)),
    CHECK ((chunk_size IS NULL) = (chunk_sha256s = '[]'::jsonb))
);

-- At most one live hold per Mac and step; a new request supersedes the old.
CREATE UNIQUE INDEX mdm_agent_package_holds_live
    ON mdm_agent_package_holds (enrolment_id, step) WHERE ended_at IS NULL;

-- The maintenance sweep pages live holds by (requested_at, id).
CREATE INDEX mdm_agent_package_holds_sweep
    ON mdm_agent_package_holds (requested_at, id) WHERE ended_at IS NULL;

REVOKE ALL ON mdm_agent_package_holds FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_agent_package_holds TO brewmdm_app;
GRANT UPDATE (ended_at, outcome) ON mdm_agent_package_holds TO brewmdm_app;

-- The umbrella audit predicates admit the new event types; each type's shape is
-- closed by its own check above. Every wrap keeps the prior predicates unchanged.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (
CASE WHEN event_type IN ('version-lock.group-lock.set', 'version-lock.group-lock.withdrawn', 'mdm.service-ca.issuing-requested', 'mdm.service-ca.issuing-activated', 'mdm.enrolment.first-hold-ended', 'access.user.device-scope.changed', 'mdm.package-catalogue.delivery-route-changed') THEN true ELSE (
CASE WHEN event_type IN ('managed-script.revision-created','managed-script.assignment-changed','managed-script.run-requested') THEN true ELSE (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (true)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                CASE
                    WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                    ELSE false
                END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                CASE event_type
                    WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                    WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                    WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                    WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                    WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                    WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                    WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                    WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                    WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                    WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                    WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                    WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                    ELSE false
                END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (event_type = ANY (ARRAY['foundation.started'::text, 'user.bootstrapped'::text, 'user.authenticated'::text, 'credential.disabled'::text, 'recovery.session.created'::text, 'recovery.address.registered'::text, 'recovery.address.changed'::text, 'recovery.token.issued'::text, 'recovery.token.consumed'::text, 'recovery.token.failed'::text, 'recovery.request.unknown'::text, 'development.authentication.used'::text, 'device.enrollment.approved'::text, 'device.enrollment.rejected'::text, 'device.enrollment.completed'::text, 'device.authentication.anomaly'::text, 'device.key.rotated'::text, 'device.authority.revoked'::text, 'device.retirement.completed'::text, 'device.update-ring.assigned'::text, 'device.stopped-reporting'::text, 'diagnostics.levels.changed'::text, 'homebrew-inventory-observation-accepted'::text, 'homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text, 'policy.activated'::text, 'retention.maintenance.completed'::text, 'retention.policy.changed'::text, 'invitation.created'::text, 'invitation.accepted'::text, 'operation.created'::text, 'operation.cancelled'::text, 'operation.schedule.created'::text, 'operation.schedule.cancelled'::text, 'operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text, 'export.materialized'::text, 'homebrew.mirror-assignment.published'::text, 'user.role.changed'::text, 'user.disabled'::text, 'user.reinstated'::text, 'user.removed'::text, 'export.downloaded'::text, 'sensitive.value.read'::text, 'onboarding.dismissed'::text, 'mdm.push.token-dead'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text, 'mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text, 'mdm.bootstrap-token.missing'::text, 'mdm.profile-removal.requested'::text, 'mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text, 'device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text, 'device.enrollment.preauthorization.revoke-refused'::text]))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text) OR (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])))) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_actor_subject_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_actor_subject_check CHECK (
CASE WHEN event_type IN ('version-lock.group-lock.set', 'version-lock.group-lock.withdrawn', 'mdm.service-ca.issuing-requested', 'mdm.service-ca.issuing-activated', 'mdm.enrolment.first-hold-ended', 'access.user.device-scope.changed', 'mdm.package-catalogue.delivery-route-changed') THEN true ELSE (
CASE WHEN event_type IN ('managed-script.revision-created','managed-script.assignment-changed','managed-script.run-requested') THEN true ELSE (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'sensitive.value.read' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND
                CASE
                    WHEN (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])) THEN ((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND ((subject_id)::text = (data ->> 'recordId'::text)))
                    ELSE (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                    CASE
                        WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                        ELSE false
                    END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                    CASE event_type
                        WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                        WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                        WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                        WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                        WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                        WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                        WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                        WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                        WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                        WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                        ELSE false
                    END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (((event_type = 'foundation.started'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'user.bootstrapped'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'user.authenticated'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL) AND (actor_user_id = subject_id)) OR ((event_type = 'credential.disabled'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'recovery.session.created'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['recovery.address.registered'::text, 'recovery.address.changed'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL) AND (actor_user_id = subject_id)) OR ((event_type = ANY (ARRAY['recovery.token.issued'::text, 'recovery.token.consumed'::text, 'recovery.token.failed'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'recovery.request.unknown'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'development.authentication.used'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.approved'::text, 'device.enrollment.rejected'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.completed'::text, 'device.authentication.anomaly'::text, 'device.key.rotated'::text, 'device.stopped-reporting'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'device.authority.revoked'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'device.retirement.completed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NULL)) OR ((event_type = 'device.update-ring.assigned'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'diagnostics.levels.changed'::text) AND (actor_user_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['homebrew-inventory-observation-accepted'::text, 'homebrew.containment-violation'::text, 'homebrew.containment-recorded'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'policy.activated'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'retention.maintenance.completed'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'retention.policy.changed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NULL)) OR ((event_type = 'invitation.created'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'invitation.accepted'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'operation.created'::text) AND (subject_id IS NOT NULL) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL)) OR ((actor_user_id IS NULL) AND (actor_device_id IS NOT NULL)))) OR ((event_type = 'operation.cancelled'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['operation.schedule.created'::text, 'operation.schedule.cancelled'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'export.materialized'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'homebrew.mirror-assignment.published'::text) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['user.role.changed'::text, 'user.disabled'::text, 'user.reinstated'::text, 'user.removed'::text, 'export.downloaded'::text, 'sensitive.value.read'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'onboarding.dismissed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id = actor_user_id)) OR ((event_type = ANY (ARRAY['mdm.push.token-dead'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text])) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text])) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'mdm.profile-removal.requested'::text) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'mdm.bootstrap-token.missing'::text) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.revoke-refused'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NULL)))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text))
                END) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_check CHECK (
CASE WHEN event_type IN ('version-lock.group-lock.set', 'version-lock.group-lock.withdrawn', 'mdm.service-ca.issuing-requested', 'mdm.service-ca.issuing-activated', 'mdm.enrolment.first-hold-ended', 'access.user.device-scope.changed', 'mdm.package-catalogue.delivery-route-changed') THEN true ELSE (
CASE WHEN event_type IN ('managed-script.revision-created','managed-script.assignment-changed','managed-script.run-requested') THEN true ELSE (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (data = '{}'::jsonb)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'sensitive.value.read' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND
                CASE
                    WHEN (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])) THEN ((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['sessionId'::text, 'recordId'::text, 'reason'::text]) AND ((data - ARRAY['sessionId'::text, 'recordId'::text, 'reason'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'sessionId'::text)) = 'string'::text) AND (jsonb_typeof((data -> 'recordId'::text)) = 'string'::text) AND ((data ->> 'sessionId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text) AND ((data ->> 'recordId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['accepted'::text, 'invalid-request'::text, 'upload-invalid'::text, 'stale'::text, 'pending'::text, 'server-change'::text, 'acknowledgment-required'::text, 'custody-unavailable'::text, 'provider-unavailable'::text, 'rate-limited'::text])))
                    ELSE (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                    CASE
                        WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                        ELSE false
                    END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                    CASE event_type
                        WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                        WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                        WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                        WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                        WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                        WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                        WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                        WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                        WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                        WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                        ELSE false
                    END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (((event_type <> ALL (ARRAY['mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text, 'device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text, 'device.enrollment.preauthorization.revoke-refused'::text])) AND (((data = '{}'::jsonb) AND (event_type <> ALL (ARRAY['development.authentication.used'::text, 'device.authentication.anomaly'::text, 'device.retirement.completed'::text, 'device.update-ring.assigned'::text, 'diagnostics.levels.changed'::text, 'homebrew-inventory-observation-accepted'::text, 'homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text, 'retention.maintenance.completed'::text, 'retention.policy.changed'::text, 'invitation.created'::text, 'invitation.accepted'::text, 'operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text, 'mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text, 'mdm.bootstrap-token.missing'::text, 'mdm.profile-removal.requested'::text]))) OR ((event_type = 'development.authentication.used'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'outcome'::text) AND ((data - 'outcome'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'outcome'::text)) = 'string'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['accepted'::text, 'refused'::text]))) OR ((event_type = 'device.authentication.anomaly'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'anomalyClass'::text, 'ceremony'::text, 'expected'::text, 'observed'::text, 'disposition'::text, 'deviceId'::text, 'keyId'::text, 'challengeId'::text, 'operationId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyClass'::text, 'ceremony'::text, 'expected'::text, 'observed'::text, 'disposition'::text, 'deviceId'::text, 'keyId'::text, 'challengeId'::text, 'operationId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'deviceId'::text)) = 'string'::text) AND ((((data ->> 'deviceId'::text))::uuid)::text = (data ->> 'deviceId'::text)) AND (((data ->> 'deviceId'::text))::uuid = subject_id) AND (jsonb_typeof((data -> 'keyId'::text)) = 'string'::text) AND ((((data ->> 'keyId'::text))::uuid)::text = (data ->> 'keyId'::text)) AND ((((data ->> 'anomalyClass'::text) = 'session-challenge-unbound'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-bound-to-device-key'::text) AND ((data ->> 'observed'::text) = 'challenge-not-bound-to-device-key'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-terminal'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-pending'::text) AND ((data ->> 'observed'::text) = 'challenge-terminal'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-expired'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-unexpired'::text) AND ((data ->> 'observed'::text) = 'challenge-expired'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-state-invalid'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-state-valid'::text) AND ((data ->> 'observed'::text) = 'challenge-state-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'proof-valid'::text) AND ((data ->> 'observed'::text) = 'proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-current-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'current-key-proof-valid'::text) AND ((data ->> 'observed'::text) = 'current-key-proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-proposed-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'proposed-key-proof-valid'::text) AND ((data ->> 'observed'::text) = 'proposed-key-proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-proofs-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'current-and-proposed-key-proofs-valid'::text) AND ((data ->> 'observed'::text) = 'current-and-proposed-key-proofs-invalid'::text))) AND ((data ->> 'disposition'::text) = ANY (ARRAY['refused'::text, 'tolerated'::text])) AND (((data ->> 'disposition'::text) <> 'tolerated'::text) OR ((data ->> 'anomalyClass'::text) = 'session-challenge-expired'::text)) AND ((((data ->> 'ceremony'::text) = 'device-session'::text) AND (jsonb_typeof((data -> 'challengeId'::text)) = 'string'::text) AND ((((data ->> 'challengeId'::text))::uuid)::text = (data ->> 'challengeId'::text)) AND ((data -> 'operationId'::text) = 'null'::jsonb)) OR (((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND ((data -> 'challengeId'::text) = 'null'::jsonb)))) OR ((event_type = 'device.retirement.completed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'retiredCount'::text) AND ((data - 'retiredCount'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'retiredCount'::text)) = 'number'::text) AND (((data ->> 'retiredCount'::text))::bigint > 0)) OR ((event_type = 'device.update-ring.assigned'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'ring'::text) AND ((data - 'ring'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'ring'::text)) = 'string'::text) AND ((data ->> 'ring'::text) = ANY (ARRAY['canary'::text, 'early'::text, 'broad'::text]))) OR ((event_type = 'diagnostics.levels.changed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['scope'::text, 'mutation'::text]) AND ((data - ARRAY['scope'::text, 'mutation'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'scope'::text)) = 'string'::text) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text])) AND ((((data ->> 'scope'::text) = 'fleet'::text) AND (subject_id IS NULL)) OR (((data ->> 'scope'::text) = ANY (ARRAY['device'::text, 'group'::text])) AND (subject_id IS NOT NULL)))) OR ((event_type = 'homebrew-inventory-observation-accepted'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'receiptId'::text, 'collectedAt'::text, 'acceptedAt'::text, 'projectionOutcome'::text]) AND ((data - ARRAY['schemaVersion'::text, 'receiptId'::text, 'collectedAt'::text, 'acceptedAt'::text, 'projectionOutcome'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'receiptId'::text)) = 'string'::text) AND (((data ->> 'receiptId'::text))::uuid IS NOT NULL) AND (jsonb_typeof((data -> 'collectedAt'::text)) = 'string'::text) AND (((data ->> 'collectedAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'acceptedAt'::text)) = 'string'::text) AND (((data ->> 'acceptedAt'::text))::timestamp with time zone = occurred_at) AND (jsonb_typeof((data -> 'projectionOutcome'::text)) = 'string'::text) AND ((data ->> 'projectionOutcome'::text) = ANY (ARRAY['baseline'::text, 'advanced-changed'::text, 'advanced-unchanged'::text, 'out-of-order'::text]))) OR ((event_type = ANY (ARRAY['homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['executionId'::text, 'outcome'::text]) AND ((data - ARRAY['executionId'::text, 'outcome'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'executionId'::text)) = 'string'::text) AND (((data ->> 'executionId'::text))::uuid IS NOT NULL) AND (jsonb_typeof((data -> 'outcome'::text)) = 'string'::text) AND (((event_type = 'homebrew.containment-violation'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['containment-breach'::text, 'containment-unknown'::text]))) OR ((event_type = 'homebrew.containment-recorded'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['policy-unavailable-or-corrupt'::text, 'target-denied'::text, 'prediction-unavailable-or-ambiguous'::text, 'predicted-member-denied'::text, 'pre-state-changed'::text, 'executed-contained'::text, 'executed-with-admitted-divergence'::text, 'execution-failed-contained'::text]))))) OR ((event_type = 'retention.maintenance.completed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'runId'::text, 'class'::text, 'cutoffAt'::text, 'affectedCount'::text, 'completedAt'::text]) AND ((data - ARRAY['schemaVersion'::text, 'runId'::text, 'class'::text, 'cutoffAt'::text, 'affectedCount'::text, 'completedAt'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'runId'::text)) = 'string'::text) AND ((((data ->> 'runId'::text))::uuid)::text = (data ->> 'runId'::text)) AND (jsonb_typeof((data -> 'class'::text)) = 'string'::text) AND ((data ->> 'class'::text) = ANY (ARRAY['raw-inventory-evidence'::text, 'normalized-inventory-history'::text, 'audit-events'::text, 'transient-auth-device-state'::text, 'ade-minimum-refusals'::text, 'command-output'::text, 'operation-delivery-attempts'::text, 'operations'::text])) AND (jsonb_typeof((data -> 'cutoffAt'::text)) = 'string'::text) AND ((data ->> 'cutoffAt'::text) ~ 'Z$'::text) AND (((data ->> 'cutoffAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'affectedCount'::text)) = 'number'::text) AND (((data ->> 'affectedCount'::text))::bigint >= 0) AND (jsonb_typeof((data -> 'completedAt'::text)) = 'string'::text) AND ((data ->> 'completedAt'::text) ~ 'Z$'::text) AND (((data ->> 'completedAt'::text))::timestamp with time zone = occurred_at) AND (((data ->> 'cutoffAt'::text))::timestamp with time zone <= ((data ->> 'completedAt'::text))::timestamp with time zone)) OR ((event_type = 'retention.policy.changed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'revision'::text) AND ((data - 'revision'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'revision'::text)) = 'number'::text) AND (((data ->> 'revision'::text))::numeric = trunc(((data ->> 'revision'::text))::numeric)) AND ((((data ->> 'revision'::text))::numeric >= (1)::numeric) AND (((data ->> 'revision'::text))::numeric <= '18446744073709551615'::numeric))) OR ((event_type = 'invitation.created'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'role'::text) AND ((data - 'role'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'role'::text)) = 'string'::text) AND ((data ->> 'role'::text) = ANY (ARRAY['owner'::text, 'admin'::text, 'operator'::text, 'auditor'::text]))) OR ((event_type = 'invitation.accepted'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['invitationId'::text, 'role'::text]) AND ((data - ARRAY['invitationId'::text, 'role'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'invitationId'::text)) = 'string'::text) AND ((((data ->> 'invitationId'::text))::uuid)::text = (data ->> 'invitationId'::text)) AND (jsonb_typeof((data -> 'role'::text)) = 'string'::text) AND ((data ->> 'role'::text) = ANY (ARRAY['owner'::text, 'admin'::text, 'operator'::text, 'auditor'::text]))) OR ((event_type = 'operation.schedule.materialized'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'operationId'::text) AND ((data - 'operationId'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text))) OR ((event_type = ANY (ARRAY['operation.schedule.failed'::text, 'operation.schedule.expired'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'reason'::text) AND ((data - 'reason'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND (((event_type = 'operation.schedule.failed'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['creator-authority-unavailable'::text, 'materialization-conflict'::text]))) OR ((event_type = 'operation.schedule.expired'::text) AND ((data ->> 'reason'::text) = 'window-expired'::text)))) OR ((event_type = 'operation.target.terminal'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['operationId'::text, 'targetState'::text, 'terminalDisposition'::text]) AND ((data - ARRAY['operationId'::text, 'targetState'::text, 'terminalDisposition'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND (jsonb_typeof((data -> 'targetState'::text)) = 'string'::text) AND ((data ->> 'targetState'::text) = ANY (ARRAY['cancelled'::text, 'expired'::text, 'succeeded'::text, 'failed'::text, 'target-authority-revoked'::text])) AND (jsonb_typeof((data -> 'terminalDisposition'::text)) = 'string'::text) AND ((data ->> 'terminalDisposition'::text) = ANY (ARRAY['attempts-exhausted'::text, 'authority-revoked'::text, 'authority-revoked-postcondition-unavailable'::text, 'cancelled'::text, 'expired'::text, 'failed'::text, 'lease-lost'::text, 'policy-changed'::text, 'policy-unavailable'::text, 'succeeded'::text]))) OR ((event_type = 'operation.target.dead-lettered'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['operationId'::text, 'deliveryAttemptId'::text, 'terminalDisposition'::text]) AND ((data - ARRAY['operationId'::text, 'deliveryAttemptId'::text, 'terminalDisposition'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND (jsonb_typeof((data -> 'deliveryAttemptId'::text)) = 'string'::text) AND ((((data ->> 'deliveryAttemptId'::text))::uuid)::text = (data ->> 'deliveryAttemptId'::text)) AND (jsonb_typeof((data -> 'terminalDisposition'::text)) = 'string'::text) AND ((data ->> 'terminalDisposition'::text) = 'attempts-exhausted'::text)) OR ((event_type = 'mdm.profile-removal.requested'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['payloadIdentifier'::text, 'commandUuid'::text]) AND ((data - ARRAY['payloadIdentifier'::text, 'commandUuid'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'payloadIdentifier'::text)) = 'string'::text) AND ((octet_length((data ->> 'payloadIdentifier'::text)) >= 1) AND (octet_length((data ->> 'payloadIdentifier'::text)) <= 1024)) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text))) OR ((event_type = 'mdm.enrolment.inactive'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'inactivityStartedAt'::text) AND ((data - 'inactivityStartedAt'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'inactivityStartedAt'::text)) = 'string'::text) AND ((data ->> 'inactivityStartedAt'::text) ~ 'Z$'::text) AND (((data ->> 'inactivityStartedAt'::text))::timestamp with time zone IS NOT NULL) AND (((data ->> 'inactivityStartedAt'::text))::timestamp with time zone <= occurred_at)) OR ((event_type = 'mdm.bootstrap-token.missing'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'missingSince'::text) AND ((data - 'missingSince'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'missingSince'::text)) = 'string'::text) AND ((data ->> 'missingSince'::text) ~ 'Z$'::text) AND (((data ->> 'missingSince'::text))::timestamp with time zone IS NOT NULL) AND (((data ->> 'missingSince'::text))::timestamp with time zone <= occurred_at)) OR ((event_type = 'mdm.push.routing-failure'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['topic'::text, 'tokenUpdateTally'::text]) AND ((data - ARRAY['topic'::text, 'tokenUpdateTally'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'topic'::text)) = 'string'::text) AND ((data ->> 'topic'::text) <> ''::text) AND (jsonb_typeof((data -> 'tokenUpdateTally'::text)) = 'number'::text) AND (((data ->> 'tokenUpdateTally'::text))::bigint >= 1)) OR ((event_type = ANY (ARRAY['mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['expiresAt'::text, 'cause'::text]) AND ((data - ARRAY['expiresAt'::text, 'cause'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'expiresAt'::text)) = 'string'::text) AND ((data ->> 'expiresAt'::text) ~ 'Z$'::text) AND (((data ->> 'expiresAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'cause'::text)) = 'string'::text) AND (((event_type = 'mdm.push-certificate.expiring'::text) AND ((data ->> 'cause'::text) = 'renewal-window'::text)) OR ((event_type = 'mdm.push-certificate.rejected'::text) AND ((data ->> 'cause'::text) = 'provider-rejected'::text)))))) OR ((event_type = 'mdm.declaration.saved'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'declarationId'::text, 'revisionId'::text, 'serverToken'::text]) AND ((data - ARRAY['schemaVersion'::text, 'declarationId'::text, 'revisionId'::text, 'serverToken'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'declarationId'::text)) = 'string'::text) AND ((((data ->> 'declarationId'::text))::uuid)::text = (data ->> 'declarationId'::text)) AND (((data ->> 'declarationId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'revisionId'::text)) = 'string'::text) AND ((((data ->> 'revisionId'::text))::uuid)::text = (data ->> 'revisionId'::text)) AND (((data ->> 'revisionId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'serverToken'::text)) = 'string'::text) AND ((data ->> 'serverToken'::text) ~ '^[0-9a-f]{64}$'::text)) IS TRUE)) OR ((event_type = ANY (ARRAY['mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text])) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'declarationId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'declarationId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'declarationId'::text)) = 'string'::text) AND ((((data ->> 'declarationId'::text))::uuid)::text = (data ->> 'declarationId'::text)) AND (((data ->> 'declarationId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid)) IS TRUE)) OR ((event_type = 'mdm.declarative.enablement-requested'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text, 'newlyEnabled'::text, 'irreversible'::text]) AND ((data - ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text, 'newlyEnabled'::text, 'irreversible'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text)) AND (((data ->> 'commandUuid'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'declarationsToken'::text)) = 'string'::text) AND ((data ->> 'declarationsToken'::text) ~ '^[0-9a-f]{64}$'::text) AND (jsonb_typeof((data -> 'newlyEnabled'::text)) = 'boolean'::text) AND ((data -> 'irreversible'::text) = 'true'::jsonb)) IS TRUE)) OR ((event_type = 'mdm.declarative.sync-requested'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text]) AND ((data - ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text)) AND (((data ->> 'commandUuid'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'declarationsToken'::text)) = 'string'::text) AND ((data ->> 'declarationsToken'::text) ~ '^[0-9a-f]{64}$'::text)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.minted'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'batchId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'batchId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'batchId'::text)) = 'string'::text) AND ((((data ->> 'batchId'::text))::uuid)::text = (data ->> 'batchId'::text)) AND (((data ->> 'batchId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.listed'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'resultCount'::text]) AND ((data - ARRAY['schemaVersion'::text, 'resultCount'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'resultCount'::text)) = 'number'::text) AND (((data ->> 'resultCount'::text))::numeric = trunc(((data ->> 'resultCount'::text))::numeric)) AND ((((data ->> 'resultCount'::text))::numeric >= (0)::numeric) AND (((data ->> 'resultCount'::text))::numeric <= (500)::numeric))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.revoked'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'priorState'::text]) AND ((data - ARRAY['schemaVersion'::text, 'priorState'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'priorState'::text)) = 'string'::text) AND ((data ->> 'priorState'::text) = ANY (ARRAY['active'::text, 'reserved'::text]))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.mint-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['authority-refused'::text, 'target-group-not-found'::text, 'target-group-unavailable'::text, 'expiry-refused'::text]))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.list-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((data -> 'reason'::text) = '"authority-refused"'::jsonb)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.revoke-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['authority-refused'::text, 'authorization-not-found'::text, 'terminal-state'::text]))) IS TRUE)))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text))
                END) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) END
) END
) NOT VALID;

-- #1710 backfill. An existing item whose only live offers are System View offers,
-- with no live standing assignment and no live companion offer, moves to the
-- declaration route so it keeps serving. Every other item stays on the command
-- route. An item that already mixes a live System View offer with command work
-- stays on command; its route cannot change until those are withdrawn.
UPDATE mdm_package_catalogue_items i SET delivery_route = 'declaration'
WHERE EXISTS (
        SELECT 1 FROM mdm_self_service_offers o
        JOIN mdm_declarations d ON d.identifier = 'app.brewmdm.optional-package.' || o.id::text
        JOIN mdm_declaration_assignments a ON a.declaration_id = d.id
        WHERE o.item_id = i.id AND o.withdrawn_at IS NULL)
  AND NOT EXISTS (SELECT 1 FROM mdm_package_catalogue_assignments a WHERE a.item_id = i.id AND a.withdrawn_at IS NULL)
  AND NOT EXISTS (
        SELECT 1 FROM mdm_self_service_offers o
        WHERE o.item_id = i.id AND o.withdrawn_at IS NULL
          AND NOT EXISTS (
              SELECT 1 FROM mdm_declarations d
              JOIN mdm_declaration_assignments a ON a.declaration_id = d.id
              WHERE d.identifier = 'app.brewmdm.optional-package.' || o.id::text));

-- #3427 AC2: group-scoped risk acceptance matches mdm-app findings. mdm-app
-- findings carry the MDM enrolment id, while device_group_memberships is keyed
-- by managed endpoint id. An enrolment is in a group when it is an agentless
-- member (device_group_enrolment_memberships) or is correlated (verified or
-- high) to an agent endpoint that is a member. The two id spaces are both uuids
-- and never collide, so the endpoint branch stays as it was. Signature,
-- volatility and grants are unchanged.
CREATE OR REPLACE FUNCTION public.advisory_risk_scope_matches(scope_kind text, scope_identity text, scope_group uuid,
    endpoint uuid, finding_kind text, finding_tap text, finding_token text, as_of timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
    SELECT (scope_kind IS NULL OR (scope_kind = finding_kind AND scope_identity =
        CASE WHEN finding_tap = '' THEN finding_token ELSE finding_tap || '/' || finding_token END))
        AND (scope_group IS NULL OR EXISTS (
            WITH revision AS (
                SELECT revision FROM public.device_group_revisions
                WHERE group_id = scope_group AND created_at <= as_of ORDER BY revision DESC LIMIT 1
            )
            SELECT 1 FROM public.device_group_memberships member, revision
            WHERE member.group_id = scope_group AND member.revision = revision.revision
              AND (member.endpoint_id = endpoint
                   OR (finding_kind = 'mdm-app' AND member.endpoint_id = (
                        SELECT c.agent_device_id FROM public.mdm_enrolments e
                        JOIN public.mdm_agent_device_correlations c ON c.device_channel_id = e.device_channel_id
                        WHERE e.id = endpoint AND c.status IN ('verified','high'))))
            UNION ALL
            SELECT 1 FROM public.device_group_enrolment_memberships member, revision
            WHERE finding_kind = 'mdm-app' AND member.group_id = scope_group
              AND member.revision = revision.revision AND member.enrolment_id = endpoint
        ));
$$;

-- #3426: keep append-only advisory history through group and enrolment deletion,
-- and validate the catalogue inventory citation check.
-- #1608: migration 248 re-added this check NOT VALID, so a fresh database kept it
-- unvalidated. Every row since 214 was written under it and earlier rows predate
-- the scheduler column, so validation passes.
ALTER TABLE mdm_package_catalogue_delivery_attempts VALIDATE CONSTRAINT mdm_catalogue_attempt_inventory_citation_check;

-- #2919: finding transitions are append-only history. An enrolment delete must
-- not remove them, so the cascading foreign key goes, with the index that only
-- served it. Reads filter on the generated column and never join the enrolment.
ALTER TABLE advisory_finding_transitions DROP CONSTRAINT advisory_finding_transitions_mdm_enrolment_fk;
DROP INDEX advisory_transition_mdm_enrolment_idx;

-- #2920: an acceptance is kept as the record behind its audit event. Without the
-- foreign key a deleted group no longer blocks on it, and the acceptance matches
-- nobody because advisory_risk_scope_matches finds no revision for the group.
ALTER TABLE advisory_risk_acceptances DROP CONSTRAINT advisory_risk_acceptances_group_id_fkey;

-- #3425 AC2: a console rebase of a stale-base approved draft inserts a fresh
-- proposal row on the current baseline and repoints the request, so a request
-- may have several proposals and the receipt action list admits 'rebase'.
ALTER TABLE catalogue_request_policy_proposals DROP CONSTRAINT catalogue_request_policy_proposals_request_id_key;
CREATE INDEX catalogue_request_policy_proposals_request_idx ON catalogue_request_policy_proposals (request_id);
ALTER TABLE catalogue_request_mutation_receipts DROP CONSTRAINT catalogue_request_mutation_receipts_action_check;
ALTER TABLE catalogue_request_mutation_receipts ADD CONSTRAINT catalogue_request_mutation_receipts_action_check
    CHECK (action IN ('create', 'approve', 'reject', 'withdraw', 'rebase'));

-- #3428: custom-attribute.value.changed names the session or agent credential.
-- Rows written from now on carry exactly one of sessionId and agentCredentialId;
-- NOT VALID again, so rows written before this step (which carry neither) stay.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_admin_attribute_value_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_admin_attribute_value_check CHECK (
    event_type <> 'custom-attribute.value.changed' OR (
        actor_user_id IS NOT NULL
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['definitionId', 'subjectKind', 'operation']
        AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
        AND data - ARRAY['definitionId', 'subjectKind', 'operation', 'sessionId', 'agentCredentialId'] = '{}'::jsonb
        AND data ->> 'definitionId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND COALESCE(data ->> 'sessionId', data ->> 'agentCredentialId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data ->> 'subjectKind' IN ('endpoint', 'enrolment')
        AND data ->> 'operation' IN ('set', 'clear')
    ) IS TRUE
) NOT VALID;

-- #2941 (migration 250 granted plain DELETE): a retirement tombstone is removed
-- only by the Authenticate that reinstates the channel, and only once the
-- reinstatement is recorded. The application role loses DELETE and calls this
-- definer function under the device-channel lock retirement also holds.
REVOKE DELETE ON mdm_retired_device_channels FROM brewmdm_app;
CREATE FUNCTION release_reinstated_mdm_retired_device_channel(target_device_channel_id text) RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH released AS (
        DELETE FROM public.mdm_retired_device_channels tombstone
        USING public.mdm_device_channel_reinstatements reinstated
        WHERE tombstone.device_channel_id = target_device_channel_id
          AND reinstated.retirement_id = tombstone.retirement_id
          AND reinstated.device_channel_id = tombstone.device_channel_id
        RETURNING 1
    )
    SELECT count(*)::integer FROM released;
$$;
REVOKE ALL ON FUNCTION release_reinstated_mdm_retired_device_channel(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION release_reinstated_mdm_retired_device_channel(text) TO brewmdm_app;
