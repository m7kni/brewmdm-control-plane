-- brewmdm-migration: 272
-- from-digest: 641682f0b47fcd15412eb957c047a361b7282ff7b8b9010e1c0e1e1de6eaf4d1
-- to-digest: 5ab265d5701fe6fde8fcb9862e36d80ec3e843964f00534ef75ae77c3cf5d101
-- Keep the original approval replayable. A withdrawal belongs to that same
-- claim, receipt and spent occurrence, but can be made by a different Owner.
-- A pre-existing withdrawal has no recoverable key and stays non-replayable.
ALTER TABLE public.device_enrollment_approvals
    ADD COLUMN reader_withdrawal_digest bytea,
    ADD COLUMN reader_withdrawal_fingerprint bytea,
    ADD COLUMN reader_withdrawal_owner_user_id uuid,
    ADD COLUMN reader_withdrawal_session_id uuid,
    ADD COLUMN reader_withdrawal_agent_use_id uuid UNIQUE REFERENCES public.api_token_audit_events(id),
    ADD CONSTRAINT reader_withdrawal_shape CHECK (
        num_nonnulls(reader_withdrawal_digest, reader_withdrawal_fingerprint, reader_withdrawal_owner_user_id,
            reader_withdrawal_session_id, reader_withdrawal_agent_use_id) = 0 OR
        (reader_withdrawn_at IS NOT NULL AND reader_occurrence_id IS NOT NULL
            AND octet_length(reader_withdrawal_digest) = 32 AND octet_length(reader_withdrawal_fingerprint) = 32
            AND num_nonnulls(reader_withdrawal_session_id, reader_withdrawal_agent_use_id) = 1
            AND reader_withdrawal_owner_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND coalesce(reader_withdrawal_session_id, reader_withdrawal_agent_use_id) <> '00000000-0000-0000-0000-000000000000'::uuid) IS TRUE);
CREATE INDEX reader_withdrawal_replay ON public.device_enrollment_approvals (reader_withdrawal_digest)
    WHERE reader_withdrawal_digest IS NOT NULL;

CREATE OR REPLACE FUNCTION public.guard_reader_confirmation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    withdrawal CONSTANT text[] := ARRAY['reader_withdrawn_at','reader_withdrawal_digest','reader_withdrawal_fingerprint',
        'reader_withdrawal_owner_user_id','reader_withdrawal_session_id','reader_withdrawal_agent_use_id'];
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.reader_withdrawn_at IS NULL THEN RETURN NEW; END IF;
    ELSIF NEW.reader_occurrence_id IS NULL AND OLD.reader_occurrence_id IS NULL
        AND (NEW.claim_id,NEW.receipt_id,NEW.idempotency_digest) IS NOT DISTINCT FROM (OLD.claim_id,OLD.receipt_id,OLD.idempotency_digest) THEN
        RETURN NEW;
    ELSIF OLD.reader_occurrence_id IS NOT NULL AND OLD.reader_withdrawn_at IS NULL
        AND NEW.reader_withdrawn_at IS NOT NULL AND NEW.reader_withdrawal_digest IS NOT NULL
        AND (to_jsonb(NEW) - withdrawal) = (to_jsonb(OLD) - withdrawal)
        AND EXISTS (SELECT FROM public.users u WHERE u.id = NEW.reader_withdrawal_owner_user_id AND u.role = 'owner' AND u.state = 'active')
        AND (EXISTS (SELECT FROM public.sessions s WHERE s.id = NEW.reader_withdrawal_session_id
                AND s.user_id = NEW.reader_withdrawal_owner_user_id AND s.scope = 'general' AND s.revoked_at IS NULL
                AND s.idle_expires_at > clock_timestamp() AND s.absolute_expires_at > clock_timestamp())
            OR EXISTS (SELECT FROM public.api_token_audit_events e JOIN public.api_tokens a ON a.id = e.actor_token_id
                JOIN public.api_token_scopes s ON s.token_id = a.id AND s.scope = 'agent:operations'
                WHERE e.id = NEW.reader_withdrawal_agent_use_id AND e.actor_kind = 'api-token' AND e.operation = 'use'
                  AND e.actor_user_id = NEW.reader_withdrawal_owner_user_id AND e.subject_token_id = a.id
                  AND a.created_by_user_id = e.actor_user_id AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp()
                  AND e.request_operation = 'POST /api/v1/device-enrollment/claims/{claimId}/approve')) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'invalid reader confirmation or withdrawal' USING ERRCODE = '23514';
END;
$$;

-- A single unique index arbitrates concurrent writes in either direction,
-- even with an old transaction snapshot. No direct reservation or release.
CREATE TABLE public.device_enrollment_decision_keys (
    digest bytea PRIMARY KEY,
    claim_id uuid NOT NULL REFERENCES public.device_enrollment_approvals(claim_id) ON DELETE CASCADE
);
CREATE INDEX device_enrollment_decision_keys_claim ON public.device_enrollment_decision_keys (claim_id);
REVOKE ALL ON public.device_enrollment_decision_keys FROM PUBLIC, brewmdm_app;
INSERT INTO public.device_enrollment_decision_keys (digest, claim_id)
    SELECT idempotency_digest, claim_id FROM public.device_enrollment_approvals;

CREATE FUNCTION public.reserve_enrollment_decision_key() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.reader_withdrawal_digest IS NULL THEN RETURN NULL; END IF;
    INSERT INTO public.device_enrollment_decision_keys (digest, claim_id)
        VALUES (coalesce(NEW.reader_withdrawal_digest, NEW.idempotency_digest), NEW.claim_id)
        ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'enrolment decision key already used' USING ERRCODE = '23505';
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.reserve_enrollment_decision_key() FROM PUBLIC;
CREATE TRIGGER reserve_enrollment_decision AFTER INSERT OR UPDATE ON public.device_enrollment_approvals
    FOR EACH ROW EXECUTE FUNCTION public.reserve_enrollment_decision_key();

-- Never infer approval from the latest revision, audit history or timestamps.
ALTER TABLE public.managed_script_assignments
    ADD COLUMN approved_revision bigint,
    ADD CONSTRAINT managed_script_assignment_approval FOREIGN KEY (script_id, approved_revision)
        REFERENCES public.managed_script_revisions (script_id, revision);

ALTER TABLE public.advisory_notification_events
    ADD COLUMN new_critical_count bigint,
    ADD COLUMN previously_open_critical_count bigint,
    ADD CONSTRAINT advisory_critical_counts CHECK (
        (new_critical_count IS NULL AND previously_open_critical_count IS NULL) OR
        (event_type = 'vulnerability.critical-found' AND new_critical_count >= 0 AND previously_open_critical_count >= 0) IS TRUE);

-- One checkpoint per detection. These are historical coordinates, not proof
-- that the affected assessments still exist. Never pin a prunable refresh.
ALTER TABLE public.advisory_finding_transitions
    ADD COLUMN last_affected_refresh_id uuid,
    ADD COLUMN verified_through_refresh_id uuid,
    ADD CONSTRAINT advisory_detection_checkpoint CHECK (
        (last_affected_refresh_id IS NULL AND verified_through_refresh_id IS NULL) OR
        (transition_kind = 'detected' AND last_affected_refresh_id IS NOT NULL AND verified_through_refresh_id IS NOT NULL));

-- Record a fetch, not an installation. Keep only the first receipt for this
-- apply and authentication generation, never the certificate or profile bytes.
CREATE TABLE public.mdm_profile_fetch_receipts (
    action_id uuid NOT NULL REFERENCES public.mdm_profile_route_actions(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    enrolment_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    declaration_revision_id uuid NOT NULL,
    raw_sha256 bytea NOT NULL CHECK (octet_length(raw_sha256) = 32),
    fetched_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (action_id, authentication_generation)
);
CREATE INDEX mdm_profile_fetch_by_enrolment ON public.mdm_profile_fetch_receipts (enrolment_id, profile_id);
REVOKE ALL ON public.mdm_profile_fetch_receipts FROM PUBLIC, brewmdm_mdm_assets;
GRANT SELECT ON public.mdm_profile_fetch_receipts TO brewmdm_app;

-- Only the authenticated listener calls this after serving verified bytes,
-- in the same repeatable-read transaction as the profile lookup. Recheck
-- the profile delivery query, including either form of the reference.
-- Two first receipts can overlap. Propagate SQLSTATE 40001: the listener
-- may retry the entire transaction once under a fresh snapshot, rechecking
-- identity, assignment, apply and served digest. Never resend the response
-- or treat a failed retry as proof of a fetch.
CREATE FUNCTION public.mdm_record_profile_fetch(cert_der bytea, profile uuid, origin_url text, apply_id uuid, served_sha256 bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    matched record;
BEGIN
    SELECT x.id AS action_id, d.authentication_generation, e.id AS enrolment_id, p.id AS profile_id,
        r.id AS declaration_revision_id, p.raw_sha256 INTO STRICT matched
    FROM public.mdm_scep_identities i
    JOIN public.mdm_certificate_auth_associations c ON c.certificate_sha256 = i.certificate_sha256 AND c.device_channel_id = i.device_channel_id
    JOIN public.mdm_devices d ON d.device_channel_id = c.device_channel_id
    JOIN public.mdm_enrolments e ON e.device_channel_id = d.device_channel_id
    JOIN public.mdm_enrolment_declarative_state ddm ON ddm.enrolment_id = e.id
    JOIN public.mdm_profile_assignments a ON a.enrolment_id = e.id
    JOIN public.mdm_profiles p ON p.id = a.desired_profile_id AND p.profile_identifier = a.profile_identifier
    JOIN public.mdm_declarations cfg ON cfg.id = a.profile_declaration_id
    JOIN public.mdm_declaration_revisions r ON r.id = cfg.current_revision_id AND r.declaration_id = cfg.id
    JOIN public.mdm_declaration_assignments ca ON ca.declaration_id = cfg.id AND ca.enrolment_id = e.id
    JOIN public.mdm_profile_route_actions x ON x.assignment_id = a.id AND x.generation = a.generation
        AND x.profile_id = p.id AND x.declaration_id = cfg.id AND x.declaration_server_token = r.server_token
        AND x.action = 'declarative_apply' AND x.state IN ('pending','acknowledged')
    WHERE i.certificate_sha256 = sha256(cert_der) AND i.certificate_der = cert_der
      AND i.revoked_at IS NULL AND i.expires_at > clock_timestamp() AND d.authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid
      AND NOT EXISTS (SELECT FROM public.mdm_retired_device_channels retired WHERE retired.device_channel_id = i.device_channel_id)
      AND NOT EXISTS (SELECT FROM public.mdm_issued_profile_identities issued JOIN public.mdm_retired_profile_lineages retired USING (challenge_sha256)
          WHERE issued.certificate_sha256 = i.certificate_sha256)
      AND (SELECT count(*) FROM public.mdm_certificate_auth_associations sole WHERE sole.certificate_sha256 = i.certificate_sha256) = 1
      AND e.user_channel_id IS NULL AND e.enrolment_type IN ('device','user-enrollment-device') AND e.enabled AND NOT e.checked_out
      AND a.desired_present AND a.blocking_predecessor_queue_id IS NULL AND a.desired_route = 'declarative'
      AND p.id = profile AND p.raw_sha256 = served_sha256 AND sha256(p.raw_profile) = served_sha256
      AND cfg.origin = 'profile_route' AND cfg.archived_at IS NULL
      AND cfg.declaration_type = CASE a.presentation WHEN 'interactive' THEN 'com.apple.configuration.legacy.interactive' ELSE 'com.apple.configuration.legacy' END
      AND (r.payload->>'VisibleName') IS NOT DISTINCT FROM a.visible_name
      AND ((x.asset_server_token IS NULL AND NOT (r.payload ? 'ProfileAssetReference')
            AND r.payload->>'ProfileURL' = origin_url || '/mdm/v1/profiles/' || p.id::text)
        OR (NOT (r.payload ? 'ProfileURL') AND EXISTS (
            SELECT FROM public.mdm_declarations asset
            JOIN public.mdm_declaration_revisions ar ON ar.id = asset.current_revision_id AND ar.declaration_id = asset.id
            JOIN public.mdm_declaration_assignments aa ON aa.declaration_id = asset.id AND aa.enrolment_id = e.id
            WHERE asset.identifier = r.payload->>'ProfileAssetReference' AND asset.identifier = cfg.identifier || '.asset'
              AND asset.origin = 'profile_route' AND asset.declaration_type = 'com.apple.asset.data' AND asset.archived_at IS NULL
              AND ar.server_token = x.asset_server_token AND ar.payload#>>'{Authentication,Type}' = 'MDM'
              AND ar.payload#>>'{Reference,DataURL}' = origin_url || '/mdm/v1/profiles/' || p.id::text
              AND ar.payload#>>'{Reference,Hash-SHA-256}' = encode(p.raw_sha256,'hex')
              AND ar.payload#>>'{Reference,Size}' = octet_length(p.raw_profile)::text
              AND ar.payload#>>'{Reference,ContentType}' = 'application/x-apple-aspen-config')));
    IF matched.action_id IS DISTINCT FROM apply_id THEN RETURN false; END IF;
    INSERT INTO public.mdm_profile_fetch_receipts (action_id, authentication_generation, enrolment_id, profile_id, declaration_revision_id, raw_sha256)
        VALUES (matched.action_id, matched.authentication_generation, matched.enrolment_id, matched.profile_id, matched.declaration_revision_id, matched.raw_sha256)
        ON CONFLICT DO NOTHING;
    RETURN true;
EXCEPTION WHEN no_data_found OR too_many_rows THEN RETURN false;
END;
$$;
REVOKE ALL ON FUNCTION public.mdm_record_profile_fetch(bytea,uuid,text,uuid,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mdm_record_profile_fetch(bytea,uuid,text,uuid,bytea) TO brewmdm_mdm_assets;
