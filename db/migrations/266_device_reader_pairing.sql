-- brewmdm-migration: 266
-- from-digest: b64d56130c094a4554682f1eb6de5eac140698020d403902df168fef810ef901
-- to-digest: dc57a915cbe8daaaccaf863ae8fb398419733715b758cdac942b428785d26f31
-- Passive storage only. The application keeps its old column access, not a
-- reader of the selection or a writer of paired authority. A later producer
-- must verify the signed proposal and current MDM evidence under its fences.
CREATE TYPE public.device_reader_stage AS (
    occurrence_id uuid,
    instance_id uuid,
    key_sha256 bytea,
    approval_receipt_id uuid,
    authorization_id uuid,
    authorization_use_id uuid,
    channel_sha256 bytea,
    enrolment_id uuid,
    authentication_generation uuid,
    assignment_id uuid,
    assignment_generation bigint,
    intent_receipt_id uuid,
    apply_action_id uuid,
    profile_id uuid,
    document_revision_id uuid,
    library_revision integer,
    identifier_sha256 bytea,
    payload_uuid uuid,
    raw_sha256 bytea,
    configuration_id uuid,
    configuration_revision_id uuid,
    configuration_token_sha256 bytea,
    activation_id uuid,
    activation_revision_id uuid,
    activation_token_sha256 bytea,
    asset_id uuid,
    asset_revision_id uuid,
    asset_token_sha256 bytea,
    observation_floor bigint
);
REVOKE ALL ON TYPE public.device_reader_stage FROM PUBLIC;

-- A permanently spent name, not an ownership map. No claim, device, time or
-- payload survives here. Neither retention nor erasure writes this table.
CREATE TABLE public.device_reader_occurrences (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid)
);
REVOKE ALL ON public.device_reader_occurrences FROM PUBLIC, brewmdm_app;

REVOKE SELECT, INSERT ON public.device_enrollment_claims FROM brewmdm_app;
GRANT SELECT (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
    public_key, key_fingerprint, proposed_name, proposed_placement, endpoint_update_variant,
    device_identity_custody, proposed_device_authority_version, status, key_possession_verified_at,
    created_at, expires_at, consumed_at, completion_refusal_reason, completion_refused_at),
    INSERT (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
    public_key, key_fingerprint, proposed_name, proposed_placement, endpoint_update_variant,
    device_identity_custody, proposed_device_authority_version, status, key_possession_verified_at,
    created_at, expires_at, consumed_at, completion_refusal_reason, completion_refused_at)
    ON public.device_enrollment_claims TO brewmdm_app;
ALTER TABLE public.device_enrollment_claims ADD COLUMN reader_stage public.device_reader_stage;
ALTER TABLE public.device_enrollment_claims ALTER COLUMN reader_stage SET STORAGE PLAIN;
CREATE UNIQUE INDEX device_reader_one_live_apply ON public.device_enrollment_claims
    (((reader_stage).apply_action_id)) WHERE reader_stage IS DISTINCT FROM NULL;

-- The caller already holds the mapping/use and claim locks. Do not acquire
-- another lock from a trigger or treat a missing use as interactive approval.
CREATE FUNCTION public.reader_stage_authorized(c public.device_enrollment_claims) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path = pg_catalog AS $$
    SELECT c.status = 'approved' AND c.key_possession_verified_at IS NOT NULL
        AND c.consumed_at IS NULL AND c.expires_at > clock_timestamp()
        AND (c.reader_stage).key_sha256 = sha256(c.public_key)
        AND c.key_fingerprint = (c.reader_stage).key_sha256
        AND (c.reader_stage).instance_id = (SELECT instance_id FROM public.brewmdm_instance_identity)
        AND CASE WHEN (c.reader_stage).approval_receipt_id IS NOT NULL THEN
            (c.reader_stage).authorization_id IS NULL AND (c.reader_stage).authorization_use_id IS NULL
            AND NOT EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses u WHERE u.claim_id = c.id)
            AND EXISTS (SELECT 1 FROM public.device_enrollment_approvals a
                WHERE a.claim_id = c.id AND a.decision = 'approved' AND a.approval_source = 'interactive'
                  AND a.receipt_id = (c.reader_stage).approval_receipt_id)
        ELSE EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses u
            JOIN public.preauthorized_enrollment_authorizations a ON a.id = u.authorization_id
            JOIN public.device_enrollment_approvals approval ON approval.claim_id = u.claim_id
                AND approval.approval_source = 'preauthorized' AND approval.authorization_use_id = u.id
                AND approval.decision = 'approved'
            WHERE u.claim_id = c.id AND u.id = (c.reader_stage).authorization_use_id
              AND u.authorization_id = (c.reader_stage).authorization_id
              AND u.device_id = c.reserved_device_id AND u.key_id = c.reserved_key_id
              AND u.state = 'consumed' AND u.recovery_closed_at IS NULL AND a.expires_at > clock_timestamp()
              AND a.instance_id = (c.reader_stage).instance_id
              AND ((a.maximum_uses > 1 AND u.key_fingerprint = c.key_fingerprint)
                OR (a.maximum_uses = 1 AND a.state = 'consumed' AND a.bound_device_key_fingerprint = c.key_fingerprint
                  AND EXISTS (SELECT 1 FROM public.preauthorized_enrollment_prepare_outcomes o
                      WHERE o.authorization_id = a.id AND o.disposition = 'replayable'
                        AND o.key_fingerprint = c.key_fingerprint AND o.public_key = c.public_key)))) END
$$;
REVOKE ALL ON FUNCTION public.reader_stage_authorized(public.device_enrollment_claims) FROM PUBLIC;

CREATE FUNCTION public.guard_device_reader_stage() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    stage public.device_reader_stage;
    zero_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    -- Clear in the existing parent image, including expiry outside maintenance.
    -- A physical claim DELETE already removes the only selection. Never update
    -- a child row or close the independent preauthorised recovery references.
    IF TG_OP = 'INSERT' AND NEW.reader_stage IS DISTINCT FROM NULL THEN
        RAISE EXCEPTION 'new claims cannot carry a reader stage' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status <> 'approved' THEN
        NEW.reader_stage := NULL;
        RETURN NEW;
    END IF;
    IF NEW.reader_stage IS NOT DISTINCT FROM NULL THEN
        RETURN NEW;
    END IF;
    IF OLD.status <> 'approved' THEN
        RAISE EXCEPTION 'reader stage requires an approved claim' USING ERRCODE = 'check_violation';
    END IF;
    stage := NEW.reader_stage;
    IF (NEW.id, NEW.reserved_device_id, NEW.reserved_key_id, NEW.public_key, NEW.key_fingerprint,
        NEW.key_possession_verified_at, NEW.endpoint_update_variant, NEW.expires_at)
       IS DISTINCT FROM (OLD.id, OLD.reserved_device_id, OLD.reserved_key_id, OLD.public_key, OLD.key_fingerprint,
        OLD.key_possession_verified_at, OLD.endpoint_update_variant, OLD.expires_at) THEN
        RAISE EXCEPTION 'reader claim identity changed' USING ERRCODE = 'check_violation';
    END IF;
    -- An ordinary update has no EXECUTE grant on the private admission
    -- function. An unchanged selection keeps the caller's deadline decision:
    -- grouped and interactive refusals may follow a quota wait.
    IF NEW.reader_stage IS NOT DISTINCT FROM OLD.reader_stage THEN
        IF NEW.consumed_at IS NOT NULL OR NEW.key_possession_verified_at IS NULL
            OR stage.key_sha256 <> sha256(NEW.public_key)
            OR NEW.key_fingerprint <> stage.key_sha256 THEN
            RAISE EXCEPTION 'reader claim is no longer live' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    -- v1 admits only a declarative apply. Assignment, intent and apply must
    -- share the one positive generation and profile, never the Authenticate UUID.
    IF (stage.occurrence_id IS NOT NULL AND stage.instance_id IS NOT NULL
        AND stage.enrolment_id IS NOT NULL AND stage.authentication_generation IS NOT NULL
        AND stage.assignment_id IS NOT NULL AND stage.assignment_generation > 0
        AND stage.intent_receipt_id IS NOT NULL AND stage.apply_action_id IS NOT NULL
        AND stage.profile_id IS NOT NULL AND stage.payload_uuid IS NOT NULL
        AND (stage.library_revision IS NULL OR stage.library_revision > 0)
        AND stage.configuration_id IS NOT NULL AND stage.configuration_revision_id IS NOT NULL
        AND stage.activation_id IS NOT NULL AND stage.activation_revision_id IS NOT NULL
        AND num_nonnulls(stage.asset_id, stage.asset_revision_id, stage.asset_token_sha256) IN (0, 3)
        AND stage.observation_floor >= 0
        AND octet_length(stage.key_sha256) = 32 AND octet_length(stage.channel_sha256) = 32
        AND octet_length(stage.identifier_sha256) = 32 AND octet_length(stage.raw_sha256) = 32
        AND octet_length(stage.configuration_token_sha256) = 32
        AND octet_length(stage.activation_token_sha256) = 32
        AND (stage.asset_token_sha256 IS NULL OR octet_length(stage.asset_token_sha256) = 32)) IS NOT TRUE
       OR zero_id = ANY (ARRAY[NEW.id, NEW.reserved_device_id, NEW.reserved_key_id,
           stage.occurrence_id, stage.instance_id, stage.approval_receipt_id, stage.authorization_id,
           stage.authorization_use_id, stage.enrolment_id, stage.authentication_generation,
           stage.assignment_id, stage.intent_receipt_id, stage.apply_action_id, stage.profile_id,
           stage.document_revision_id, stage.payload_uuid, stage.configuration_id,
           stage.configuration_revision_id, stage.activation_id, stage.activation_revision_id,
           stage.asset_id, stage.asset_revision_id])
       OR public.reader_stage_authorized(NEW::public.device_enrollment_claims) IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid reader stage' USING ERRCODE = 'check_violation';
    END IF;
    -- No conflict handling: same-ID edits and rehydration must fail, even after
    -- withdrawal or claim deletion. A failed replacement rolls this back too.
    INSERT INTO public.device_reader_occurrences(id) VALUES (stage.occurrence_id);
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_device_reader_stage() FROM PUBLIC;
CREATE TRIGGER device_reader_stage_guard BEFORE INSERT OR UPDATE ON public.device_enrollment_claims
    FOR EACH ROW EXECUTE FUNCTION public.guard_device_reader_stage();

REVOKE SELECT, INSERT ON public.device_authentication_challenges FROM brewmdm_app;
GRANT SELECT (id, device_id, key_id, challenge_digest, body_digest, reader_capabilities, purpose,
    status, issued_at, expires_at, consumed_at, platform, homebrew_prefix, setup_enrolment_id, setup_authentication_generation),
    INSERT (id, device_id, key_id, challenge_digest, body_digest, reader_capabilities, purpose,
    status, issued_at, expires_at, consumed_at, platform, homebrew_prefix, setup_enrolment_id, setup_authentication_generation)
    ON public.device_authentication_challenges TO brewmdm_app;
ALTER TABLE public.device_authentication_challenges
    ADD COLUMN proposal_kind text NOT NULL DEFAULT 'standard',
    ADD COLUMN reader_occurrence_id uuid REFERENCES public.device_reader_occurrences(id),
    ADD CONSTRAINT device_reader_challenge_shape CHECK ((
        (proposal_kind = 'standard' AND reader_occurrence_id IS NULL) OR
        (proposal_kind = 'reader-pair-v1' AND reader_occurrence_id IS NOT NULL
            AND purpose = 'claim-consumption' AND platform = 'macos' AND homebrew_prefix = '/opt/homebrew'
            AND cardinality(reader_capabilities) = 0 AND octet_length(challenge_digest) = 32
            AND octet_length(body_digest) = 32)) IS TRUE);

-- No foreign key to a transient claim, challenge, endpoint, key, session or
-- enrolment. Erasure must neither block nor make the device ID reusable.
CREATE TABLE public.device_reader_associations (
    instance_id uuid NOT NULL,
    device_id uuid NOT NULL,
    key_id uuid NOT NULL,
    claim_id uuid NOT NULL UNIQUE,
    challenge_id uuid NOT NULL UNIQUE,
    occurrence_id uuid NOT NULL UNIQUE REFERENCES public.device_reader_occurrences(id),
    enrolment_id uuid NOT NULL,
    authentication_generation uuid NOT NULL,
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (instance_id, device_id)
);
REVOKE ALL ON public.device_reader_associations FROM PUBLIC, brewmdm_app;

CREATE FUNCTION public.refuse_reader_history_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'immutable reader history' USING ERRCODE = 'check_violation';
END;
$$;
REVOKE ALL ON FUNCTION public.refuse_reader_history_mutation() FROM PUBLIC;
CREATE TRIGGER device_reader_occurrence_permanent BEFORE UPDATE OR DELETE OR TRUNCATE ON public.device_reader_occurrences
    FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_reader_history_mutation();
CREATE TRIGGER device_reader_association_permanent BEFORE UPDATE OR DELETE OR TRUNCATE ON public.device_reader_associations
    FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_reader_history_mutation();

CREATE FUNCTION public.guard_reader_challenge() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.proposal_kind = 'standard' THEN RETURN NEW; END IF;
        IF NEW.id = '00000000-0000-0000-0000-000000000000'::uuid OR NEW.status <> 'pending'
            OR NEW.consumed_at IS NOT NULL OR NEW.expires_at <= clock_timestamp()
            OR NOT EXISTS (SELECT 1 FROM public.device_enrollment_claims c
                WHERE c.reserved_device_id = NEW.device_id AND c.reserved_key_id = NEW.key_id
                  AND (c.reader_stage).occurrence_id = NEW.reader_occurrence_id
                  AND public.reader_stage_authorized(c)) THEN
            RAISE EXCEPTION 'missing live reader stage' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.proposal_kind, NEW.reader_occurrence_id) IS DISTINCT FROM (OLD.proposal_kind, OLD.reader_occurrence_id) THEN
        RAISE EXCEPTION 'immutable reader proposal kind and pin' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.proposal_kind = 'standard' THEN RETURN NEW; END IF;
    IF (NEW.id, NEW.device_id, NEW.key_id, NEW.issued_at, NEW.expires_at)
        IS DISTINCT FROM (OLD.id, OLD.device_id, OLD.key_id, OLD.issued_at, OLD.expires_at)
        OR OLD.status = 'expired' THEN
        RAISE EXCEPTION 'immutable reader challenge' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status = 'expired' THEN
        -- The only permitted digest rewrite is the existing retention tombstone.
        IF NEW.expires_at >= clock_timestamp()
           OR NEW.consumed_at IS NULL
           OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at)
           OR NEW.challenge_digest <> sha256(convert_to('brewmdm.retention.device-authentication-challenge.v1:' || OLD.id::text, 'UTF8'))
           OR NEW.body_digest <> sha256(convert_to('brewmdm.retention.device-authentication-body.v1:' || OLD.id::text, 'UTF8')) THEN
            RAISE EXCEPTION 'invalid reader challenge redaction' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF OLD.status <> 'pending' OR NEW.status NOT IN ('consumed', 'failed', 'replaced')
        OR NEW.body_digest <> OLD.body_digest OR NEW.challenge_digest <> OLD.challenge_digest THEN
        RAISE EXCEPTION 'invalid reader challenge transition' USING ERRCODE = 'check_violation';
    ELSIF NEW.status = 'consumed' THEN
        IF NEW.consumed_at IS NULL OR NOT EXISTS (
            SELECT 1 FROM public.device_reader_associations a
            JOIN public.device_enrollment_claims c ON c.id = a.claim_id
            WHERE a.challenge_id = NEW.id AND a.occurrence_id = NEW.reader_occurrence_id
              AND c.status = 'consumed' AND c.consumed_at = NEW.consumed_at
              AND c.reserved_device_id = NEW.device_id AND c.reserved_key_id = NEW.key_id
        ) THEN
            RAISE EXCEPTION 'paired consumption requires association' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_reader_challenge() FROM PUBLIC;
CREATE TRIGGER device_reader_challenge_guard BEFORE INSERT OR UPDATE ON public.device_authentication_challenges
    FOR EACH ROW EXECUTE FUNCTION public.guard_reader_challenge();

-- Structural checks only. The future producer must already hold the claim
-- and challenge locks, verify the exact signed bytes and recheck the current
-- declarative effect. For a paired insertion this is the single claim consume,
-- not a second write. Run only AFTER an actual insert, never on a conflict.
-- The invoker must have the existing claim UPDATE rights. The ordinary path
-- still consumes its own claim and does not invoke this trigger.
CREATE FUNCTION public.guard_reader_association() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    UPDATE public.device_enrollment_claims c
        SET status = 'consumed', consumed_at = r.created_at,
            completion_refusal_reason = NULL, completion_refused_at = NULL
        FROM public.device_authentication_challenges h
        JOIN public.managed_endpoints e ON e.id = h.device_id AND e.status = 'active'
        JOIN public.device_keys k ON k.device_id = e.id AND k.id = h.key_id
            AND k.status = 'active' AND k.generation = 1
        JOIN public.device_sessions s ON s.authentication_challenge_id = h.id
            AND s.device_id = e.id AND s.key_id = k.id AND s.status = 'active'
        JOIN public.device_authority_receipts r ON r.session_id = s.id AND r.created_at = s.created_at
            AND r.device_id = e.id AND r.key_id = k.id AND r.operation = 'claim-consumption'
            AND r.expected_policy_key_epoch > 0
        WHERE c.id = NEW.claim_id AND c.status = 'approved' AND c.consumed_at IS NULL
            AND r.claim_id = c.id AND r.device_authority_version = c.proposed_device_authority_version
            AND h.id = NEW.challenge_id AND h.device_id = c.reserved_device_id AND h.key_id = c.reserved_key_id
            AND e.id = NEW.device_id AND k.id = NEW.key_id AND k.public_key = c.public_key
            AND public.reader_stage_authorized(c) AND (c.reader_stage).instance_id = NEW.instance_id
            AND (c.reader_stage).enrolment_id = NEW.enrolment_id
            AND (c.reader_stage).authentication_generation = NEW.authentication_generation
            AND (c.reader_stage).occurrence_id = NEW.occurrence_id
            AND h.proposal_kind = 'reader-pair-v1' AND h.reader_occurrence_id = NEW.occurrence_id
            AND h.status = 'pending' AND h.issued_at <= r.created_at AND r.created_at <= clock_timestamp()
            AND h.expires_at > clock_timestamp();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'missing fresh reader completion' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_reader_association() FROM PUBLIC;
CREATE TRIGGER device_reader_association_guard AFTER INSERT ON public.device_reader_associations
    FOR EACH ROW EXECUTE FUNCTION public.guard_reader_association();

CREATE FUNCTION public.confirm_reader_consumption() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.device_enrollment_claims c
        JOIN public.device_authentication_challenges h ON h.id = NEW.challenge_id
        WHERE c.id = NEW.claim_id AND c.status = 'consumed' AND c.consumed_at = h.consumed_at
          AND c.reserved_device_id = NEW.device_id AND c.reserved_key_id = NEW.key_id
          AND h.device_id = NEW.device_id AND h.key_id = NEW.key_id
          AND h.status = 'consumed' AND h.reader_occurrence_id = NEW.occurrence_id) THEN
        RAISE EXCEPTION 'incomplete reader consumption' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.confirm_reader_consumption() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER device_reader_consumption_commit AFTER INSERT ON public.device_reader_associations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.confirm_reader_consumption();
