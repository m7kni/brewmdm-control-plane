-- brewmdm-migration: 269
-- from-digest: 6f6626753a1d10effe15d8cfaae43c2d2c48690d137791b766018cd2b0099e5a
-- to-digest: 4c0e9e2abd11eb8cb14839b758f3bbbd6a2762535c485d6e99814981b45b3100
-- Imperative Settings/ApplicationConfiguration. The first revision is the
-- permanent bundle identity. The latest revision wins under the bundle lock.
-- Use the existing seal, with bundle and revision in the AAD. Do not put a
-- plaintext digest, preview or template expansion in the command or audit.
CREATE TABLE public.mdm_app_config_revisions (
    bundle_identifier text NOT NULL CHECK (bundle_identifier <> '' AND bundle_identifier = btrim(bundle_identifier)),
    revision bigint NOT NULL CHECK (revision > 0),
    created_by_user_id uuid NOT NULL REFERENCES public.users(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    dek_generation integer NOT NULL DEFAULT 1 CHECK (dek_generation > 0),
    aad_version smallint NOT NULL DEFAULT 1 CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    PRIMARY KEY (bundle_identifier, revision)
);
REVOKE ALL ON public.mdm_app_config_revisions FROM PUBLIC, brewmdm_app;
GRANT INSERT, SELECT (bundle_identifier, revision, created_by_user_id, created_at)
    ON public.mdm_app_config_revisions TO brewmdm_app;

CREATE FUNCTION public.refuse_app_config_revision_change() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'immutable app configuration revision' USING ERRCODE='check_violation';
END;
$$;
REVOKE ALL ON FUNCTION public.refuse_app_config_revision_change() FROM PUBLIC;
CREATE TRIGGER app_config_revision_history BEFORE UPDATE OR DELETE OR TRUNCATE ON public.mdm_app_config_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_app_config_revision_change();

CREATE TABLE public.mdm_app_config_assignments (
    id uuid PRIMARY KEY,
    bundle_identifier text NOT NULL,
    first_revision bigint NOT NULL DEFAULT 1 CHECK (first_revision = 1),
    FOREIGN KEY (bundle_identifier, first_revision) REFERENCES public.mdm_app_config_revisions,
    group_id uuid REFERENCES public.device_groups(id) ON DELETE CASCADE,
    enrolment_id uuid REFERENCES public.mdm_enrolments(id) ON DELETE CASCADE,
    CHECK (num_nonnulls(group_id, enrolment_id) = 1),
    assigned_by_user_id uuid NOT NULL REFERENCES public.users(id),
    assigned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    removed_by_user_id uuid REFERENCES public.users(id),
    removed_at timestamptz,
    CHECK ((removed_at IS NULL) = (removed_by_user_id IS NULL) AND removed_at >= assigned_at)
);
CREATE UNIQUE INDEX mdm_app_config_group_cover ON public.mdm_app_config_assignments(group_id, bundle_identifier)
    WHERE removed_at IS NULL AND group_id IS NOT NULL;
CREATE UNIQUE INDEX mdm_app_config_direct_cover ON public.mdm_app_config_assignments(enrolment_id, bundle_identifier)
    WHERE removed_at IS NULL AND enrolment_id IS NOT NULL;

-- NULL desired_revision means clear after the last cover disappears. Do not
-- lose the last acknowledgement on a new intent, conflict or queue purge.
CREATE TABLE public.mdm_app_config_targets (
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    bundle_identifier text NOT NULL,
    desired_revision bigint,
    ddm_conflict boolean NOT NULL DEFAULT false,
    intent_id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    acknowledged_intent_id uuid,
    acknowledged_revision bigint,
    acknowledged_at timestamptz,
    PRIMARY KEY (enrolment_id, authentication_generation, bundle_identifier),
    FOREIGN KEY (bundle_identifier, desired_revision) REFERENCES public.mdm_app_config_revisions,
    FOREIGN KEY (bundle_identifier, acknowledged_revision) REFERENCES public.mdm_app_config_revisions,
    CHECK ((acknowledged_intent_id IS NULL) = (acknowledged_at IS NULL)),
    CHECK (acknowledged_revision IS NULL OR acknowledged_at IS NOT NULL)
);
CREATE TABLE public.mdm_app_config_commands (
    queue_id uuid PRIMARY KEY REFERENCES public.mdm_enrolment_queue(id) ON DELETE CASCADE,
    enrolment_id uuid NOT NULL,
    authentication_generation uuid NOT NULL,
    bundle_identifier text NOT NULL,
    intent_id uuid NOT NULL UNIQUE,
    revision bigint,
    FOREIGN KEY (enrolment_id, authentication_generation, bundle_identifier)
        REFERENCES public.mdm_app_config_targets ON DELETE CASCADE,
    FOREIGN KEY (bundle_identifier, revision) REFERENCES public.mdm_app_config_revisions
);
REVOKE ALL ON public.mdm_app_config_assignments, public.mdm_app_config_targets, public.mdm_app_config_commands FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_app_config_assignments, public.mdm_app_config_targets, public.mdm_app_config_commands TO brewmdm_app;
GRANT UPDATE (removed_by_user_id, removed_at) ON public.mdm_app_config_assignments TO brewmdm_app;
GRANT UPDATE (desired_revision, ddm_conflict, intent_id, acknowledged_intent_id, acknowledged_revision, acknowledged_at)
    ON public.mdm_app_config_targets TO brewmdm_app;

-- Only a currently selected, non-conflicting intent can retrieve sealed
-- material. Dispatch still rechecks coverage, eligibility and the generation.
CREATE FUNCTION public.mdm_app_config_material(target_intent uuid)
RETURNS TABLE (dek_generation integer, aad_version smallint, nonce bytea, ciphertext bytea, tag bytea)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT r.dek_generation,r.aad_version,r.nonce,r.ciphertext,r.tag
    FROM public.mdm_app_config_targets t JOIN public.mdm_app_config_revisions r
      ON r.bundle_identifier=t.bundle_identifier AND r.revision=t.desired_revision
    JOIN public.mdm_enrolments e ON e.id=t.enrolment_id AND e.enabled AND NOT e.checked_out
    JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=t.authentication_generation
    WHERE t.intent_id=target_intent AND NOT t.ddm_conflict
$$;
REVOKE ALL ON FUNCTION public.mdm_app_config_material(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mdm_app_config_material(uuid) TO brewmdm_app;

-- Conservative veto only. The writer still resolves current membership,
-- including ambiguous or stale dynamic facts, before changing intent.
CREATE FUNCTION public.app_config_still_covered(subject uuid, bundle text) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.mdm_app_config_assignments a
        LEFT JOIN public.device_groups g ON g.id=a.group_id
        WHERE a.bundle_identifier=bundle AND a.removed_at IS NULL AND (a.enrolment_id=subject
            OR EXISTS (SELECT 1 FROM public.device_group_enrolment_memberships m
                WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.enrolment_id=subject)
            OR EXISTS (SELECT 1 FROM public.device_group_memberships m
                JOIN public.mdm_agent_device_correlations c ON c.agent_device_id=m.endpoint_id
                JOIN public.mdm_enrolments e ON e.device_channel_id=c.device_channel_id
                WHERE m.group_id=g.id AND m.revision=g.current_revision AND e.id=subject)))
$$;
REVOKE ALL ON FUNCTION public.app_config_still_covered(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_config_still_covered(uuid,text) TO brewmdm_app;
CREATE FUNCTION public.guard_app_config_command() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF (NEW.revision IS NULL AND public.app_config_still_covered(NEW.enrolment_id,NEW.bundle_identifier))
       OR NOT EXISTS (SELECT 1 FROM public.mdm_app_config_targets t
        JOIN public.mdm_enrolment_queue q ON q.enrolment_id=t.enrolment_id AND q.id=NEW.queue_id
        JOIN public.mdm_commands c ON c.id=q.command_id AND c.request_type='Settings'
          AND c.raw_payload=convert_to('BREWMDM-SEALED:ApplicationConfiguration','UTF8')
        JOIN public.mdm_enrolments e ON e.id=t.enrolment_id AND e.enabled AND NOT e.checked_out
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=t.authentication_generation
        WHERE t.intent_id=NEW.intent_id AND NOT t.ddm_conflict AND t.enrolment_id=NEW.enrolment_id
          AND t.authentication_generation=NEW.authentication_generation AND t.bundle_identifier=NEW.bundle_identifier
          AND t.desired_revision IS NOT DISTINCT FROM NEW.revision) THEN
        RAISE EXCEPTION 'app configuration intent mismatch' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_app_config_command() FROM PUBLIC;
CREATE TRIGGER mdm_app_config_command_guard BEFORE INSERT ON public.mdm_app_config_commands
    FOR EACH ROW EXECUTE FUNCTION public.guard_app_config_command();

-- Re-evaluation updates this row even when the materialised roster did not
-- move. Keep the exit token on fresh false renewals, never through unknown.
CREATE TABLE public.device_group_enrolment_verdicts (
    group_id uuid NOT NULL,
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    group_revision bigint NOT NULL,
    rule_digest bytea NOT NULL CHECK (octet_length(rule_digest)=32),
    verdict text NOT NULL CHECK (verdict IN ('true','false','unknown')),
    evaluated_at timestamptz NOT NULL CHECK (isfinite(evaluated_at)),
    valid_until timestamptz NOT NULL,
    exit_id uuid UNIQUE,
    PRIMARY KEY (group_id,enrolment_id),
    FOREIGN KEY (group_id,group_revision) REFERENCES public.device_group_revisions ON DELETE CASCADE,
    CHECK (verdict='unknown' OR valid_until>evaluated_at),
    CHECK (exit_id IS NULL OR verdict='false')
);
REVOKE ALL ON public.device_group_enrolment_verdicts FROM PUBLIC;
GRANT SELECT, INSERT (group_id,enrolment_id,authentication_generation,group_revision,rule_digest,verdict,evaluated_at,valid_until),
    UPDATE (authentication_generation,group_revision,rule_digest,verdict,evaluated_at,valid_until)
    ON public.device_group_enrolment_verdicts TO brewmdm_app;
-- A rule write ends the occurrence, even when an editor restores identical
-- JSON before the next scheduled evaluation. These are current projections,
-- not the append-only evaluation or command receipts. The next publication
-- upserts a new baseline. Roster-only writes do not touch the rule.
CREATE FUNCTION public.invalidate_group_verdicts() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    DELETE FROM public.device_group_enrolment_verdicts
    WHERE group_id=CASE WHEN TG_OP='DELETE' THEN OLD.group_id ELSE NEW.group_id END;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.invalidate_group_verdicts() FROM PUBLIC;
CREATE TRIGGER device_group_rule_occurrence AFTER INSERT OR UPDATE OF rule OR DELETE ON public.device_group_rules
    FOR EACH ROW EXECUTE FUNCTION public.invalidate_group_verdicts();

CREATE FUNCTION public.derive_group_exit() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    -- The evaluator already holds the rule lock. Serialise other publishers
    -- with replacement as well, including a first verdict for this subject.
    PERFORM 1 FROM public.device_group_rules r WHERE r.group_id=NEW.group_id
        AND r.updated_at<=NEW.evaluated_at AND sha256(convert_to(r.rule::text,'UTF8'))=NEW.rule_digest
        FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'missing or changed group rule' USING ERRCODE='check_violation';
    END IF;
    NEW.exit_id := NULL;
    IF TG_OP='UPDATE' THEN
        IF NEW.evaluated_at < OLD.evaluated_at THEN
            RAISE EXCEPTION 'older verdict' USING ERRCODE='check_violation';
        END IF;
        IF NEW.verdict='false' AND NEW.authentication_generation=OLD.authentication_generation
           AND NEW.rule_digest=OLD.rule_digest AND NEW.valid_until>clock_timestamp()
           AND OLD.valid_until>NEW.evaluated_at AND OLD.valid_until>clock_timestamp() THEN
            NEW.exit_id := CASE WHEN OLD.verdict='true' THEN gen_random_uuid() ELSE OLD.exit_id END;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.derive_group_exit() FROM PUBLIC;
CREATE TRIGGER device_group_verdict_transition BEFORE INSERT OR UPDATE ON public.device_group_enrolment_verdicts
    FOR EACH ROW EXECUTE FUNCTION public.derive_group_exit();

-- Not a foreign key to mutable evidence: replacement must invalidate the
-- check, never block re-evaluation or turn a dynamic check into a static one.
ALTER TABLE public.mdm_managed_app_removal_checks
    ADD COLUMN dynamic_group_id uuid,
    ADD COLUMN dynamic_exit_id uuid,
    ADD CONSTRAINT removal_dynamic_source CHECK ((dynamic_group_id IS NULL)=(dynamic_exit_id IS NULL));
CREATE VIEW public.mdm_current_dynamic_removal_checks AS
    SELECT c.queue_id,v.group_id,v.group_revision,v.rule_digest,v.evaluated_at,v.valid_until,v.exit_id
    FROM public.mdm_managed_app_removal_checks c
    JOIN public.mdm_enrolment_queue q ON q.id=c.queue_id
    JOIN public.device_group_enrolment_verdicts v ON v.group_id=c.dynamic_group_id AND v.exit_id=c.dynamic_exit_id
        AND v.enrolment_id=q.enrolment_id AND v.authentication_generation=c.authentication_generation
    JOIN public.device_groups g ON g.id=v.group_id AND g.current_revision=v.group_revision
    JOIN public.device_group_rules r ON r.group_id=g.id AND r.updated_at<=v.evaluated_at
        AND sha256(convert_to(r.rule::text,'UTF8'))=v.rule_digest
    JOIN public.mdm_enrolments e ON e.id=q.enrolment_id AND e.enabled AND NOT e.checked_out
    JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=v.authentication_generation
    WHERE v.verdict='false' AND v.evaluated_at<=clock_timestamp() AND v.valid_until>clock_timestamp();
GRANT SELECT ON public.mdm_current_dynamic_removal_checks TO brewmdm_app;

-- A producer supplies independently verified staging and proposal evidence.
-- Preserve the private 266 columns. No ordinary claim, challenge or session
-- is upgraded in place. Compare the entire selection again on completion.
CREATE FUNCTION public.reader_selection_current(s public.device_reader_stage) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.mdm_profile_assignments a
        JOIN public.mdm_profile_route_actions x ON x.assignment_id=a.id AND x.generation=a.generation
        JOIN public.mdm_profile_intent_receipts i ON i.assignment_id=a.id AND i.generation=a.generation
        JOIN public.mdm_profiles p ON p.id=a.desired_profile_id
        JOIN public.mdm_enrolments e ON e.id=a.enrolment_id AND e.enrolment_type='device' AND e.user_channel_id IS NULL
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='macos'
        WHERE a.id=s.assignment_id AND a.generation=s.assignment_generation AND a.desired_present
          AND a.desired_route='declarative' AND a.desired_profile_id=s.profile_id
          AND a.transition_state='effective' AND a.effective_profile_id=s.profile_id AND a.effective_route='declarative'
          AND x.id=s.apply_action_id AND x.action='declarative_apply' AND x.profile_id=s.profile_id
          AND i.id=s.intent_receipt_id AND i.desired_present AND i.desired_profile_id=s.profile_id
          AND p.raw_sha256=s.raw_sha256 AND p.profile_uuid=s.payload_uuid
          AND e.id=s.enrolment_id AND e.enabled AND NOT e.checked_out
          AND d.authentication_generation=s.authentication_generation)
$$;
REVOKE ALL ON FUNCTION public.reader_selection_current(public.device_reader_stage) FROM PUBLIC;

CREATE FUNCTION public.stage_reader_pair(claim uuid, previous_occurrence uuid, selection public.device_reader_stage)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF selection IS DISTINCT FROM NULL AND NOT public.reader_selection_current(selection) THEN RETURN false; END IF;
    UPDATE public.device_enrollment_claims c SET reader_stage=selection
        WHERE c.id=claim AND c.status='approved'
          AND (c.reader_stage).occurrence_id IS NOT DISTINCT FROM previous_occurrence;
    RETURN FOUND;
END;
$$;
CREATE FUNCTION public.reader_pair_pin(claim uuid, challenge uuid)
RETURNS public.device_reader_stage LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT c.reader_stage FROM public.device_enrollment_claims c
    WHERE c.id=claim AND c.reader_stage IS DISTINCT FROM NULL AND public.reader_stage_authorized(c)
      AND public.reader_selection_current(c.reader_stage)
      AND (challenge IS NULL OR EXISTS (SELECT 1 FROM public.device_authentication_challenges h
           WHERE h.id=challenge AND h.proposal_kind='reader-pair-v1' AND h.status='pending'
             AND h.expires_at>clock_timestamp() AND h.reader_occurrence_id=(c.reader_stage).occurrence_id))
$$;
-- A stale or withdrawn paired challenge still cannot be redeemed as ordinary.
CREATE FUNCTION public.is_reader_pair_challenge(challenge uuid, endpoint uuid, reserved_key uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT h.proposal_kind='reader-pair-v1' FROM public.device_authentication_challenges h
    WHERE h.id=challenge AND h.device_id=endpoint AND h.key_id=reserved_key
$$;
REVOKE ALL ON FUNCTION public.is_reader_pair_challenge(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_reader_pair_challenge(uuid,uuid,uuid) TO brewmdm_app;
CREATE FUNCTION public.issue_reader_pair_challenge(claim uuid, occurrence uuid, challenge uuid,
    challenge_hash bytea, proposal_hash bytea, issued timestamptz, expires timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO public.device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,
        platform,homebrew_prefix,purpose,status,issued_at,expires_at,proposal_kind,reader_occurrence_id)
    SELECT challenge,c.reserved_device_id,c.reserved_key_id,challenge_hash,proposal_hash,'macos','/opt/homebrew',
        'claim-consumption','pending',issued,expires,'reader-pair-v1',occurrence
    FROM public.device_enrollment_claims c WHERE c.id=claim AND (c.reader_stage).occurrence_id=occurrence
        AND public.reader_selection_current(c.reader_stage);
    RETURN FOUND;
END;
$$;
-- The deferred check reads the private occurrence pin at commit, after the
-- producer has returned. Keep that read inside the existing trigger (fixed
-- pg_catalog search path, no public EXECUTE), not a column grant to callers.
ALTER FUNCTION public.confirm_reader_consumption() SECURITY DEFINER;

-- Only after the caller has authenticated the proposal, locked the claim,
-- checked live installation and written the fresh session and receipt.
CREATE FUNCTION public.complete_reader_pair(claim uuid, challenge uuid, selection public.device_reader_stage)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF selection IS NOT DISTINCT FROM NULL OR selection IS DISTINCT FROM public.reader_pair_pin(claim,challenge) THEN
        RAISE EXCEPTION 'reader selection changed' USING ERRCODE='check_violation';
    END IF;
    INSERT INTO public.device_reader_associations(instance_id,device_id,key_id,claim_id,challenge_id,
        occurrence_id,enrolment_id,authentication_generation)
    SELECT selection.instance_id,c.reserved_device_id,c.reserved_key_id,c.id,challenge,
        selection.occurrence_id,selection.enrolment_id,selection.authentication_generation
    FROM public.device_enrollment_claims c WHERE c.id=claim AND c.reader_stage IS NOT DISTINCT FROM selection;
    IF NOT FOUND THEN RAISE EXCEPTION 'reader claim changed' USING ERRCODE='check_violation'; END IF;
    UPDATE public.device_authentication_challenges h SET status='consumed',consumed_at=c.consumed_at
        FROM public.device_enrollment_claims c WHERE c.id=claim AND h.id=challenge AND h.status='pending';
    IF NOT FOUND THEN RAISE EXCEPTION 'reader challenge changed' USING ERRCODE='check_violation'; END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.stage_reader_pair(uuid,uuid,public.device_reader_stage),
    public.reader_pair_pin(uuid,uuid),public.issue_reader_pair_challenge(uuid,uuid,uuid,bytea,bytea,timestamptz,timestamptz),
    public.complete_reader_pair(uuid,uuid,public.device_reader_stage) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.stage_reader_pair(uuid,uuid,public.device_reader_stage),
    public.reader_pair_pin(uuid,uuid),public.issue_reader_pair_challenge(uuid,uuid,uuid,bytea,bytea,timestamptz,timestamptz),
    public.complete_reader_pair(uuid,uuid,public.device_reader_stage) TO brewmdm_app;

-- Equality probe, never discovery. The producer must hold the endpoint and
-- channel fences and run setupbinding.Probe in a fresh statement snapshot.
CREATE FUNCTION public.reader_pair_matches(endpoint uuid, enrolment uuid, generation uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.device_reader_associations a
        JOIN public.brewmdm_instance_identity i ON i.instance_id=a.instance_id
        JOIN public.managed_endpoints m ON m.id=a.device_id AND m.status='active' AND m.platform='macos'
        JOIN public.mdm_enrolments e ON e.id=a.enrolment_id AND e.enabled AND NOT e.checked_out
            AND e.enrolment_type='device' AND e.user_channel_id IS NULL
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=a.authentication_generation
        JOIN public.mdm_agent_device_correlations c ON c.device_channel_id=d.device_channel_id
            AND c.agent_device_id=a.device_id AND c.status='verified'
        JOIN public.mdm_enrolment_validation_target target ON target.enrolment_id=e.id AND target.platform='macos'
        JOIN public.mdm_activation_lock_authentications w ON w.device_channel_id=d.device_channel_id AND w.authentication_generation=d.authentication_generation
        JOIN public.mdm_issued_access_rights rights ON rights.enrolment_id=e.id
        WHERE a.device_id=endpoint AND a.enrolment_id=enrolment AND a.authentication_generation=generation
          AND NOT EXISTS (SELECT 1 FROM public.mdm_retirement_enrolments r WHERE r.enrolment_id=e.id
              AND NOT EXISTS (SELECT 1 FROM public.mdm_device_channel_reinstatements b WHERE b.retirement_id=r.retirement_id))
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other WHERE other.agent_device_id=a.device_id
              AND other.id<>c.id AND other.status IN ('verified','high')))
$$;
REVOKE ALL ON FUNCTION public.reader_pair_matches(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reader_pair_matches(uuid,uuid,uuid) TO brewmdm_app;

-- The original challenge carries the immutable pair for its session. Never
-- widen an ordinary set by union with a new reader.
CREATE FUNCTION public.policy_reader_tier(tokens text[]) RETURNS text LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
    SELECT CASE
    WHEN tokens=ARRAY['local-homebrew-writes-reader/v1','managed-scripts-reader/v3','upgrade-safety-reader/v1',
        'version-ceilings-enforcement/v1','version-locking-visibility/v1'] THEN 'scripts'
    WHEN tokens=ARRAY['local-homebrew-writes-reader/v1','upgrade-safety-reader/v1','version-locking-projection-reader/v1',
        'version-locking-visibility/v1'] THEN 'projection'
    WHEN tokens=array_remove(ARRAY[
        CASE WHEN 'local-homebrew-writes-reader/v1'=ANY(tokens) THEN 'local-homebrew-writes-reader/v1' END,
        'managed-scripts-reader/v2','managed-tap-trust-reader/v2',
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END,
        CASE WHEN 'version-locking-visibility/v1'=ANY(tokens) THEN 'version-locking-visibility/v1' END],NULL) THEN 'tap'
    WHEN tokens=array_remove(ARRAY[
        CASE WHEN 'managed-scripts-reader/v2'=ANY(tokens) THEN 'managed-scripts-reader/v2' END,
        CASE WHEN 'managed-tap-trust-reader/v1'=ANY(tokens) THEN 'managed-tap-trust-reader/v1' END,
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END],NULL)
      OR tokens=array_remove(ARRAY[
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END,
        'version-locking-visibility/v1'],NULL)
      OR tokens=array_remove(ARRAY['local-homebrew-writes-reader/v1',
        CASE WHEN 'managed-scripts-reader/v2'=ANY(tokens) THEN 'managed-scripts-reader/v2' END,
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END,
        CASE WHEN 'version-locking-visibility/v1'=ANY(tokens) THEN 'version-locking-visibility/v1' END],NULL) THEN 'ordinary'
    END
$$;
REVOKE ALL ON FUNCTION public.policy_reader_tier(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.policy_reader_tier(text[]) TO brewmdm_app;
ALTER TABLE public.device_authentication_challenges DROP CONSTRAINT device_authentication_challenges_reader_capabilities_check,
    ADD CONSTRAINT device_authentication_challenges_reader_capabilities_check CHECK (public.policy_reader_tier(reader_capabilities) IS NOT NULL);
ALTER TABLE public.device_sessions DROP CONSTRAINT device_sessions_reader_capabilities_check,
    ADD CONSTRAINT device_sessions_reader_capabilities_check CHECK (public.policy_reader_tier(reader_capabilities) IS NOT NULL);

CREATE FUNCTION public.guard_policy_reader() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    tier text := public.policy_reader_tier(NEW.reader_capabilities);
BEGIN
    IF TG_TABLE_NAME='device_authentication_challenges' THEN
        IF tier IN ('tap','projection') THEN
            IF TG_OP='UPDATE' AND (NEW.setup_enrolment_id,NEW.setup_authentication_generation)
                IS DISTINCT FROM (OLD.setup_enrolment_id,OLD.setup_authentication_generation) THEN
                RAISE EXCEPTION 'immutable reader pair' USING ERRCODE='check_violation';
            END IF;
            IF TG_OP='INSERT' AND NOT public.reader_pair_matches(NEW.device_id,NEW.setup_enrolment_id,NEW.setup_authentication_generation) THEN
                RAISE EXCEPTION 'missing reader pair' USING ERRCODE='check_violation';
            END IF;
        END IF;
        IF tier IN ('tap','projection','scripts') AND NEW.purpose<>'device-session' THEN
            RAISE EXCEPTION 'session readers only' USING ERRCODE='check_violation';
        END IF;
    ELSIF tier IN ('tap','projection','scripts') THEN
        -- Rotation is a valid ordinary issuance source, not reader proof.
        -- The issuer consumes the challenge after inserting the session.
        IF NOT EXISTS (SELECT 1 FROM public.device_authentication_challenges c
            WHERE c.id=NEW.authentication_challenge_id AND c.purpose='device-session'
              AND c.device_id=NEW.device_id AND c.key_id=NEW.key_id
              AND c.reader_capabilities=NEW.reader_capabilities
              AND ((TG_WHEN='BEFORE' AND c.status='pending') OR (c.status='consumed' AND c.consumed_at IS NOT NULL))
              AND (tier='scripts' OR public.reader_pair_matches(c.device_id,c.setup_enrolment_id,c.setup_authentication_generation))) THEN
            RAISE EXCEPTION 'missing matching reader challenge'
                USING ERRCODE='check_violation', CONSTRAINT='reader_session_binding';
        END IF;
    ELSIF EXISTS (SELECT 1 FROM public.device_authentication_challenges c WHERE c.id=NEW.authentication_challenge_id
        AND public.policy_reader_tier(c.reader_capabilities) IN ('tap','projection','scripts')) THEN
        RAISE EXCEPTION 'session reader mismatch' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_policy_reader() FROM PUBLIC;
CREATE TRIGGER reader_challenge_binding BEFORE INSERT OR UPDATE OF setup_enrolment_id,setup_authentication_generation
    ON public.device_authentication_challenges FOR EACH ROW EXECUTE FUNCTION public.guard_policy_reader();
CREATE TRIGGER reader_session_binding BEFORE INSERT ON public.device_sessions
    FOR EACH ROW EXECUTE FUNCTION public.guard_policy_reader();
CREATE CONSTRAINT TRIGGER reader_session_consumption AFTER INSERT ON public.device_sessions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (public.policy_reader_tier(NEW.reader_capabilities) IN ('tap','projection','scripts'))
    EXECUTE FUNCTION public.guard_policy_reader();

-- Under the fleet setting lock the administrator explicitly accepts the
-- local-write exclusion. A withdrawal still requires signed empty intent.
-- A commissioned exclusion survives endpoint deletion, like its pair; only
-- verified teardown can release it. Never infer teardown from lost contact.
CREATE TABLE public.tap_reader_intents (
    instance_id uuid NOT NULL,
    device_id uuid NOT NULL,
    PRIMARY KEY (instance_id,device_id),
    FOREIGN KEY (instance_id,device_id) REFERENCES public.device_reader_associations,
    approved_by_user_id uuid NOT NULL REFERENCES public.users(id),
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    withdrawn_at timestamptz,
    first_effective_revision bigint CHECK (first_effective_revision>0),
    teardown_verified_at timestamptz,
    CHECK (teardown_verified_at IS NULL OR (first_effective_revision IS NOT NULL AND withdrawn_at IS NOT NULL))
);
REVOKE ALL ON public.tap_reader_intents FROM PUBLIC;
GRANT SELECT, INSERT (instance_id,device_id,approved_by_user_id),UPDATE (withdrawn_at,teardown_verified_at)
    ON public.tap_reader_intents TO brewmdm_app;
CREATE FUNCTION public.guard_tap_intent() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.teardown_verified_at IS NOT NULL OR (OLD.withdrawn_at IS NOT NULL AND NEW.withdrawn_at IS DISTINCT FROM OLD.withdrawn_at)
       OR (OLD.first_effective_revision IS NOT NULL AND NEW.first_effective_revision IS DISTINCT FROM OLD.first_effective_revision) THEN
        RAISE EXCEPTION 'cannot reset tap commissioning' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_tap_intent() FROM PUBLIC;
CREATE TRIGGER tap_intent_history BEFORE UPDATE ON public.tap_reader_intents FOR EACH ROW EXECUTE FUNCTION public.guard_tap_intent();

-- Backstop the settings writer. The writer and tap producer must still
-- serialise the missing-row case using the existing fleet settings lock.
CREATE FUNCTION public.guard_tap_exclusion() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.key='homebrew.allowLocalWrites' AND NEW.value<>'true'::jsonb AND EXISTS (
        SELECT 1 FROM public.tap_reader_intents WHERE first_effective_revision IS NOT NULL AND teardown_verified_at IS NULL) THEN
        RAISE EXCEPTION 'commissioned tap reader' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_tap_exclusion() FROM PUBLIC;
CREATE TRIGGER tap_reader_fleet_exclusion BEFORE INSERT OR UPDATE ON public.runtime_settings
    FOR EACH ROW EXECUTE FUNCTION public.guard_tap_exclusion();
CREATE FUNCTION public.guard_tap_mint() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF public.policy_reader_tier(NEW.reader_capabilities)='tap' AND (
        NOT EXISTS (SELECT 1 FROM public.tap_reader_intents t JOIN public.brewmdm_instance_identity i USING(instance_id)
            WHERE t.device_id=NEW.device_id AND t.teardown_verified_at IS NULL
              AND (t.withdrawn_at IS NULL OR t.first_effective_revision IS NOT NULL))
        OR EXISTS (SELECT 1 FROM public.runtime_settings WHERE key='homebrew.allowLocalWrites' AND value<>'true'::jsonb)) THEN
        RAISE EXCEPTION 'tap mint requires fleet consent' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_tap_mint() FROM PUBLIC;
CREATE TRIGGER tap_reader_mint BEFORE INSERT ON public.device_sessions FOR EACH ROW EXECUTE FUNCTION public.guard_tap_mint();

-- The bundle is the sole signed head. The shared issuance row also records
-- an explicit empty script selection or a projection without an assignment.
-- Session references are historical coordinates, not retention blockers.
CREATE TABLE public.policy_reader_issuances (
    device_id uuid NOT NULL,
    effective_revision bigint NOT NULL,
    session_id uuid NOT NULL,
    instance_id uuid NOT NULL REFERENCES public.brewmdm_instance_identity(instance_id),
    tier text NOT NULL CHECK (tier IN ('tap','projection','scripts')),
    enrolment_id uuid,
    authentication_generation uuid,
    projection text CHECK (projection IN ('assigned','none','conflict')),
    PRIMARY KEY (device_id,effective_revision),
    FOREIGN KEY (device_id,effective_revision) REFERENCES public.policy_effective_bundles ON DELETE CASCADE,
    FOREIGN KEY (device_id,effective_revision) REFERENCES public.policy_delivery_records ON DELETE CASCADE,
    CHECK ((tier='projection')=(projection IS NOT NULL)),
    CHECK (num_nonnulls(enrolment_id,authentication_generation)=CASE WHEN tier='scripts' THEN 0 ELSE 2 END)
);
REVOKE ALL ON public.policy_reader_issuances FROM PUBLIC;
GRANT SELECT, INSERT ON public.policy_reader_issuances TO brewmdm_app;

CREATE FUNCTION public.current_script_reader(endpoint uuid, revision bigint) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.managed_script_readiness r
        JOIN public.managed_endpoints m ON m.id=r.device_id AND m.status='active' AND m.platform='macos'
        JOIN public.policy_device_heads h ON h.device_id=m.id AND h.highest_effective_revision=revision
        JOIN public.policy_effective_bundles b ON b.device_id=m.id AND b.effective_revision=revision
        JOIN public.policy_signing_roots k ON k.epoch=b.signing_epoch AND k.instance_id=r.instance_id AND k.state='active'
        WHERE r.device_id=endpoint AND r.first_acknowledged_at IS NOT NULL AND r.refused_at IS NULL AND r.reason IS NULL)
$$;
REVOKE ALL ON FUNCTION public.current_script_reader(uuid,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.current_script_reader(uuid,bigint) TO brewmdm_app;

CREATE FUNCTION public.guard_reader_issuance() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.device_sessions s
        JOIN public.device_authentication_challenges c ON c.id=s.authentication_challenge_id AND c.status='consumed'
        JOIN public.device_keys k ON k.device_id=s.device_id AND k.id=s.key_id AND k.status='active'
        JOIN public.policy_device_heads h ON h.device_id=s.device_id AND h.highest_effective_revision=NEW.effective_revision
        JOIN public.policy_effective_bundles b ON b.device_id=s.device_id AND b.effective_revision=h.highest_effective_revision
        JOIN public.policy_signing_roots r ON r.epoch=b.signing_epoch AND r.instance_id=NEW.instance_id AND r.state='active'
        JOIN public.policy_delivery_records d ON d.endpoint_id=b.device_id AND d.effective_revision=b.effective_revision
            AND d.baseline_revision=b.baseline_revision
        WHERE s.id=NEW.session_id AND s.device_id=NEW.device_id AND s.status='active'
          AND least(s.idle_expires_at,s.absolute_expires_at)>clock_timestamp()
          AND public.policy_reader_tier(s.reader_capabilities)=NEW.tier AND s.reader_capabilities=c.reader_capabilities
          AND b.reader_capability_set_digest IS NOT NULL AND NOT b.setup_delivery_preissued
          AND CASE WHEN NEW.tier='scripts' THEN public.current_script_reader(NEW.device_id,NEW.effective_revision)
              ELSE c.setup_enrolment_id=NEW.enrolment_id AND c.setup_authentication_generation=NEW.authentication_generation
                AND public.reader_pair_matches(NEW.device_id,NEW.enrolment_id,NEW.authentication_generation)
                AND EXISTS (SELECT 1 FROM public.policy_setup_deliveries p WHERE p.endpoint_id=b.device_id
                    AND p.effective_revision=b.effective_revision AND p.enrolment_id=NEW.enrolment_id
                    AND p.authentication_generation=NEW.authentication_generation) END) THEN
        RAISE EXCEPTION 'reader issuance not current' USING ERRCODE='check_violation';
    END IF;
    IF NEW.tier='projection' AND (NEW.projection='assigned') IS DISTINCT FROM EXISTS (
        SELECT 1 FROM public.version_lock_assignments a WHERE a.endpoint_id=NEW.device_id AND a.effective_revision=NEW.effective_revision) THEN
        RAISE EXCEPTION 'projection assignment mismatch' USING ERRCODE='check_violation';
    END IF;
    IF NEW.tier='tap' THEN
        IF EXISTS (SELECT 1 FROM public.runtime_settings WHERE key='homebrew.allowLocalWrites' AND value<>'true'::jsonb) THEN
            RAISE EXCEPTION 'fleet restriction forbids tap commissioning' USING ERRCODE='check_violation';
        END IF;
        UPDATE public.tap_reader_intents SET first_effective_revision=coalesce(first_effective_revision,NEW.effective_revision)
        WHERE instance_id=NEW.instance_id AND device_id=NEW.device_id AND teardown_verified_at IS NULL
          AND (withdrawn_at IS NULL OR first_effective_revision IS NOT NULL);
        IF NOT FOUND THEN RAISE EXCEPTION 'tap intent missing' USING ERRCODE='check_violation'; END IF;
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_reader_issuance() FROM PUBLIC;
CREATE TRIGGER policy_reader_issue AFTER INSERT ON public.policy_reader_issuances
    FOR EACH ROW EXECUTE FUNCTION public.guard_reader_issuance();

-- Retain v2 observations independently of v1 identity-bearing reports. The
-- consumer admits only strictly newer observations after verifying the exact
-- signed selection; retries read the existing row without changing receipt time.
CREATE TABLE public.tap_reader_reports (
    device_id uuid NOT NULL,
    effective_revision bigint NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL CHECK (state IN ('verified','unavailable')),
    applied_taps jsonb CHECK (jsonb_typeof(applied_taps)='array'),
    CHECK ((state='verified')=(applied_taps IS NOT NULL)),
    PRIMARY KEY (device_id,effective_revision,observed_at),
    FOREIGN KEY (device_id,effective_revision) REFERENCES public.policy_reader_issuances ON DELETE CASCADE
);
REVOKE ALL ON public.tap_reader_reports FROM PUBLIC;
GRANT SELECT, INSERT ON public.tap_reader_reports TO brewmdm_app;
CREATE FUNCTION public.guard_tap_reader_report() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.policy_reader_issuances i JOIN public.policy_device_heads h
            ON h.device_id=i.device_id AND h.highest_effective_revision=i.effective_revision
        WHERE i.device_id=NEW.device_id AND i.effective_revision=NEW.effective_revision AND i.tier='tap'
          AND public.reader_pair_matches(i.device_id,i.enrolment_id,i.authentication_generation)) THEN
        RAISE EXCEPTION 'tap report target changed' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_tap_reader_report() FROM PUBLIC;
CREATE TRIGGER tap_reader_report_binding BEFORE INSERT ON public.tap_reader_reports
    FOR EACH ROW EXECUTE FUNCTION public.guard_tap_reader_report();

-- Keep old administrator revisions inert. Only a newly authored non-root
-- revision can be used with the expiring v3 policy entry.
ALTER TABLE public.managed_script_revisions DROP CONSTRAINT managed_script_revisions_execution_context_check,
    ADD CONSTRAINT managed_script_revisions_execution_context_check CHECK (
        execution_context IN ('coordinator-root','signed-in-user') OR
        (execution_context='daemon-non-root' AND parameters='[]'::jsonb));
CREATE TABLE public.managed_script_permits (
    device_id uuid NOT NULL,
    effective_revision bigint NOT NULL,
    script_id uuid NOT NULL,
    source_id uuid NOT NULL,
    script_revision bigint NOT NULL CHECK (script_revision>0),
    -- Storage distinguishes library scripts from attribute definitions. The
    -- authenticated protocol purpose is mapped at the service boundary.
    purpose text NOT NULL CHECK (purpose IN ('library','attribute')),
    trigger_kind text NOT NULL CHECK (trigger_kind IN ('assignment','run-now','retry')),
    interval_seconds bigint CHECK (interval_seconds>0 AND trigger_kind='assignment'),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    definition_id uuid,
    value_type text CHECK (value_type IN ('string','integer','boolean','date-time')),
    CHECK ((trigger_kind='assignment')=(script_id=source_id)),
    CHECK (CASE WHEN purpose='attribute' THEN trigger_kind='assignment' AND interval_seconds IS NOT NULL AND definition_id IS NOT NULL AND value_type IS NOT NULL
        ELSE definition_id IS NULL AND value_type IS NULL END),
    PRIMARY KEY (device_id,effective_revision,script_id),
    FOREIGN KEY (device_id,effective_revision) REFERENCES public.policy_reader_issuances ON DELETE CASCADE
);
CREATE TABLE public.managed_script_attempts (
    device_id uuid NOT NULL,
    effective_revision bigint NOT NULL,
    script_id uuid NOT NULL,
    script_revision bigint NOT NULL,
    purpose text NOT NULL,
    run_id uuid NOT NULL,
    once_only boolean NOT NULL,
    started_at timestamptz NOT NULL CHECK (isfinite(started_at)),
    result_digest bytea NOT NULL,
    result_body bytea NOT NULL CHECK (octet_length(result_body)>0 AND sha256(result_body)=result_digest),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (device_id,run_id),
    FOREIGN KEY (device_id,effective_revision,script_id) REFERENCES public.managed_script_permits ON DELETE CASCADE
);
CREATE UNIQUE INDEX managed_script_once ON public.managed_script_attempts(device_id,script_id,script_revision) WHERE once_only;
CREATE INDEX managed_script_attempt_history ON public.managed_script_attempts(device_id,script_id,script_revision,started_at DESC);
REVOKE ALL ON public.managed_script_permits, public.managed_script_attempts FROM PUBLIC;
GRANT SELECT, INSERT ON public.managed_script_permits, public.managed_script_attempts TO brewmdm_app;

-- The service authenticates the original signed bytes and takes the existing
-- policy, device, publication and readiness fences before either write. A
-- retransmission compares run ID and exact evidence before attempting INSERT.
CREATE FUNCTION public.script_definition_current(source uuid, rev bigint, definition uuid, expected_type text)
RETURNS boolean LANGUAGE sql SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.custom_attribute_scripts a
        JOIN public.custom_attribute_definition_sets original ON original.id=a.set_id
        CROSS JOIN (SELECT * FROM public.custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1) latest
        WHERE a.definition_id=definition AND a.script_id=source AND a.revision=rev AND a.body IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM public.custom_attribute_scripts n WHERE n.definition_id=a.definition_id AND n.revision>a.revision)
          AND NOT definition=ANY(latest.admin_definition_ids)
          AND (convert_from(original.canonical_document,'UTF8')::jsonb->'definitions') @>
              jsonb_build_array(jsonb_build_object('definitionId',definition,'valueType',expected_type))
          AND (convert_from(latest.canonical_document,'UTF8')::jsonb->'definitions') @>
              jsonb_build_array(jsonb_build_object('definitionId',definition,'valueType',expected_type)))
$$;
REVOKE ALL ON FUNCTION public.script_definition_current(uuid,bigint,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.script_definition_current(uuid,bigint,uuid,text) TO brewmdm_app;
CREATE FUNCTION public.guard_script_permit() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT public.current_script_reader(NEW.device_id,NEW.effective_revision) OR NOT EXISTS (
        SELECT 1 FROM public.policy_reader_issuances i JOIN public.policy_effective_bundles b USING(device_id,effective_revision)
        WHERE i.device_id=NEW.device_id AND i.effective_revision=NEW.effective_revision AND i.tier='scripts'
          AND b.issued_at<NEW.expires_at AND clock_timestamp()<NEW.expires_at) THEN
        RAISE EXCEPTION 'script head unavailable' USING ERRCODE='check_violation';
    END IF;
    IF NEW.purpose='library' THEN
        IF NOT EXISTS (SELECT 1 FROM public.managed_script_revisions r JOIN public.managed_scripts s ON s.id=r.script_id
            WHERE r.script_id=NEW.source_id AND r.revision=NEW.script_revision AND r.execution_context='daemon-non-root'
              AND s.archived_at IS NULL AND s.latest_revision=r.revision)
           OR EXISTS (SELECT 1 FROM public.custom_attribute_scripts a WHERE a.script_id=NEW.source_id)
           OR (NEW.trigger_kind<>'assignment' AND NOT EXISTS (SELECT 1 FROM public.managed_script_run_requests q
               WHERE q.id=NEW.script_id AND q.device_id=NEW.device_id AND q.script_id=NEW.source_id
                 AND q.script_revision=NEW.script_revision AND q.origin=NEW.trigger_kind AND q.completed_at IS NULL
                 AND q.expires_at>=NEW.expires_at)) THEN
            RAISE EXCEPTION 'administrator script mismatch' USING ERRCODE='check_violation';
        END IF;
    ELSIF NOT public.script_definition_current(NEW.source_id,NEW.script_revision,NEW.definition_id,NEW.value_type)
        OR EXISTS (SELECT 1 FROM public.managed_scripts s WHERE s.id=NEW.source_id) THEN
        RAISE EXCEPTION 'attribute script mismatch' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_script_permit() FROM PUBLIC;
CREATE TRIGGER managed_script_permit_binding BEFORE INSERT ON public.managed_script_permits
    FOR EACH ROW EXECUTE FUNCTION public.guard_script_permit();
CREATE FUNCTION public.guard_script_attempt() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    SELECT p.interval_seconds IS NULL INTO NEW.once_only
        FROM public.managed_script_permits p JOIN public.policy_effective_bundles b USING(device_id,effective_revision)
        WHERE p.device_id=NEW.device_id AND p.effective_revision=NEW.effective_revision AND p.script_id=NEW.script_id
          AND p.script_revision=NEW.script_revision AND p.purpose=NEW.purpose
          AND NEW.started_at>=date_trunc('second',b.issued_at) AND NEW.started_at<p.expires_at
          AND NEW.started_at<=clock_timestamp()
          AND (p.trigger_kind='assignment' OR EXISTS (SELECT 1 FROM public.managed_script_run_requests q
              WHERE q.id=p.script_id AND q.completed_at IS NULL))
          AND CASE WHEN p.purpose='library' THEN EXISTS (SELECT 1 FROM public.managed_scripts s
              WHERE s.id=p.source_id AND s.archived_at IS NULL AND s.latest_revision=p.script_revision)
              ELSE public.script_definition_current(p.source_id,p.script_revision,p.definition_id,p.value_type) END;
    IF NOT FOUND OR NOT public.current_script_reader(NEW.device_id,NEW.effective_revision) THEN
        RAISE EXCEPTION 'stale or unissued script result' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_script_attempt() FROM PUBLIC;
CREATE TRIGGER managed_script_attempt_binding BEFORE INSERT ON public.managed_script_attempts
    FOR EACH ROW EXECUTE FUNCTION public.guard_script_attempt();
