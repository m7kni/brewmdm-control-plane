-- brewmdm-migration: 267
-- from-digest: dc57a915cbe8daaaccaf863ae8fb398419733715b758cdac942b428785d26f31
-- to-digest: 744b339a576ffd37bb584c0b16e9f1a6d5ea796ecf96d47e55da2988ba2ab521
-- The build-specific preview is not a publication in the earlier authoring
-- catalogue. Keep only the reviewed inputs, not the roster or display names.
CREATE FUNCTION public.valid_patcher_reviewed_titles(titles jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
    SELECT CASE WHEN jsonb_typeof(titles) <> 'array' THEN false ELSE (
        SELECT count(*) = count(DISTINCT title->>'itemId')
           AND count(*) = count(DISTINCT title->>'patcherLabel')
           AND count(*) = count(DISTINCT lower((title->>'targetBundleIdentifier') COLLATE "C"))
           AND coalesce(bool_and((
               jsonb_typeof(title) = 'object'
               AND title - ARRAY['itemId','patcherLabel','targetBundleIdentifier','publisherTeamId','install'] = '{}'::jsonb
               AND jsonb_typeof(title->'itemId') = 'string'
               AND (title->>'itemId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
               AND title->>'itemId' <> '00000000-0000-0000-0000-000000000000'
               AND jsonb_typeof(title->'patcherLabel') = 'string' AND title->>'patcherLabel' <> ''
               AND jsonb_typeof(title->'targetBundleIdentifier') = 'string' AND title->>'targetBundleIdentifier' <> ''
               AND jsonb_typeof(title->'publisherTeamId') = 'string' AND title->>'publisherTeamId' <> ''
               AND title->>'install' IN ('update','require','offer')
           ) IS TRUE), true)
        FROM jsonb_array_elements(titles) AS entries(title)
    ) END
$$;
REVOKE ALL ON FUNCTION public.valid_patcher_reviewed_titles(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.valid_patcher_reviewed_titles(jsonb) TO brewmdm_app;

-- Pre-existing includes have no reviewed digest. Keep them withdrawable but
-- never infer consent. Replacement (including renewed consent) is a new row.
ALTER TABLE public.third_party_patcher_rollout_assignments
    DROP CONSTRAINT third_party_patcher_rollout_effect_check,
    ALTER COLUMN publication_policy SET DEFAULT 'fixed',
    ADD COLUMN reviewed_release text,
    ADD COLUMN reviewed_installer_sha256 bytea,
    ADD COLUMN reviewed_content_sha256 bytea,
    ADD COLUMN reviewed_preferences_sha256 bytea,
    ADD COLUMN ignore_external_drives boolean,
    ADD COLUMN reviewed_titles jsonb,
    ADD CONSTRAINT third_party_patcher_rollout_effect_check CHECK (
        CASE WHEN reviewed_content_sha256 IS NULL THEN
            num_nonnulls(reviewed_release, reviewed_installer_sha256, reviewed_preferences_sha256,
                         ignore_external_drives, reviewed_titles) = 0 AND (
                (effect = 'exclude' AND publication_policy IS NULL AND publication IS NULL)
                OR (effect = 'include' AND (
                    (publication_policy = 'follow-published' AND publication IS NULL)
                    OR (publication_policy = 'fixed' AND publication IS NOT NULL)
                ))
            )
        ELSE (
            effect = 'include' AND publication IS NULL AND publication_policy IN ('fixed','follow-published')
            AND reviewed_release COLLATE "C" ~ '^[0-9]+([.][0-9]+)+-[0-9]+$'
            AND octet_length(reviewed_installer_sha256) = 32
            AND octet_length(reviewed_content_sha256) = 32
            AND octet_length(reviewed_preferences_sha256) = 32
            AND ignore_external_drives IS NOT NULL
            AND public.valid_patcher_reviewed_titles(reviewed_titles)
        ) IS TRUE END
    );

CREATE FUNCTION public.require_patcher_rollout_consent() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.effect = 'include' AND NEW.reviewed_content_sha256 IS NULL THEN
        RAISE EXCEPTION 'patcher rollout requires reviewed content'
            USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_rollout_consent';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.require_patcher_rollout_consent() FROM PUBLIC;
CREATE TRIGGER third_party_patcher_rollout_consent
    BEFORE INSERT ON public.third_party_patcher_rollout_assignments
    FOR EACH ROW EXECUTE FUNCTION public.require_patcher_rollout_consent();

-- Keep the sealed final InstallProfile payload per send attempt. Queue
-- ownership identifies the enrolment and command even on a deferred retry
-- without a profile delivery row. No prior send is backfilled.
CREATE TABLE public.mdm_profile_dispatch_files (
    queue_id uuid NOT NULL REFERENCES public.mdm_enrolment_queue(id) ON DELETE CASCADE,
    attempt integer NOT NULL CHECK (attempt > 0),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    PRIMARY KEY (queue_id, attempt)
);
REVOKE ALL ON public.mdm_profile_dispatch_files FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_profile_dispatch_files TO brewmdm_app;

CREATE FUNCTION public.guard_mdm_profile_dispatch_file() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM 1 FROM public.mdm_enrolment_queue q
        JOIN public.mdm_commands c ON c.id = q.command_id
        WHERE q.id = NEW.queue_id AND q.attempts = NEW.attempt
          AND q.state = 'in_flight' AND q.sent_at IS NOT NULL
          AND c.request_type = 'InstallProfile'
        FOR UPDATE OF q;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'profile file requires the current InstallProfile dispatch'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_profile_dispatch_files_current_attempt';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_mdm_profile_dispatch_file() FROM PUBLIC;
CREATE TRIGGER mdm_profile_dispatch_files_current_attempt
    BEFORE INSERT ON public.mdm_profile_dispatch_files
    FOR EACH ROW EXECUTE FUNCTION public.guard_mdm_profile_dispatch_file();
