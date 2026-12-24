-- brewmdm-migration: 254
-- from-digest: 5680994945bd5ff5a27f26520046afeab6e10fec0ab934fa4bc46a101821c7d4
-- to-digest: 2910d29b95ecbe25726f5e5f3a4f2b4b87a2b23709803351f26a172451b05d10
-- #379: grant-audit columns for signed, expiring offline mirror artefact
-- admission grants. All four columns are jointly NULL (refused decisions and
-- legacy 204 admissions) or jointly NOT NULL (admitted signed grants with
-- lifetime strictly positive and at most 15 minutes).
ALTER TABLE public.mirror_artefact_admission_decisions
    ADD COLUMN grant_signing_key_epoch bigint REFERENCES public.policy_signing_roots (epoch),
    ADD COLUMN grant_issued_at timestamptz CHECK (grant_issued_at IS NULL OR isfinite(grant_issued_at)),
    ADD COLUMN grant_expires_at timestamptz CHECK (grant_expires_at IS NULL OR isfinite(grant_expires_at)),
    ADD COLUMN grant_digest bytea CHECK (grant_digest IS NULL OR octet_length(grant_digest) = 32),
    ADD CONSTRAINT mirror_artefact_admission_decisions_grant_presence_check CHECK (
        (grant_signing_key_epoch IS NULL) = (grant_issued_at IS NULL)
        AND (grant_signing_key_epoch IS NULL) = (grant_expires_at IS NULL)
        AND (grant_signing_key_epoch IS NULL) = (grant_digest IS NULL)
    ),
    ADD CONSTRAINT mirror_artefact_admission_decisions_grant_admitted_check CHECK (
        grant_signing_key_epoch IS NULL OR decision = 'admitted'
    ),
    ADD CONSTRAINT mirror_artefact_admission_decisions_grant_lifetime_check CHECK (
        grant_expires_at IS NULL OR (
            grant_expires_at > grant_issued_at
            AND grant_expires_at <= grant_issued_at + interval '15 minutes'
        )
    );

-- #3338: direct per-device Apps and Books assignment, mirroring
-- mdm_apps_books_group_assignments. Rows are retired with removed_at, never
-- deleted, so assignment history stays.
CREATE TABLE mdm_apps_books_enrolment_assignments (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units (id),
    adam_id text NOT NULL CHECK (adam_id <> ''),
    pricing_param text NOT NULL CHECK (pricing_param <> ''),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id),
    assigned_by_user_id uuid NOT NULL REFERENCES users (id),
    assigned_at timestamptz NOT NULL CHECK (isfinite(assigned_at)),
    removed_at timestamptz CHECK (removed_at IS NULL OR isfinite(removed_at)),
    install_mode text NOT NULL DEFAULT 'required' CHECK (install_mode IN ('required', 'optional')),
    remove_on_unassign boolean NOT NULL DEFAULT false,
    remove_on_unenroll boolean NOT NULL DEFAULT false,
    CHECK (removed_at IS NULL OR removed_at >= assigned_at)
);
CREATE UNIQUE INDEX mdm_apps_books_enrolment_assignments_active_idx
    ON mdm_apps_books_enrolment_assignments (unit_id, adam_id, pricing_param, enrolment_id) WHERE removed_at IS NULL;
CREATE INDEX mdm_apps_books_enrolment_assignments_enrolment_idx
    ON mdm_apps_books_enrolment_assignments (enrolment_id) WHERE removed_at IS NULL;
REVOKE ALL ON mdm_apps_books_enrolment_assignments FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_apps_books_enrolment_assignments TO brewmdm_app;
GRANT UPDATE (removed_at) ON mdm_apps_books_enrolment_assignments TO brewmdm_app;

-- #2522: per-device latest ADE enrolment refusal. One row per
-- (server_id, serial_number), written only after a refused transaction rolls
-- back and only when local attribution was already proved. Deliberately carries
-- no foreign key to mdm_ade_sync_state (so a dead-bridge refusal never waits on
-- a running sync's FOR UPDATE lock) or mdm_ade_devices (so full-refetch deletes
-- never fail). Never an enrolment or admission input.
CREATE TABLE mdm_ade_device_refusals (
    server_id varchar(255) NOT NULL CHECK (octet_length(server_id) BETWEEN 1 AND 255),
    serial_number varchar(127) NOT NULL CHECK (octet_length(serial_number) BETWEEN 1 AND 127 AND serial_number ~ '^[!-~]+$'),
    stage text NOT NULL CHECK (stage IN ('enroll', 'scep', 'authenticate', 'activate')),
    cause text NOT NULL CHECK (cause IN (
        'request-cancelled',
        'minimum-os-version-unavailable',
        'minimum-os-update-not-supported',
        'minimum-os-update-device-unavailable',
        'minimum-os-catalogue-unavailable',
        'minimum-os-no-eligible-release',
        'minimum-os-update-required',
        'minimum-os-check-unavailable',
        'minimum-os-assignment-unavailable',
        'platform-sso-continuation-invalid',
        'platform-sso-continuation-refused',
        'platform-sso-challenge-outstanding',
        'platform-sso-assignment-changed',
        'platform-sso-unavailable',
        'push-inputs-invalid',
        'push-custody-changed',
        'push-certificate-not-current',
        'identifier-generation-failed',
        'issuer-dependencies-invalid',
        'issuer-signer-missing',
        'issuer-configuration-invalid',
        'issuer-push-certificate-invalid',
        'issuer-signing-chain-invalid',
        'issuer-not-ready',
        'assignment-input-invalid',
        'device-not-assigned',
        'assignment-profile-invalid',
        'assignment-platform-mismatch',
        'device-platform-unknown',
        'profile-not-defined',
        'profile-platform-mismatch',
        'profile-configuration-invalid',
        'profile-generation-failed',
        'profile-verification-failed',
        'issuance-record-changed',
        'dependency-unavailable',
        'bridge-precondition',
        'bridge-recheck',
        'bridge-resources-changed',
        'bridge-schema-unavailable',
        'bridge-assignment-unproven',
        'bridge-assignment-evidence-missing',
        'bridge-lock-unavailable',
        'bridge-candidates-changed',
        'bridge-device-retired',
        'bridge-expired',
        'bridge-pending-unresolved',
        'bridge-state-unavailable',
        'bridge-lifecycle-mismatch',
        'bridge-operation-duplicate'
    )),
    refused_at timestamptz NOT NULL CHECK (isfinite(refused_at)),
    PRIMARY KEY (server_id, serial_number)
);
REVOKE ALL ON mdm_ade_device_refusals FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_device_refusals TO brewmdm_app;
GRANT UPDATE (stage, cause, refused_at) ON mdm_ade_device_refusals TO brewmdm_app;

-- #1722: widen Apple platform CHECK constraints across enrolment links,
-- standing layer assignments, ADE profiles, ADE profile changes, ADE profile
-- defaults and ADE profile change audit events. Combined on
-- mdm_ade_profile_changes with #2879 primary-account pre-fill columns.
ALTER TABLE public.mdm_enrolment_links
    DROP CONSTRAINT mdm_enrolment_links_platform_check,
    ADD CONSTRAINT mdm_enrolment_links_platform_check CHECK (platform IN ('iOS', 'macOS', 'tvOS', 'visionOS'));

ALTER TABLE public.mdm_layer_assignments
    DROP CONSTRAINT mdm_layer_assignments_standing_selector_check,
    ADD CONSTRAINT mdm_layer_assignments_standing_selector_check CHECK (
        (selector_kind <> 'all-devices' AND selector_platform IS NULL)
        OR (selector_kind = 'all-devices'
            AND enrolment_id IS NULL AND group_id IS NULL AND cohort_workload_id IS NULL
            AND (selector_platform IS NULL OR selector_platform IN ('macos', 'ios', 'tvos', 'watchos', 'visionos')))
    );

ALTER TABLE public.mdm_ade_profiles
    DROP CONSTRAINT mdm_ade_profiles_platform_check,
    ADD CONSTRAINT mdm_ade_profiles_platform_check CHECK (platform IN ('macos', 'ios', 'ipados', 'tvos', 'visionos'));

-- #1722 + #2879: widen ADE profile change platforms and capture optional macOS
-- primary-account pre-fill intent on pending profile definition changes.
ALTER TABLE public.mdm_ade_profile_changes
    DROP CONSTRAINT mdm_ade_profile_changes_platform_check,
    ADD CONSTRAINT mdm_ade_profile_changes_platform_check CHECK (platform IS NULL OR platform IN ('macos', 'ios', 'ipados', 'tvos', 'visionos')),
    ADD COLUMN prefill_primary_account boolean NOT NULL DEFAULT false,
    ADD COLUMN lock_primary_account boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT mdm_ade_profile_changes_prefill_check CHECK (
        (NOT lock_primary_account OR prefill_primary_account)
        AND (
            NOT prefill_primary_account
            OR (
                kind = 'define'
                AND platform = 'macos'
                AND definition->'await_device_configured' = 'true'::jsonb
                AND jsonb_typeof(definition->'configuration_web_url') = 'string'
                AND length(definition->>'configuration_web_url') > 0
            )
        )
    );

ALTER TABLE public.mdm_ade_profile_defaults
    DROP CONSTRAINT mdm_ade_profile_defaults_platform_check,
    ADD CONSTRAINT mdm_ade_profile_defaults_platform_check CHECK (platform IN ('macos', 'ios', 'ipados', 'tvos', 'visionos'));

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_ade_profile_change_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_ade_profile_change_check CHECK (
    event_type NOT IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') OR (
        actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data -> 'kind') = 'string'
        AND CASE WHEN data ->> 'kind' = 'default-assign' THEN actor_user_id IS NULL
            ELSE actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid END
        AND CASE WHEN data ->> 'kind' IN ('default-set', 'default-clear') THEN
            event_type = 'mdm.ade-profile.change-resolved'
            AND data ?& ARRAY['schemaVersion', 'kind', 'platform']
            AND data - ARRAY['schemaVersion', 'kind', 'platform'] = '{}'::jsonb
            AND data ->> 'platform' IN ('macos', 'ios', 'ipados', 'tvos', 'visionos')
        ELSE
            data ->> 'kind' IN ('define', 'assign', 'default-assign')
            AND jsonb_typeof(data -> 'deviceCount') = 'number'
            AND data ->> 'deviceCount' ~ '^(0|[1-9][0-9]{0,8})$'
            AND (data ->> 'kind' = 'define') = (data ->> 'deviceCount' = '0')
            AND CASE event_type
                WHEN 'mdm.ade-profile.change-requested' THEN
                    data ?& ARRAY['schemaVersion', 'kind', 'deviceCount']
                    AND data - ARRAY['schemaVersion', 'kind', 'deviceCount'] = '{}'::jsonb
                WHEN 'mdm.ade-profile.change-resolved' THEN
                    data ?& ARRAY['schemaVersion', 'kind', 'deviceCount', 'assignedCount', 'outcome', 'cause']
                    AND data - ARRAY['schemaVersion', 'kind', 'deviceCount', 'assignedCount', 'outcome', 'cause'] = '{}'::jsonb
                    AND jsonb_typeof(data -> 'assignedCount') = 'number'
                    AND data ->> 'assignedCount' ~ '^(0|[1-9][0-9]{0,8})$'
                    AND data ->> 'outcome' IN ('completed', 'partial', 'refused', 'unknown')
                    AND CASE WHEN data ->> 'outcome' = 'completed'
                        THEN jsonb_typeof(data -> 'cause') = 'null'
                        WHEN data ->> 'outcome' = 'partial' AND jsonb_typeof(data -> 'cause') = 'null'
                        THEN true
                        ELSE jsonb_typeof(data -> 'cause') = 'string'
                            AND data ->> 'cause' IN ('authority-lost', 'account-changed', 'credential', 'terms-not-signed', 'sync-failed', 'invalid', 'device-unavailable', 'rejected', 'no-device-accepted', 'upstream', 'invalid-response', 'cancelled', 'storage', 'interrupted') END
                ELSE false
            END
        END
    ) IS TRUE
) NOT VALID;

-- #2879: ADE Setup Assistant web-view OIDC sign-in policies, attempts, macOS
-- AccountConfiguration primary-account pre-fills and closed audit predicate.
CREATE TABLE mdm_ade_sign_in_policies (
    server_id varchar(255) NOT NULL,
    profile_uuid varchar(255) NOT NULL,
    prefill_primary_account boolean NOT NULL,
    lock_primary_account boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    updated_by uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    updated_at timestamptz NOT NULL CHECK (isfinite(updated_at)),
    PRIMARY KEY (server_id, profile_uuid),
    FOREIGN KEY (server_id, profile_uuid) REFERENCES mdm_ade_profiles (server_id, profile_uuid) ON DELETE RESTRICT,
    CHECK (NOT lock_primary_account OR prefill_primary_account)
);
REVOKE ALL ON mdm_ade_sign_in_policies FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_sign_in_policies TO brewmdm_app;
GRANT UPDATE (prefill_primary_account, lock_primary_account, revision, updated_by, updated_at)
    ON mdm_ade_sign_in_policies TO brewmdm_app;

CREATE TABLE mdm_ade_sign_in_attempts (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    server_id varchar(255) COLLATE "C" NOT NULL CHECK (octet_length(server_id) BETWEEN 1 AND 255),
    serial_number varchar(127) COLLATE "C" NOT NULL CHECK (serial_number ~ '^[!-~]{1,127}$'),
    claimed_udid varchar(255) COLLATE "C" NOT NULL CHECK (claimed_udid ~ '^[!-~]{1,255}$'),
    profile_uuid varchar(255) COLLATE "C" NOT NULL CHECK (octet_length(profile_uuid) BETWEEN 1 AND 255),
    machineinfo_sha256 bytea NOT NULL CHECK (octet_length(machineinfo_sha256) = 32),
    machineinfo_cms bytea CHECK (machineinfo_cms IS NULL OR octet_length(machineinfo_cms) BETWEEN 1 AND 1048576),
    browser_binding_sha256 bytea UNIQUE CHECK (browser_binding_sha256 IS NULL OR octet_length(browser_binding_sha256) = 32),
    state text NOT NULL CHECK (state IN ('started', 'authenticated', 'issued', 'failed', 'abandoned')),
    failure_reason text CHECK (
        failure_reason IS NULL OR failure_reason IN (
            'provider-cancelled',
            'verification-failed',
            'binding-mismatch',
            'user-unknown',
            'user-inactive',
            'group-not-allowed',
            'minimum-os-unmet',
            'profile-changed',
            'issuance-failed',
            'expired'
        )
    ),
    user_id uuid REFERENCES users (id) ON DELETE RESTRICT,
    oidc_identity_id uuid,
    authority_digest bytea CHECK (authority_digest IS NULL OR octet_length(authority_digest) = 32),
    challenge_sha256 bytea UNIQUE CHECK (challenge_sha256 IS NULL OR octet_length(challenge_sha256) = 32),
    started_at timestamptz NOT NULL CHECK (isfinite(started_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > started_at),
    authenticated_at timestamptz CHECK (authenticated_at IS NULL OR (isfinite(authenticated_at) AND authenticated_at >= started_at)),
    issued_at timestamptz CHECK (issued_at IS NULL OR (isfinite(issued_at) AND issued_at >= authenticated_at)),
    failed_at timestamptz CHECK (failed_at IS NULL OR (isfinite(failed_at) AND failed_at >= started_at)),
    abandoned_at timestamptz CHECK (abandoned_at IS NULL OR (isfinite(abandoned_at) AND abandoned_at >= started_at)),
    FOREIGN KEY (server_id, profile_uuid) REFERENCES mdm_ade_profiles (server_id, profile_uuid) ON DELETE RESTRICT,
    FOREIGN KEY (oidc_identity_id, user_id) REFERENCES oidc_identities (id, user_id) ON DELETE RESTRICT,
    FOREIGN KEY (challenge_sha256, server_id, serial_number, claimed_udid)
        REFERENCES mdm_ade_profile_provenance (challenge_sha256, server_id, serial_number, claimed_udid)
        ON UPDATE NO ACTION ON DELETE RESTRICT,
    CHECK ((state IN ('started', 'authenticated')) = (machineinfo_cms IS NOT NULL)),
    CHECK ((state = 'started') = (browser_binding_sha256 IS NOT NULL)),
    CHECK ((state = 'issued') = (challenge_sha256 IS NOT NULL)),
    CHECK ((state = 'issued') = (issued_at IS NOT NULL)),
    CHECK ((state = 'failed') = (failure_reason IS NOT NULL)),
    CHECK ((state = 'failed') = (failed_at IS NOT NULL)),
    CHECK ((state = 'abandoned') = (abandoned_at IS NOT NULL)),
    CHECK ((oidc_identity_id IS NULL) = (user_id IS NULL)),
    CHECK ((authenticated_at IS NULL) = (authority_digest IS NULL)),
    CHECK (authenticated_at IS NULL OR user_id IS NOT NULL),
    CHECK (state <> 'started' OR (user_id IS NULL AND authenticated_at IS NULL)),
    CHECK (state NOT IN ('authenticated', 'issued') OR (user_id IS NOT NULL AND authenticated_at IS NOT NULL))
);

CREATE UNIQUE INDEX mdm_ade_sign_in_attempts_open_serial_idx
    ON mdm_ade_sign_in_attempts (server_id, serial_number)
    WHERE state IN ('started', 'authenticated');
CREATE INDEX mdm_ade_sign_in_attempts_serial_idx
    ON mdm_ade_sign_in_attempts (server_id, serial_number, started_at DESC, id DESC);
CREATE INDEX mdm_ade_sign_in_attempts_profile_idx
    ON mdm_ade_sign_in_attempts (server_id, profile_uuid);
CREATE INDEX mdm_ade_sign_in_attempts_user_idx
    ON mdm_ade_sign_in_attempts (user_id, started_at DESC)
    WHERE user_id IS NOT NULL;

CREATE FUNCTION guard_mdm_ade_sign_in_attempt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.state IN ('issued', 'failed', 'abandoned') THEN
        RAISE EXCEPTION 'ADE sign-in attempt is already settled'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_ade_sign_in_attempt_settles_once';
    END IF;
    IF OLD.state = 'started' AND NEW.state NOT IN ('authenticated', 'failed', 'abandoned') THEN
        RAISE EXCEPTION 'ADE sign-in attempt transition from started is invalid'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_ade_sign_in_attempt_settles_once';
    END IF;
    IF OLD.state = 'authenticated' AND NEW.state NOT IN ('issued', 'failed', 'abandoned') THEN
        RAISE EXCEPTION 'ADE sign-in attempt transition from authenticated is invalid'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_ade_sign_in_attempt_settles_once';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION guard_mdm_ade_sign_in_attempt() FROM PUBLIC;
CREATE TRIGGER mdm_ade_sign_in_attempt_settles_once
    BEFORE UPDATE ON mdm_ade_sign_in_attempts
    FOR EACH ROW EXECUTE FUNCTION guard_mdm_ade_sign_in_attempt();

REVOKE ALL ON mdm_ade_sign_in_attempts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_sign_in_attempts TO brewmdm_app;
GRANT UPDATE (
    machineinfo_cms,
    browser_binding_sha256,
    state,
    failure_reason,
    user_id,
    oidc_identity_id,
    authority_digest,
    challenge_sha256,
    authenticated_at,
    issued_at,
    failed_at,
    abandoned_at
) ON mdm_ade_sign_in_attempts TO brewmdm_app;

CREATE TABLE mdm_ade_primary_account_prefills (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices (device_channel_id) ON DELETE RESTRICT,
    enrolment_id uuid NOT NULL,
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'),
    state text NOT NULL CHECK (state IN ('pending', 'acknowledged', 'failed', 'uncertain')),
    command_id uuid NOT NULL UNIQUE REFERENCES mdm_commands (id) ON DELETE RESTRICT,
    server_id varchar(255) NOT NULL,
    profile_uuid varchar(255) NOT NULL,
    sign_in_attempt_id uuid NOT NULL REFERENCES mdm_ade_sign_in_attempts (id) ON DELETE RESTRICT,
    primary_account_full_name text CHECK (
        primary_account_full_name IS NULL
        OR (
            char_length(primary_account_full_name) BETWEEN 1 AND 128
            AND primary_account_full_name !~ '[[:cntrl:]]'
            AND primary_account_full_name = btrim(primary_account_full_name)
        )
    ),
    primary_account_user_name text CHECK (
        primary_account_user_name IS NULL
        OR primary_account_user_name ~ '^[a-z][a-z0-9._-]{0,30}$'
    ),
    lock_primary_account boolean NOT NULL,
    requested_at timestamptz NOT NULL CHECK (isfinite(requested_at)),
    resolved_at timestamptz CHECK (resolved_at IS NULL OR (isfinite(resolved_at) AND resolved_at >= requested_at)),
    updated_at timestamptz NOT NULL CHECK (isfinite(updated_at) AND updated_at >= requested_at),
    FOREIGN KEY (server_id, profile_uuid) REFERENCES mdm_ade_profiles (server_id, profile_uuid) ON DELETE RESTRICT,
    FOREIGN KEY (enrolment_id, device_channel_id) REFERENCES mdm_enrolments (id, device_channel_id) ON DELETE RESTRICT,
    CHECK (primary_account_full_name IS NOT NULL OR primary_account_user_name IS NOT NULL),
    CHECK ((state = 'pending') = (resolved_at IS NULL))
);

CREATE UNIQUE INDEX mdm_ade_primary_account_prefills_gen_idx
    ON mdm_ade_primary_account_prefills (enrolment_id, authentication_generation);
CREATE INDEX mdm_ade_primary_account_prefills_device_idx
    ON mdm_ade_primary_account_prefills (device_channel_id, requested_at DESC, id);

CREATE FUNCTION guard_mdm_ade_primary_account_prefill() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'ADE primary account pre-fill is already resolved'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_ade_primary_account_prefill_resolves_once';
    END IF;
    IF NEW.state = 'pending' THEN
        RAISE EXCEPTION 'ADE primary account pre-fill must move to a resolved state'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_ade_primary_account_prefill_resolves_once';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION guard_mdm_ade_primary_account_prefill() FROM PUBLIC;
CREATE TRIGGER mdm_ade_primary_account_prefill_resolves_once
    BEFORE UPDATE ON mdm_ade_primary_account_prefills
    FOR EACH ROW EXECUTE FUNCTION guard_mdm_ade_primary_account_prefill();

REVOKE ALL ON mdm_ade_primary_account_prefills FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_primary_account_prefills TO brewmdm_app;
GRANT UPDATE (state, resolved_at, updated_at) ON mdm_ade_primary_account_prefills TO brewmdm_app;

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_ade_sign_in_check CHECK (
    event_type NOT IN (
        'mdm.ade.sign-in.policy-saved',
        'mdm.ade.sign-in.completed',
        'mdm.ade.sign-in.refused'
    )
    OR (
        actor_device_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND data->'schemaVersion' = '1'::jsonb
        AND CASE event_type
            WHEN 'mdm.ade.sign-in.policy-saved' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND subject_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'serverId', 'profileUuid', 'prefillPrimaryAccount', 'lockPrimaryAccount']
                AND (data - ARRAY['schemaVersion', 'serverId', 'profileUuid', 'prefillPrimaryAccount', 'lockPrimaryAccount']) = '{}'::jsonb
                AND jsonb_typeof(data->'serverId') = 'string'
                AND (data->>'serverId') ~ '^[!-~]{1,255}$'
                AND jsonb_typeof(data->'profileUuid') = 'string'
                AND (data->>'profileUuid') ~ '^[!-~]{1,255}$'
                AND jsonb_typeof(data->'prefillPrimaryAccount') = 'boolean'
                AND jsonb_typeof(data->'lockPrimaryAccount') = 'boolean'
                AND (NOT (data->'lockPrimaryAccount' = 'true'::jsonb) OR (data->'prefillPrimaryAccount' = 'true'::jsonb))
            WHEN 'mdm.ade.sign-in.completed' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (data - 'schemaVersion') = '{}'::jsonb
            WHEN 'mdm.ade.sign-in.refused' THEN
                subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (actor_user_id IS NULL OR actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid)
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND (data - ARRAY['schemaVersion', 'reason']) = '{}'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND (
                    (
                        actor_user_id IS NULL
                        AND (data->>'reason') IN (
                            'provider-cancelled',
                            'verification-failed',
                            'binding-mismatch',
                            'user-unknown',
                            'minimum-os-unmet',
                            'expired',
                            'profile-changed'
                        )
                    )
                    OR (
                        actor_user_id IS NOT NULL
                        AND (data->>'reason') IN (
                            'user-inactive',
                            'group-not-allowed',
                            'profile-changed',
                            'issuance-failed',
                            'scep-user-inactive'
                        )
                    )
                )
            ELSE false
        END
    ) IS TRUE
) NOT VALID;

-- #361 + #1722: harden account-driven ceremony collation and redemption
-- recheck, allow visionOS model family, enable unredeemed ceremony pruning,
-- and close account-driven audit event shapes.
ALTER TABLE public.mdm_account_driven_ceremonies
    DROP CONSTRAINT mdm_account_driven_ceremonies_account_check,
    ADD CONSTRAINT mdm_account_driven_ceremonies_account_check CHECK (
        account IS NULL OR (
            account COLLATE "C" ~ '^[!-?A-~]+@[!-?A-~]+$'
            AND account = lower(account COLLATE "C")
            AND octet_length(account) BETWEEN 3 AND 320)),
    DROP CONSTRAINT mdm_account_driven_ceremonies_model_family_check,
    ADD CONSTRAINT mdm_account_driven_ceremonies_model_family_check CHECK (
        model_family IN ('Mac', 'iPhone', 'iPad', 'Apple Vision'));

ALTER TABLE public.mdm_account_driven_issuances
    DROP CONSTRAINT mdm_account_driven_issuances_account_check,
    ADD CONSTRAINT mdm_account_driven_issuances_account_check CHECK (
        account COLLATE "C" ~ '^[!-?A-~]+@[!-?A-~]+$'
        AND account = lower(account COLLATE "C")
        AND octet_length(account) BETWEEN 3 AND 320);

CREATE INDEX mdm_account_driven_ceremonies_retention_idx
    ON public.mdm_account_driven_ceremonies (COALESCE(token_expires_at, expires_at), id)
    WHERE state <> 'redeemed';
GRANT DELETE ON public.mdm_account_driven_ceremonies TO brewmdm_app;

CREATE OR REPLACE FUNCTION public.guard_mdm_account_driven_ceremony_update() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
 instant timestamptz := clock_timestamp();
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.mode IS DISTINCT FROM OLD.mode
    OR NEW.model_family IS DISTINCT FROM OLD.model_family
    OR NEW.request_sha256 IS DISTINCT FROM OLD.request_sha256
    OR NEW.signer_sha256 IS DISTINCT FROM OLD.signer_sha256
    OR NEW.anchor_sha256 IS DISTINCT FROM OLD.anchor_sha256
    OR NEW.created_at IS DISTINCT FROM OLD.created_at
    OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
  RAISE EXCEPTION 'a ceremony''s creation columns are immutable'
   USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_immutable_check';
 END IF;
 IF OLD.state='challenged' AND NEW.state='started' THEN
  IF instant>=OLD.expires_at THEN
   RAISE EXCEPTION 'the ceremony has expired'
    USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_expiry_check';
  END IF;
  NEW.started_at := instant;
 ELSIF OLD.state='started' AND NEW.state='authenticated' THEN
  IF NEW.browser_sha256 IS DISTINCT FROM OLD.browser_sha256 OR NEW.account IS DISTINCT FROM OLD.account
     OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
   RAISE EXCEPTION 'a started ceremony''s binding is immutable'
    USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_immutable_check';
  END IF;
  IF instant>=OLD.expires_at THEN
   RAISE EXCEPTION 'the ceremony has expired'
    USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_expiry_check';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.scim_identities scim
                JOIN public.oidc_identities identity ON identity.id=scim.oidc_identity_id AND identity.user_id=scim.user_id
                JOIN public.users usr ON usr.id=scim.user_id
                WHERE scim.id=NEW.scim_identity_id AND scim.oidc_identity_id=NEW.oidc_identity_id
                  AND scim.user_id=NEW.user_id AND scim.active AND identity.state='active' AND usr.state='active'
                  AND scim.user_name COLLATE "C" ~ '^[!-?A-~]+@[!-?A-~]+$'
                  AND lower(scim.user_name COLLATE "C")=NEW.account) THEN
   RAISE EXCEPTION 'the directory identity does not match the claimed account'
    USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_account_match_check';
  END IF;
  NEW.authenticated_at := instant;
 ELSIF OLD.state='authenticated' AND NEW.state='redeemed' THEN
  IF NEW.browser_sha256 IS DISTINCT FROM OLD.browser_sha256 OR NEW.account IS DISTINCT FROM OLD.account
     OR NEW.oidc_identity_id IS DISTINCT FROM OLD.oidc_identity_id OR NEW.user_id IS DISTINCT FROM OLD.user_id
     OR NEW.scim_identity_id IS DISTINCT FROM OLD.scim_identity_id
     OR NEW.token_sha256 IS DISTINCT FROM OLD.token_sha256
     OR NEW.token_expires_at IS DISTINCT FROM OLD.token_expires_at
     OR NEW.started_at IS DISTINCT FROM OLD.started_at
     OR NEW.authenticated_at IS DISTINCT FROM OLD.authenticated_at THEN
   RAISE EXCEPTION 'an authenticated ceremony''s grant is immutable'
    USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_immutable_check';
  END IF;
  IF instant>=OLD.token_expires_at THEN
   RAISE EXCEPTION 'the access token has expired'
    USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_expiry_check';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.scim_identities scim
                JOIN public.oidc_identities identity ON identity.id=scim.oidc_identity_id AND identity.user_id=scim.user_id
                JOIN public.users usr ON usr.id=scim.user_id
                WHERE scim.id=OLD.scim_identity_id AND scim.oidc_identity_id=OLD.oidc_identity_id
                  AND scim.user_id=OLD.user_id AND scim.active AND identity.state='active' AND usr.state='active'
                  AND scim.user_name COLLATE "C" ~ '^[!-?A-~]+@[!-?A-~]+$'
                  AND lower(scim.user_name COLLATE "C")=OLD.account) THEN
   RAISE EXCEPTION 'the directory identity is no longer active or no longer matches the account'
    USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_account_match_check';
  END IF;
  NEW.redeemed_at := instant;
 ELSE
  RAISE EXCEPTION 'a ceremony moves challenged, started, authenticated, redeemed, once each'
   USING ERRCODE='23514', CONSTRAINT='mdm_account_driven_ceremonies_transition_check';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_mdm_account_driven_ceremony_update() FROM PUBLIC;

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_account_driven_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.account-driven.authenticated', 'mdm.account-driven.refused', 'mdm.account-driven.profile-issued') THEN true
        WHEN jsonb_typeof(data) <> 'object' THEN false
        ELSE (
            actor_device_id IS NULL
            AND data -> 'schemaVersion' = '1'::jsonb
            AND CASE event_type
                WHEN 'mdm.account-driven.refused' THEN
                    ((actor_user_id IS NULL AND subject_id IS NULL)
                        OR (actor_user_id IS NOT NULL AND subject_id IS NOT NULL
                            AND actor_user_id = subject_id AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid))
                    AND data ?& ARRAY['schemaVersion', 'stage', 'reason']
                    AND data - ARRAY['schemaVersion', 'stage', 'reason'] = '{}'::jsonb
                    AND jsonb_typeof(data -> 'stage') = 'string'
                    AND data ->> 'stage' IN ('challenge', 'start', 'callback', 'issuance')
                    AND jsonb_typeof(data -> 'reason') = 'string'
                    AND data ->> 'reason' IN (
                        'mode-off', 'user-unknown', 'user-inactive', 'scim-unavailable',
                        'account-mismatch', 'group-not-allowed', 'rate-limited',
                        'provider-cancelled', 'verification-failed', 'expired', 'unavailable')
                ELSE
                    actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND data ?& ARRAY['schemaVersion', 'ceremonyId', 'mode']
                    AND data - ARRAY['schemaVersion', 'ceremonyId', 'mode'] = '{}'::jsonb
                    AND jsonb_typeof(data -> 'ceremonyId') = 'string'
                    AND (data ->> 'ceremonyId') = subject_id::text
                    AND jsonb_typeof(data -> 'mode') = 'string'
                    AND data ->> 'mode' IN ('BYOD', 'ADDE')
            END
        ) IS TRUE
    END
) NOT VALID;

-- #1580: custom HTTPS release source configuration, per-check release history,
-- and separate closed audit constraint (never restating the catalogue check).
CREATE TABLE public.mdm_package_catalogue_release_sources (
    item_id uuid PRIMARY KEY REFERENCES public.mdm_package_catalogue_items (id),
    source_url text NOT NULL CHECK (
        octet_length(source_url) BETWEEN 1 AND 2048
        AND source_url COLLATE "C" ~ '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[^?#[:space:][:cntrl:]]+$'),
    expected_sha256 bytea CHECK (expected_sha256 IS NULL OR octet_length(expected_sha256) = 32),
    updated_by_user_id uuid NOT NULL REFERENCES public.users (id),
    updated_at timestamptz NOT NULL CHECK (isfinite(updated_at))
);
REVOKE ALL ON public.mdm_package_catalogue_release_sources FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON public.mdm_package_catalogue_release_sources TO brewmdm_app;
GRANT UPDATE (source_url, expected_sha256, updated_by_user_id, updated_at)
    ON public.mdm_package_catalogue_release_sources TO brewmdm_app;

CREATE TABLE public.mdm_package_catalogue_release_checks (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    item_id uuid REFERENCES public.mdm_package_catalogue_items (id),
    title_id text CHECK (title_id IS NULL OR (length(title_id) BETWEEN 1 AND 64 AND title_id COLLATE "C" ~ '^[a-z0-9]+(-[a-z0-9]+)*$')),
    source_url text NOT NULL CHECK (
        octet_length(source_url) BETWEEN 1 AND 2048
        AND source_url COLLATE "C" ~ '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[^[:space:][:cntrl:]]+$'),
    trigger_kind text NOT NULL CHECK (trigger_kind IN ('scheduled', 'manual')),
    checked_by_user_id uuid REFERENCES public.users (id),
    attempted_at timestamptz NOT NULL CHECK (isfinite(attempted_at)),
    status text NOT NULL CHECK (status IN ('pending', 'observed', 'failed')),
    checked_at timestamptz CHECK (checked_at IS NULL OR isfinite(checked_at)),
    reason text CHECK (reason IS NULL OR reason IN ('source-unavailable', 'source-address', 'unsupported')),
    observed_version text CHECK (observed_version IS NULL OR octet_length(observed_version) BETWEEN 1 AND 255),
    staged_revision_id uuid,
    FOREIGN KEY (item_id, staged_revision_id) REFERENCES public.mdm_package_catalogue_revisions (item_id, id),
    CHECK ((item_id IS NOT NULL) OR (title_id IS NOT NULL)),
    CHECK ((trigger_kind = 'manual') = (checked_by_user_id IS NOT NULL)),
    CHECK ((status = 'failed') = (reason IS NOT NULL)),
    CHECK (status = 'pending' OR checked_at IS NOT NULL),
    CHECK (status <> 'observed' OR observed_version IS NOT NULL),
    CHECK (staged_revision_id IS NULL OR (item_id IS NOT NULL AND status = 'observed'))
);
CREATE INDEX mdm_package_catalogue_release_checks_item_idx
    ON public.mdm_package_catalogue_release_checks (item_id, attempted_at DESC, id DESC) WHERE item_id IS NOT NULL;
CREATE INDEX mdm_package_catalogue_release_checks_title_idx
    ON public.mdm_package_catalogue_release_checks (title_id, attempted_at DESC, id DESC) WHERE title_id IS NOT NULL;
REVOKE ALL ON public.mdm_package_catalogue_release_checks FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_package_catalogue_release_checks TO brewmdm_app;
GRANT UPDATE (status, checked_at, reason, observed_version, staged_revision_id)
    ON public.mdm_package_catalogue_release_checks TO brewmdm_app;

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_release_source_check CHECK (
    CASE event_type
        WHEN 'mdm.package-catalogue.release-source-changed' THEN (
            actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object' AND data -> 'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion', 'itemId', 'configured']
            AND data - ARRAY['schemaVersion', 'itemId', 'configured', 'sessionId', 'agentCredentialId', 'agentUseId'] = '{}'::jsonb
            AND data ->> 'itemId' = subject_id::text
            AND jsonb_typeof(data -> 'configured') = 'boolean'
            AND CASE WHEN data ? 'sessionId' THEN
                    (data ->> 'sessionId') = ((data ->> 'sessionId')::uuid)::text
                    AND (data ->> 'sessionId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND NOT (data ?| ARRAY['agentCredentialId', 'agentUseId'])
                ELSE
                    (data ->> 'agentCredentialId') = ((data ->> 'agentCredentialId')::uuid)::text
                    AND (data ->> 'agentCredentialId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND (data ->> 'agentUseId') = ((data ->> 'agentUseId')::uuid)::text
                    AND (data ->> 'agentUseId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                END
        ) IS TRUE
        WHEN 'mdm.package-catalogue.release-checked' THEN (
            actor_device_id IS NULL AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object' AND data -> 'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion', 'itemId', 'status']
            AND data - ARRAY['schemaVersion', 'itemId', 'status', 'reason', 'sessionId', 'agentCredentialId', 'agentUseId'] = '{}'::jsonb
            AND data ->> 'itemId' = subject_id::text
            AND data ->> 'status' IN ('observed', 'failed', 'unsupported')
            AND ((data ->> 'status' = 'failed') = (data ? 'reason'))
            AND (NOT (data ? 'reason') OR data ->> 'reason' IN ('source-unavailable', 'source-address', 'unsupported'))
            AND CASE
                WHEN actor_user_id IS NULL THEN NOT (data ?| ARRAY['sessionId', 'agentCredentialId', 'agentUseId'])
                WHEN data ? 'sessionId' THEN
                    (data ->> 'sessionId') = ((data ->> 'sessionId')::uuid)::text
                    AND (data ->> 'sessionId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND NOT (data ?| ARRAY['agentCredentialId', 'agentUseId'])
                ELSE
                    (data ->> 'agentCredentialId') = ((data ->> 'agentCredentialId')::uuid)::text
                    AND (data ->> 'agentCredentialId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND (data ->> 'agentUseId') = ((data ->> 'agentUseId')::uuid)::text
                    AND (data ->> 'agentUseId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                END
        ) IS TRUE
        ELSE true
    END
) NOT VALID;

-- #1721: widen mdm_beta_publication_choices to iOS/iPadOS ('iOS') and allow
-- disallow ('AlwaysOff') without an ADE server_id for non-ADE devices while
-- preserving uniqueness per (server_id, serial_number) with NULLS NOT DISTINCT.
ALTER TABLE public.mdm_beta_publication_choices
    ALTER COLUMN server_id DROP NOT NULL,
    DROP CONSTRAINT mdm_beta_publication_choices_server_id_check,
    ADD CONSTRAINT mdm_beta_publication_choices_server_id_check CHECK (server_id IS NULL OR server_id <> ''),
    DROP CONSTRAINT mdm_beta_publication_choices_operating_system_check,
    ADD CONSTRAINT mdm_beta_publication_choices_operating_system_check CHECK (operating_system IN ('macOS', 'iOS')),
    DROP CONSTRAINT mdm_beta_publication_choices_programme_check,
    ADD CONSTRAINT mdm_beta_publication_choices_programme_check CHECK (
        CASE WHEN policy_mode = 'disallow'
            THEN seeding_period IS NULL AND profile_uuid IS NULL AND credential_revision IS NULL
            ELSE server_id IS NOT NULL AND seeding_period IS NOT NULL AND profile_uuid IS NOT NULL AND credential_revision IS NOT NULL
        END);

DROP INDEX public.mdm_beta_publication_choices_current;
CREATE UNIQUE INDEX mdm_beta_publication_choices_current
    ON public.mdm_beta_publication_choices (server_id, serial_number) NULLS NOT DISTINCT WHERE active;

-- #333: built-in in-process ACME device-attest-01 MDM enrolment identity.
ALTER TABLE mdm_scep_challenges
    ADD COLUMN protocol text NOT NULL DEFAULT 'scep'
        CONSTRAINT mdm_scep_challenges_protocol_check CHECK (protocol IN ('scep', 'acme'));

CREATE TABLE mdm_acme_nonces (
    nonce_sha256 bytea PRIMARY KEY CHECK (octet_length(nonce_sha256) = 32),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    consumed_at timestamptz CHECK (consumed_at IS NULL OR isfinite(consumed_at))
);
CREATE INDEX mdm_acme_nonces_expires_idx ON mdm_acme_nonces (expires_at);
REVOKE ALL ON mdm_acme_nonces FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_acme_nonces TO brewmdm_app;
GRANT UPDATE (consumed_at) ON mdm_acme_nonces TO brewmdm_app;

CREATE TABLE mdm_acme_accounts (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    jwk_thumbprint bytea NOT NULL UNIQUE CHECK (octet_length(jwk_thumbprint) = 32),
    jwk_json jsonb NOT NULL CHECK (jsonb_typeof(jwk_json) = 'object' AND octet_length(jwk_json::text) <= 4096),
    status text NOT NULL DEFAULT 'valid' CHECK (status IN ('valid', 'deactivated')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at))
);
REVOKE ALL ON mdm_acme_accounts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_acme_accounts TO brewmdm_app;
GRANT UPDATE (status) ON mdm_acme_accounts TO brewmdm_app;

CREATE TABLE mdm_acme_orders (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    account_id uuid NOT NULL REFERENCES mdm_acme_accounts(id),
    challenge_sha256 bytea NOT NULL REFERENCES mdm_scep_challenges(digest) CHECK (octet_length(challenge_sha256) = 32),
    identifier_dek_generation bigint NOT NULL CHECK (identifier_dek_generation = 1),
    identifier_aad_version integer NOT NULL CHECK (identifier_aad_version = 1),
    identifier_nonce bytea NOT NULL CHECK (octet_length(identifier_nonce) = 12),
    identifier_ciphertext bytea NOT NULL CHECK (octet_length(identifier_ciphertext) > 0),
    identifier_tag bytea NOT NULL CHECK (octet_length(identifier_tag) = 16),
    authz_id uuid NOT NULL UNIQUE CHECK (authz_id <> '00000000-0000-0000-0000-000000000000'),
    challenge_id uuid NOT NULL UNIQUE CHECK (challenge_id <> '00000000-0000-0000-0000-000000000000'),
    challenge_token text NOT NULL UNIQUE CHECK (octet_length(challenge_token) = 43),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ready', 'valid', 'invalid')),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    attested_at timestamptz CHECK (attested_at IS NULL OR isfinite(attested_at)),
    attested_spki_sha256 bytea CHECK (attested_spki_sha256 IS NULL OR octet_length(attested_spki_sha256) = 32),
    attested_serial varchar(127) COLLATE "C" CHECK (attested_serial IS NULL OR attested_serial ~ '^[!-~]+$'),
    attested_udid varchar(255) COLLATE "C" CHECK (attested_udid IS NULL OR attested_udid ~ '^[!-~]+$'),
    attested_sepos_version varchar(64) COLLATE "C" CHECK (attested_sepos_version IS NULL OR attested_sepos_version ~ '^[!-~]+$'),
    attestation_leaf_sha256 bytea CHECK (attestation_leaf_sha256 IS NULL OR octet_length(attestation_leaf_sha256) = 32),
    attestation_root_sha256 bytea CHECK (attestation_root_sha256 IS NULL OR octet_length(attestation_root_sha256) = 32),
    certificate_sha256 bytea UNIQUE REFERENCES mdm_scep_identities(certificate_sha256) CHECK (certificate_sha256 IS NULL OR octet_length(certificate_sha256) = 32),
    error_type text CHECK (error_type IS NULL OR octet_length(error_type) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    CHECK ((status IN ('ready', 'valid')) = (attested_at IS NOT NULL AND attested_spki_sha256 IS NOT NULL AND attested_serial IS NOT NULL AND attestation_leaf_sha256 IS NOT NULL AND attestation_root_sha256 IS NOT NULL)),
    CHECK ((status = 'valid') = (certificate_sha256 IS NOT NULL)),
    CHECK ((status = 'invalid') = (error_type IS NOT NULL))
);
CREATE INDEX mdm_acme_orders_challenge_idx ON mdm_acme_orders (challenge_sha256);
CREATE INDEX mdm_acme_orders_account_idx ON mdm_acme_orders (account_id);
CREATE UNIQUE INDEX mdm_acme_orders_one_valid_per_challenge ON mdm_acme_orders (challenge_sha256) WHERE status = 'valid';
REVOKE ALL ON mdm_acme_orders FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_acme_orders TO brewmdm_app;
GRANT UPDATE (status, attested_at, attested_spki_sha256, attested_serial, attested_udid, attested_sepos_version, attestation_leaf_sha256, attestation_root_sha256, certificate_sha256, error_type) ON mdm_acme_orders TO brewmdm_app;

CREATE FUNCTION mdm_acme_orders_forward_state() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status
       AND NOT (
           (OLD.status = 'pending' AND NEW.status IN ('ready', 'invalid'))
           OR (OLD.status = 'ready' AND NEW.status IN ('valid', 'invalid'))
       ) THEN
        RAISE EXCEPTION 'ACME order status moves only forward'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_acme_orders_forward_state';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mdm_acme_orders_forward_state() FROM PUBLIC;
CREATE TRIGGER mdm_acme_orders_forward_state BEFORE UPDATE OF status ON mdm_acme_orders
FOR EACH ROW EXECUTE FUNCTION mdm_acme_orders_forward_state();

CREATE TABLE mdm_acme_enrolment_attestations (
    certificate_sha256 bytea PRIMARY KEY
        REFERENCES mdm_scep_identities(certificate_sha256)
        CHECK (octet_length(certificate_sha256) = 32),
    order_id uuid NOT NULL UNIQUE REFERENCES mdm_acme_orders(id),
    challenge_sha256 bytea NOT NULL
        REFERENCES mdm_scep_challenges(digest)
        CHECK (octet_length(challenge_sha256) = 32),
    attestation_format text NOT NULL CHECK (attestation_format = 'apple'),
    attested_spki_sha256 bytea NOT NULL CHECK (octet_length(attested_spki_sha256) = 32),
    attested_serial varchar(127) COLLATE "C" NOT NULL CHECK (attested_serial ~ '^[!-~]+$'),
    attested_udid varchar(255) COLLATE "C" CHECK (attested_udid IS NULL OR attested_udid ~ '^[!-~]+$'),
    attested_sepos_version varchar(64) COLLATE "C" CHECK (attested_sepos_version IS NULL OR attested_sepos_version ~ '^[!-~]+$'),
    attestation_leaf_sha256 bytea NOT NULL CHECK (octet_length(attestation_leaf_sha256) = 32),
    attestation_root_sha256 bytea NOT NULL CHECK (octet_length(attestation_root_sha256) = 32),
    freshness_verified_at timestamptz NOT NULL CHECK (isfinite(freshness_verified_at)),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(issued_at))
);
CREATE INDEX mdm_acme_enrolment_attestations_serial_idx ON mdm_acme_enrolment_attestations (attested_serial);
REVOKE ALL ON mdm_acme_enrolment_attestations FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_acme_enrolment_attestations TO brewmdm_app;

ALTER TABLE mdm_identity_renewal_attempts
    ADD COLUMN target_protocol text NOT NULL DEFAULT 'scep'
        CONSTRAINT mdm_identity_renewal_attempts_target_protocol_check CHECK (target_protocol IN ('scep', 'acme')),
    ADD COLUMN reason text NOT NULL DEFAULT 'expiry'
        CONSTRAINT mdm_identity_renewal_attempts_reason_check CHECK (reason IN ('expiry', 'protocol-migration'));

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_enrolment_acme_check CHECK (
    CASE event_type
        WHEN 'mdm.enrolment.acme-identity-issued' THEN (
            actor_user_id IS NULL AND actor_device_id IS NULL
            AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion','orderId','certificateSha256','attestationFormat','mode']
            AND data - ARRAY['schemaVersion','orderId','certificateSha256','attestationFormat','mode'] = '{}'::jsonb
            AND data->>'orderId' = subject_id::text
            AND jsonb_typeof(data->'certificateSha256') = 'string'
            AND (data->>'certificateSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
            AND data->>'attestationFormat' = 'apple'
            AND data->>'mode' IN ('initial', 'ade', 'replacement')
        ) IS TRUE
        WHEN 'mdm.enrolment.identity-replacement-requested' THEN (
            actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion','enrolmentId','commandId','targetProtocol','reason','sessionId']
            AND data - ARRAY['schemaVersion','enrolmentId','commandId','targetProtocol','reason','sessionId'] = '{}'::jsonb
            AND data->>'enrolmentId' = subject_id::text
            AND jsonb_typeof(data->'commandId') = 'string'
            AND (data->>'commandId') = ((data->>'commandId')::uuid)::text
            AND (data->>'commandId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data->>'targetProtocol' IN ('scep', 'acme')
            AND data->>'reason' IN ('expiry', 'protocol-migration')
            AND jsonb_typeof(data->'sessionId') = 'string'
            AND (data->>'sessionId') = ((data->>'sessionId')::uuid)::text
            AND (data->>'sessionId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        ) IS TRUE
        ELSE true
    END
) NOT VALID;

-- #1705, #1707, #1708, #1710: App Auto-Patch 4 ServiceManagement profile
-- custody, single-owner patcher label binding, opt-in rollout assignments,
-- ordered per-enrolment deployment/withdrawal state, generation-bound status
-- receipts, and active title claims feeding reporting authority and route
-- handover guards.
ALTER TABLE third_party_patcher_profile_publications
    ADD COLUMN service_management_profile bytea
        CHECK (octet_length(service_management_profile) BETWEEN 1 AND 131072);

ALTER TABLE mdm_package_catalogue_items
    ADD COLUMN patcher_label text
        CONSTRAINT mdm_package_catalogue_items_patcher_label_check
        CHECK (patcher_label IS NULL OR (
            patcher_label COLLATE "C" ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'
            AND patcher_label <> 'appautopatch'
        ));
CREATE UNIQUE INDEX mdm_package_catalogue_items_patcher_label_key
    ON mdm_package_catalogue_items (patcher_label)
    WHERE patcher_label IS NOT NULL AND retired_at IS NULL;
GRANT UPDATE (patcher_label) ON mdm_package_catalogue_items TO brewmdm_app;

CREATE TABLE third_party_patcher_rollout_assignments (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    target_kind text NOT NULL CHECK (target_kind IN ('enrolment', 'group')),
    enrolment_id uuid REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    group_id uuid REFERENCES device_groups (id) ON DELETE CASCADE,
    effect text NOT NULL CHECK (effect IN ('include', 'exclude')),
    publication_policy text CHECK (publication_policy IS NULL OR publication_policy IN ('fixed', 'follow-published')),
    publication bigint REFERENCES third_party_patcher_profile_publications (publication),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_by_session_id uuid CHECK (created_by_session_id IS NULL OR created_by_session_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    created_by_agent_use_id uuid UNIQUE REFERENCES api_token_audit_events (id),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    withdrawn_by_user_id uuid REFERENCES users (id),
    withdrawn_by_session_id uuid CHECK (withdrawn_by_session_id IS NULL OR withdrawn_by_session_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    withdrawn_by_agent_use_id uuid UNIQUE REFERENCES api_token_audit_events (id),
    withdrawn_at timestamptz CHECK (withdrawn_at IS NULL OR isfinite(withdrawn_at)),
    CONSTRAINT third_party_patcher_rollout_target_check CHECK (
        (target_kind = 'enrolment' AND enrolment_id IS NOT NULL AND group_id IS NULL)
        OR (target_kind = 'group' AND group_id IS NOT NULL AND enrolment_id IS NULL)
    ),
    CONSTRAINT third_party_patcher_rollout_effect_check CHECK (
        (effect = 'exclude' AND publication_policy IS NULL AND publication IS NULL)
        OR (effect = 'include' AND (
            (publication_policy = 'follow-published' AND publication IS NULL)
            OR (publication_policy = 'fixed' AND publication IS NOT NULL)
        ))
    ),
    CONSTRAINT third_party_patcher_rollout_created_actor_check CHECK (
        num_nonnulls(created_by_session_id, created_by_agent_use_id) = 1
    ),
    CONSTRAINT third_party_patcher_rollout_withdrawal_check CHECK (
        (withdrawn_at IS NULL AND withdrawn_by_user_id IS NULL
            AND withdrawn_by_session_id IS NULL AND withdrawn_by_agent_use_id IS NULL)
        OR (withdrawn_at IS NOT NULL AND withdrawn_by_user_id IS NOT NULL
            AND num_nonnulls(withdrawn_by_session_id, withdrawn_by_agent_use_id) = 1
            AND withdrawn_at >= created_at)
    )
);
CREATE UNIQUE INDEX third_party_patcher_rollout_assignments_live_enrolment_key
    ON third_party_patcher_rollout_assignments (enrolment_id)
    WHERE withdrawn_at IS NULL AND enrolment_id IS NOT NULL;
CREATE UNIQUE INDEX third_party_patcher_rollout_assignments_live_group_key
    ON third_party_patcher_rollout_assignments (group_id)
    WHERE withdrawn_at IS NULL AND group_id IS NOT NULL;

CREATE FUNCTION guard_third_party_patcher_rollout_assignment() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.withdrawn_at IS NOT NULL THEN
            RAISE EXCEPTION 'patcher rollout assignment starts live'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_rollout_withdrawal_check';
        END IF;
    ELSE
        IF OLD.withdrawn_at IS NOT NULL OR NEW.withdrawn_at IS NULL
           OR NEW.id IS DISTINCT FROM OLD.id
           OR NEW.target_kind IS DISTINCT FROM OLD.target_kind
           OR NEW.enrolment_id IS DISTINCT FROM OLD.enrolment_id
           OR NEW.group_id IS DISTINCT FROM OLD.group_id
           OR NEW.effect IS DISTINCT FROM OLD.effect
           OR NEW.publication_policy IS DISTINCT FROM OLD.publication_policy
           OR NEW.publication IS DISTINCT FROM OLD.publication
           OR NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id
           OR NEW.created_by_session_id IS DISTINCT FROM OLD.created_by_session_id
           OR NEW.created_by_agent_use_id IS DISTINCT FROM OLD.created_by_agent_use_id
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'patcher rollout assignment withdrawal is recorded once'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_rollout_withdrawal_check';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION guard_third_party_patcher_rollout_assignment() FROM PUBLIC;
CREATE TRIGGER third_party_patcher_rollout_assignments_guard
    BEFORE INSERT OR UPDATE ON third_party_patcher_rollout_assignments
    FOR EACH ROW EXECUTE FUNCTION guard_third_party_patcher_rollout_assignment();

REVOKE ALL ON third_party_patcher_rollout_assignments FROM PUBLIC;
GRANT SELECT, INSERT ON third_party_patcher_rollout_assignments TO brewmdm_app;
GRANT UPDATE (withdrawn_by_user_id, withdrawn_by_session_id, withdrawn_by_agent_use_id, withdrawn_at)
    ON third_party_patcher_rollout_assignments TO brewmdm_app;

-- endpoint_id uses ON DELETE SET NULL so erase_revoked_device(uuid) clears the
-- agent-device link without cascading into receipts referenced by MDM enrolment
-- states or immutable released title claims.
CREATE TABLE third_party_patcher_status_receipts (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    correlation_id uuid NOT NULL REFERENCES mdm_agent_device_correlations (id) ON DELETE CASCADE,
    correlation_epoch uuid NOT NULL CHECK (correlation_epoch <> '00000000-0000-0000-0000-000000000000'::uuid),
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at)),
    received_at timestamptz NOT NULL CHECK (isfinite(received_at) AND received_at >= observed_at),
    reported_state text NOT NULL CHECK (reported_state IN ('enabled', 'disabled')),
    helper_running boolean NOT NULL,
    compliance_status text NOT NULL CHECK (compliance_status IN (
        'not-checked', 'no-applicable-apps', 'compliant', 'pending',
        'deadline-approaching', 'overdue', 'not-reported'
    )),
    app_version text CHECK (app_version IS NULL OR octet_length(app_version) BETWEEN 1 AND 64),
    pending_count integer NOT NULL DEFAULT 0 CHECK (pending_count BETWEEN 0 AND 200),
    pending_labels jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(pending_labels) = 'array' AND jsonb_array_length(pending_labels) <= 200),
    broken_labels jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(broken_labels) = 'array' AND jsonb_array_length(broken_labels) <= 200),
    oldest_pending_since timestamptz CHECK (oldest_pending_since IS NULL OR isfinite(oldest_pending_since)),
    hard_deadline timestamptz CHECK (hard_deadline IS NULL OR isfinite(hard_deadline)),
    last_discovery_at timestamptz CHECK (last_discovery_at IS NULL OR isfinite(last_discovery_at)),
    last_successful_patch_at timestamptz CHECK (last_successful_patch_at IS NULL OR isfinite(last_successful_patch_at)),
    preferences_digest bytea CHECK (preferences_digest IS NULL OR octet_length(preferences_digest) = 32),
    receipt_digest bytea NOT NULL CHECK (octet_length(receipt_digest) = 32),
    CONSTRAINT third_party_patcher_status_receipts_gen_id_key UNIQUE (enrolment_id, authentication_generation, id),
    CONSTRAINT third_party_patcher_status_receipts_digest_key UNIQUE (enrolment_id, authentication_generation, receipt_digest)
);
CREATE INDEX third_party_patcher_status_receipts_enrolment_obs_idx
    ON third_party_patcher_status_receipts (enrolment_id, authentication_generation, observed_at DESC, id DESC);

REVOKE ALL ON third_party_patcher_status_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON third_party_patcher_status_receipts TO brewmdm_app;

CREATE TABLE third_party_patcher_enrolment_states (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    custody text NOT NULL CHECK (custody IN ('none', 'managed', 'stopping')),
    decision_state text NOT NULL CHECK (decision_state IN ('held', 'unassigned', 'eligible', 'withdrawal-pending', 'withdrawn')),
    refusal_code text CHECK (refusal_code IS NULL OR octet_length(refusal_code) BETWEEN 1 AND 64),
    desired_publication bigint REFERENCES third_party_patcher_profile_publications (publication),
    desired_catalogue_release text CHECK (desired_catalogue_release IS NULL OR (
        desired_catalogue_release COLLATE "C" ~ '^[0-9]+(\.[0-9]+){1,3}$' AND length(desired_catalogue_release) <= 32)),
    desired_installer_sha256 bytea CHECK (desired_installer_sha256 IS NULL OR octet_length(desired_installer_sha256) = 32),
    desired_preferences_sha256 bytea CHECK (desired_preferences_sha256 IS NULL OR octet_length(desired_preferences_sha256) = 32),
    desired_service_management_sha256 bytea CHECK (desired_service_management_sha256 IS NULL OR octet_length(desired_service_management_sha256) = 32),
    desired_notifications_sha256 bytea CHECK (desired_notifications_sha256 IS NULL OR octet_length(desired_notifications_sha256) = 32),
    desired_access_sha256 bytea CHECK (desired_access_sha256 IS NULL OR octet_length(desired_access_sha256) = 32),
    preferences_command_id uuid REFERENCES mdm_commands (id) ON DELETE RESTRICT,
    preferences_acked_sha256 bytea CHECK (preferences_acked_sha256 IS NULL OR octet_length(preferences_acked_sha256) = 32),
    service_management_command_id uuid REFERENCES mdm_commands (id) ON DELETE RESTRICT,
    service_management_acked_sha256 bytea CHECK (service_management_acked_sha256 IS NULL OR octet_length(service_management_acked_sha256) = 32),
    notifications_command_id uuid REFERENCES mdm_commands (id) ON DELETE RESTRICT,
    notifications_acked_sha256 bytea CHECK (notifications_acked_sha256 IS NULL OR octet_length(notifications_acked_sha256) = 32),
    access_command_id uuid REFERENCES mdm_commands (id) ON DELETE RESTRICT,
    access_acked_sha256 bytea CHECK (access_acked_sha256 IS NULL OR octet_length(access_acked_sha256) = 32),
    profiles_acknowledged_at timestamptz CHECK (profiles_acknowledged_at IS NULL OR isfinite(profiles_acknowledged_at)),
    installer_delivery_id uuid UNIQUE REFERENCES mdm_enterprise_application_deliveries (id) ON DELETE SET NULL,
    observed_installation text NOT NULL DEFAULT 'unknown' CHECK (observed_installation IN ('unknown', 'absent', 'managed', 'independent')),
    observed_installer_version text CHECK (observed_installer_version IS NULL OR octet_length(observed_installer_version) BETWEEN 1 AND 64),
    installation_verified_at timestamptz CHECK (installation_verified_at IS NULL OR isfinite(installation_verified_at)),
    stop_requested_at timestamptz CHECK (stop_requested_at IS NULL OR isfinite(stop_requested_at)),
    stop_profile_sha256 bytea CHECK (stop_profile_sha256 IS NULL OR octet_length(stop_profile_sha256) = 32),
    stop_profile_command_id uuid REFERENCES mdm_commands (id) ON DELETE RESTRICT,
    stop_profile_acknowledged_at timestamptz CHECK (stop_profile_acknowledged_at IS NULL OR isfinite(stop_profile_acknowledged_at)),
    withdrawn_at timestamptz CHECK (withdrawn_at IS NULL OR isfinite(withdrawn_at)),
    latest_status_receipt_id uuid,
    evaluated_at timestamptz NOT NULL CHECK (isfinite(evaluated_at)),
    updated_at timestamptz NOT NULL CHECK (isfinite(updated_at)),
    CONSTRAINT third_party_patcher_enrolment_states_latest_receipt_fkey
        FOREIGN KEY (enrolment_id, authentication_generation, latest_status_receipt_id)
        REFERENCES third_party_patcher_status_receipts (enrolment_id, authentication_generation, id),
    CONSTRAINT third_party_patcher_enrolment_states_desired_check CHECK (
        (desired_publication IS NULL) = (desired_catalogue_release IS NULL)
        AND (desired_publication IS NULL) = (desired_installer_sha256 IS NULL)
        AND (desired_publication IS NULL) = (desired_preferences_sha256 IS NULL)
        AND (desired_publication IS NOT NULL OR (
            desired_service_management_sha256 IS NULL
            AND desired_notifications_sha256 IS NULL
            AND desired_access_sha256 IS NULL
        ))
    ),
    CONSTRAINT third_party_patcher_enrolment_states_stop_check CHECK (
        (custody <> 'stopping' OR (stop_requested_at IS NOT NULL AND withdrawn_at IS NULL))
        AND (withdrawn_at IS NULL OR (stop_requested_at IS NOT NULL AND withdrawn_at >= stop_requested_at))
        AND (decision_state <> 'withdrawn' OR (custody = 'none' AND withdrawn_at IS NOT NULL))
        AND ((stop_profile_command_id IS NULL) = (stop_profile_sha256 IS NULL))
        AND (stop_profile_acknowledged_at IS NULL OR stop_profile_command_id IS NOT NULL)
    )
);
CREATE INDEX third_party_patcher_enrolment_states_custody_idx
    ON third_party_patcher_enrolment_states (custody, decision_state, evaluated_at);

REVOKE ALL ON third_party_patcher_enrolment_states FROM PUBLIC;
GRANT SELECT, INSERT ON third_party_patcher_enrolment_states TO brewmdm_app;
GRANT UPDATE (
    authentication_generation, custody, decision_state, refusal_code,
    desired_publication, desired_catalogue_release, desired_installer_sha256,
    desired_preferences_sha256, desired_service_management_sha256,
    desired_notifications_sha256, desired_access_sha256,
    preferences_command_id, preferences_acked_sha256,
    service_management_command_id, service_management_acked_sha256,
    notifications_command_id, notifications_acked_sha256,
    access_command_id, access_acked_sha256, profiles_acknowledged_at,
    installer_delivery_id, observed_installation, observed_installer_version, installation_verified_at,
    stop_requested_at, stop_profile_sha256, stop_profile_command_id, stop_profile_acknowledged_at,
    withdrawn_at, latest_status_receipt_id, evaluated_at, updated_at
) ON third_party_patcher_enrolment_states TO brewmdm_app;

CREATE TABLE third_party_patcher_enrolment_title_claims (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    item_id uuid NOT NULL REFERENCES mdm_package_catalogue_items (id) ON DELETE RESTRICT,
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    epoch uuid NOT NULL UNIQUE CHECK (epoch <> '00000000-0000-0000-0000-000000000000'::uuid),
    publication bigint NOT NULL REFERENCES third_party_patcher_profile_publications (publication),
    catalogue_release text NOT NULL CHECK (
        catalogue_release COLLATE "C" ~ '^[0-9]+(\.[0-9]+){1,3}$' AND length(catalogue_release) <= 32),
    patcher_label text NOT NULL CHECK (
        patcher_label COLLATE "C" ~ '^[a-z0-9][a-z0-9_.-]{0,63}$' AND patcher_label <> 'appautopatch'),
    install_mode text NOT NULL CHECK (install_mode IN ('update', 'require')),
    expected_target_version text CHECK (expected_target_version IS NULL OR octet_length(expected_target_version) BETWEEN 1 AND 255),
    state text NOT NULL CHECK (state IN ('active', 'stopping', 'released')),
    claimed_at timestamptz NOT NULL CHECK (isfinite(claimed_at)),
    stop_requested_at timestamptz CHECK (stop_requested_at IS NULL OR isfinite(stop_requested_at)),
    released_at timestamptz CHECK (released_at IS NULL OR isfinite(released_at)),
    release_reason text CHECK (release_reason IS NULL OR release_reason IN ('status-confirmed', 'profile-superseded', 'enrolment-reset')),
    released_by_status_receipt_id uuid,
    CONSTRAINT third_party_patcher_title_claims_receipt_fkey
        FOREIGN KEY (enrolment_id, authentication_generation, released_by_status_receipt_id)
        REFERENCES third_party_patcher_status_receipts (enrolment_id, authentication_generation, id),
    CONSTRAINT third_party_patcher_title_claims_state_check CHECK (
        (state = 'active' AND stop_requested_at IS NULL AND released_at IS NULL
            AND release_reason IS NULL AND released_by_status_receipt_id IS NULL)
        OR (state = 'stopping' AND stop_requested_at IS NOT NULL AND stop_requested_at >= claimed_at
            AND released_at IS NULL AND release_reason IS NULL AND released_by_status_receipt_id IS NULL)
        OR (state = 'released' AND released_at IS NOT NULL AND released_at >= claimed_at
            AND (stop_requested_at IS NULL OR released_at >= stop_requested_at)
            AND release_reason IS NOT NULL)
    ),
    CONSTRAINT third_party_patcher_title_claims_release_check CHECK (
        (release_reason = 'status-confirmed') = (released_by_status_receipt_id IS NOT NULL)
    )
);
CREATE UNIQUE INDEX third_party_patcher_title_claims_live_key
    ON third_party_patcher_enrolment_title_claims (enrolment_id, item_id)
    WHERE state IN ('active', 'stopping');
CREATE INDEX third_party_patcher_title_claims_item_live_idx
    ON third_party_patcher_enrolment_title_claims (item_id, state)
    WHERE state IN ('active', 'stopping');
CREATE INDEX third_party_patcher_title_claims_active_idx
    ON third_party_patcher_enrolment_title_claims (enrolment_id, authentication_generation)
    WHERE state = 'active';

CREATE FUNCTION guard_third_party_patcher_title_claim() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'active' THEN
            RAISE EXCEPTION 'patcher title claim starts active'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        PERFORM 1 FROM public.mdm_package_catalogue_items item
            WHERE item.id = NEW.item_id
              AND item.delivery_route = 'patcher'
              AND item.retired_at IS NULL
              AND item.patcher_label = NEW.patcher_label
            FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'patcher title claim requires a live patcher-route catalogue item with matching label'
                USING ERRCODE = '23514', CONSTRAINT = 'mdm_package_catalogue_items_patcher_claims_active_check';
        END IF;
    ELSE
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.enrolment_id IS DISTINCT FROM OLD.enrolment_id
           OR NEW.item_id IS DISTINCT FROM OLD.item_id
           OR NEW.authentication_generation IS DISTINCT FROM OLD.authentication_generation
           OR NEW.epoch IS DISTINCT FROM OLD.epoch
           OR NEW.publication IS DISTINCT FROM OLD.publication
           OR NEW.catalogue_release IS DISTINCT FROM OLD.catalogue_release
           OR NEW.patcher_label IS DISTINCT FROM OLD.patcher_label
           OR NEW.install_mode IS DISTINCT FROM OLD.install_mode
           OR NEW.expected_target_version IS DISTINCT FROM OLD.expected_target_version
           OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at THEN
            RAISE EXCEPTION 'patcher title claim provenance is immutable'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        IF OLD.state = 'released' THEN
            RAISE EXCEPTION 'released patcher title claim is terminal'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        IF OLD.state = 'active' AND NEW.state = 'released'
           AND NEW.release_reason = 'status-confirmed' THEN
            RAISE EXCEPTION 'status-confirmed release requires stopping state first'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        IF OLD.state = 'stopping' AND (NEW.state <> 'released' OR NEW.stop_requested_at IS DISTINCT FROM OLD.stop_requested_at) THEN
            RAISE EXCEPTION 'stopping patcher title claim moves only to released'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION guard_third_party_patcher_title_claim() FROM PUBLIC;
CREATE TRIGGER third_party_patcher_title_claims_guard
    BEFORE INSERT OR UPDATE ON third_party_patcher_enrolment_title_claims
    FOR EACH ROW EXECUTE FUNCTION guard_third_party_patcher_title_claim();

CREATE FUNCTION refuse_catalogue_patcher_change_with_active_claims() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.third_party_patcher_enrolment_title_claims claim
        WHERE claim.item_id = NEW.id AND claim.state IN ('active', 'stopping')
    ) THEN
        RAISE EXCEPTION 'catalogue item still has live patcher claims'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_package_catalogue_items_patcher_claims_active_check';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION refuse_catalogue_patcher_change_with_active_claims() FROM PUBLIC;
CREATE TRIGGER mdm_package_catalogue_items_patcher_claims_guard
    BEFORE UPDATE OF delivery_route, patcher_label, retired_at ON mdm_package_catalogue_items
    FOR EACH ROW
    WHEN (OLD.delivery_route = 'patcher' AND (
        NEW.delivery_route <> 'patcher'
        OR NEW.patcher_label IS DISTINCT FROM OLD.patcher_label
        OR NEW.retired_at IS NOT NULL
    ))
    EXECUTE FUNCTION refuse_catalogue_patcher_change_with_active_claims();

REVOKE ALL ON third_party_patcher_enrolment_title_claims FROM PUBLIC;
GRANT SELECT, INSERT ON third_party_patcher_enrolment_title_claims TO brewmdm_app;
GRANT UPDATE (state, stop_requested_at, released_at, release_reason, released_by_status_receipt_id)
    ON third_party_patcher_enrolment_title_claims TO brewmdm_app;

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_patcher_label_check CHECK (
    event_type <> 'mdm.package-catalogue.patcher-label-changed' OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'itemId' = subject_id::text
        AND data ?& ARRAY['schemaVersion','itemId','patcherLabel','previousPatcherLabel']
        AND data - ARRAY['schemaVersion','itemId','patcherLabel','previousPatcherLabel','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
        AND (data->'patcherLabel' = 'null'::jsonb OR (
            jsonb_typeof(data->'patcherLabel') = 'string'
            AND (data->>'patcherLabel') COLLATE "C" ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'
            AND (data->>'patcherLabel') <> 'appautopatch'
        ))
        AND (data->'previousPatcherLabel' = 'null'::jsonb OR (
            jsonb_typeof(data->'previousPatcherLabel') = 'string'
            AND (data->>'previousPatcherLabel') COLLATE "C" ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'
            AND (data->>'previousPatcherLabel') <> 'appautopatch'
        ))
        AND (data->'patcherLabel') <> (data->'previousPatcherLabel')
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

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_third_party_patcher_rollout_check CHECK (
    event_type NOT IN ('mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn') OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'assignmentId' = subject_id::text
        AND data ?& ARRAY['schemaVersion','assignmentId','targetKind','targetId','effect']
        AND data - ARRAY['schemaVersion','assignmentId','targetKind','targetId','effect','publicationPolicy','publication','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
        AND data->>'targetKind' IN ('enrolment', 'group')
        AND (data->>'targetId') = ((data->>'targetId')::uuid)::text
        AND (data->>'targetId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        AND data->>'effect' IN ('include', 'exclude')
        AND (
            (data->>'effect' = 'exclude' AND NOT (data ?| ARRAY['publicationPolicy','publication']))
            OR (data->>'effect' = 'include'
                AND data->>'publicationPolicy' IN ('fixed', 'follow-published')
                AND ((data->>'publicationPolicy' = 'fixed') = (data ? 'publication'))
                AND (NOT (data ? 'publication') OR (
                    jsonb_typeof(data->'publication') = 'number'
                    AND (data->>'publication') ~ '^[1-9][0-9]{0,18}$'
                )))
        )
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

-- #2358, #288: Return to Service authorised successor handoff, sealed
-- bootstrap escrow, ADE bridge supersession transition, secret-free XML key
-- enforcement, and widened destructive audit check. Combined with #2941 cohort
-- source registration in one sorted lock_mdm_cohort_sources() update.
CREATE TABLE public.mdm_rts_successor_handoffs (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    command_id uuid NOT NULL UNIQUE REFERENCES public.mdm_commands(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    mode text NOT NULL CHECK (mode IN ('ade', 'profile')),
    predecessor_enrolment_id uuid NOT NULL,
    device_channel_id varchar(255) NOT NULL,
    predecessor_authentication_generation uuid NOT NULL
        CHECK (predecessor_authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    predecessor_certificate_sha256 bytea NOT NULL
        REFERENCES public.mdm_scep_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT
        CHECK (octet_length(predecessor_certificate_sha256) = 32),
    predecessor_ade_challenge_sha256 bytea
        REFERENCES public.mdm_ade_profile_provenance(challenge_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT
        CHECK (predecessor_ade_challenge_sha256 IS NULL OR octet_length(predecessor_ade_challenge_sha256) = 32),
    wifi_profile_id uuid NOT NULL REFERENCES public.mdm_profiles(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    wifi_profile_sha256 bytea NOT NULL CHECK (octet_length(wifi_profile_sha256) = 32),
    preserve_apps boolean NOT NULL DEFAULT false,
    retry_enrollment boolean NOT NULL DEFAULT false,
    successor_rights_mask bigint CHECK (successor_rights_mask IS NULL OR successor_rights_mask BETWEEN 1 AND 8191),
    approved_by uuid NOT NULL REFERENCES public.users(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    approved_session_id uuid CHECK (approved_session_id IS NULL OR approved_session_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    approved_agent_use_id uuid REFERENCES public.api_token_audit_events(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    state text NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'delivered', 'completed', 'expired', 'revoked', 'voided', 'failed')),
    delivered_at timestamptz CHECK (delivered_at IS NULL OR isfinite(delivered_at)),
    terminal_at timestamptz CHECK (terminal_at IS NULL OR isfinite(terminal_at)),
    successor_challenge_sha256 bytea UNIQUE
        REFERENCES public.mdm_issued_profile_rights(challenge_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT
        CHECK (successor_challenge_sha256 IS NULL OR octet_length(successor_challenge_sha256) = 32),
    successor_certificate_sha256 bytea UNIQUE
        REFERENCES public.mdm_scep_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT
        CHECK (successor_certificate_sha256 IS NULL OR octet_length(successor_certificate_sha256) = 32),
    successor_authentication_generation uuid
        CHECK (successor_authentication_generation IS NULL OR successor_authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    UNIQUE (id, predecessor_ade_challenge_sha256, device_channel_id, predecessor_enrolment_id),
    FOREIGN KEY (predecessor_enrolment_id, device_channel_id)
        REFERENCES public.mdm_enrolments(id, device_channel_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    CHECK (num_nonnulls(approved_session_id, approved_agent_use_id) = 1),
    CHECK (expires_at > created_at AND expires_at <= created_at + make_interval(secs => 604800)),
    CHECK (
        (mode = 'ade' AND predecessor_ade_challenge_sha256 IS NOT NULL AND successor_rights_mask IS NULL)
        OR (mode = 'profile' AND successor_rights_mask IS NOT NULL)
    ),
    CHECK (delivered_at IS NULL OR delivered_at >= created_at),
    CHECK (terminal_at IS NULL OR (terminal_at >= created_at AND (delivered_at IS NULL OR terminal_at >= delivered_at))),
    CHECK (successor_challenge_sha256 IS NULL OR predecessor_ade_challenge_sha256 IS NULL OR successor_challenge_sha256 <> predecessor_ade_challenge_sha256),
    CHECK (successor_certificate_sha256 IS NULL OR (successor_challenge_sha256 IS NOT NULL AND successor_certificate_sha256 <> predecessor_certificate_sha256)),
    CHECK (successor_authentication_generation IS NULL OR successor_authentication_generation <> predecessor_authentication_generation),
    CHECK (
        (state = 'queued' AND delivered_at IS NULL AND terminal_at IS NULL
            AND successor_challenge_sha256 IS NULL AND successor_certificate_sha256 IS NULL
            AND successor_authentication_generation IS NULL)
        OR (state = 'delivered' AND delivered_at IS NOT NULL AND terminal_at IS NULL
            AND successor_authentication_generation IS NULL
            AND (mode = 'ade' OR successor_challenge_sha256 IS NOT NULL))
        OR (state = 'completed' AND delivered_at IS NOT NULL AND terminal_at IS NOT NULL
            AND successor_challenge_sha256 IS NOT NULL AND successor_certificate_sha256 IS NOT NULL
            AND successor_authentication_generation IS NOT NULL)
        OR (state IN ('expired', 'revoked', 'voided', 'failed') AND terminal_at IS NOT NULL
            AND successor_authentication_generation IS NULL)
    )
);

CREATE UNIQUE INDEX mdm_rts_successor_handoffs_one_open_channel
    ON public.mdm_rts_successor_handoffs (device_channel_id)
    WHERE state IN ('queued', 'delivered');

CREATE INDEX mdm_rts_successor_handoffs_enrolment_idx
    ON public.mdm_rts_successor_handoffs (predecessor_enrolment_id, created_at DESC);

CREATE TABLE public.mdm_rts_successor_bootstrap_escrow (
    handoff_id uuid PRIMARY KEY REFERENCES public.mdm_rts_successor_handoffs(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 8192),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at))
);

CREATE FUNCTION public.mdm_rts_successor_handoffs_guard_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.state IN ('completed', 'expired', 'revoked', 'voided', 'failed') THEN
        RAISE EXCEPTION 'RTS successor handoff terminal mutation refused'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_rts_successor_handoffs_guard_transition';
    END IF;
    IF OLD.delivered_at IS NOT NULL AND NEW.delivered_at IS DISTINCT FROM OLD.delivered_at THEN
        RAISE EXCEPTION 'RTS successor handoff delivery timestamp is immutable'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_rts_successor_handoffs_guard_transition';
    END IF;
    IF OLD.successor_challenge_sha256 IS NOT NULL AND NEW.successor_challenge_sha256 IS DISTINCT FROM OLD.successor_challenge_sha256 THEN
        RAISE EXCEPTION 'RTS successor challenge is immutable'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_rts_successor_handoffs_guard_transition';
    END IF;
    IF OLD.successor_certificate_sha256 IS NOT NULL AND NEW.successor_certificate_sha256 IS DISTINCT FROM OLD.successor_certificate_sha256 THEN
        RAISE EXCEPTION 'RTS successor certificate is immutable'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_rts_successor_handoffs_guard_transition';
    END IF;
    IF OLD.state = 'delivered' AND NEW.state = 'queued' THEN
        RAISE EXCEPTION 'RTS successor handoff cannot revert to queued'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_rts_successor_handoffs_guard_transition';
    END IF;
    IF OLD.state = 'queued' AND NEW.state = 'completed' THEN
        RAISE EXCEPTION 'RTS successor handoff cannot complete before delivery'
            USING ERRCODE = '23514', CONSTRAINT = 'mdm_rts_successor_handoffs_guard_transition';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.mdm_rts_successor_handoffs_guard_transition() FROM PUBLIC;
CREATE TRIGGER mdm_rts_successor_handoffs_guard_transition
    BEFORE UPDATE ON public.mdm_rts_successor_handoffs
    FOR EACH ROW EXECUTE FUNCTION public.mdm_rts_successor_handoffs_guard_transition();

CREATE FUNCTION public.mdm_rts_successor_bootstrap_escrow_drop_terminal() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    DELETE FROM public.mdm_rts_successor_bootstrap_escrow WHERE handoff_id = NEW.id;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.mdm_rts_successor_bootstrap_escrow_drop_terminal() FROM PUBLIC;
CREATE TRIGGER mdm_rts_successor_bootstrap_escrow_drop_terminal
    AFTER UPDATE OF state ON public.mdm_rts_successor_handoffs
    FOR EACH ROW
    WHEN (NEW.state IN ('completed', 'expired', 'revoked', 'voided', 'failed'))
    EXECUTE FUNCTION public.mdm_rts_successor_bootstrap_escrow_drop_terminal();

REVOKE ALL ON public.mdm_rts_successor_handoffs, public.mdm_rts_successor_bootstrap_escrow FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_rts_successor_handoffs, public.mdm_rts_successor_bootstrap_escrow TO brewmdm_app;
GRANT UPDATE (state, delivered_at, terminal_at, successor_challenge_sha256, successor_certificate_sha256, successor_authentication_generation)
    ON public.mdm_rts_successor_handoffs TO brewmdm_app;
GRANT DELETE ON public.mdm_rts_successor_bootstrap_escrow TO brewmdm_app;

ALTER TABLE public.mdm_ade_bridge_events
    ADD COLUMN rts_handoff_id uuid,
    ADD CONSTRAINT mdm_ade_event_rts_handoff_fk
        FOREIGN KEY (rts_handoff_id, challenge_sha256, device_channel_id, actual_enrolment_id)
        REFERENCES public.mdm_rts_successor_handoffs (id, predecessor_ade_challenge_sha256, device_channel_id, predecessor_enrolment_id)
        ON UPDATE NO ACTION ON DELETE RESTRICT,
    ADD CONSTRAINT mdm_ade_event_rts_handoff_binding_check
        CHECK (rts_handoff_id IS NULL OR (device_channel_id IS NOT NULL AND actual_enrolment_id IS NOT NULL)),
    DROP CONSTRAINT mdm_ade_bridge_events_reason_check,
    DROP CONSTRAINT mdm_ade_bridge_events_check9,
    DROP CONSTRAINT mdm_ade_bridge_events_check12,
    ADD CONSTRAINT mdm_ade_bridge_events_reason_check
        CHECK (reason IN ('deadline', 'credential-version', 'eligibility-lost', 'replacement', 'rts-profile-transition', 'signed-checkout', 'owner-retirement')),
    ADD CONSTRAINT mdm_ade_bridge_events_check9
        CHECK (num_nonnulls(successor_challenge_sha256, rts_handoff_id) =
            CASE WHEN kind = 'superseded' THEN 1 ELSE 0 END),
    ADD CONSTRAINT mdm_ade_bridge_events_check12
        CHECK ((
            (kind = 'expired' AND reason IN ('deadline', 'credential-version', 'eligibility-lost'))
            OR (kind = 'superseded' AND (
                (reason = 'replacement' AND successor_challenge_sha256 IS NOT NULL AND rts_handoff_id IS NULL)
                OR (reason = 'rts-profile-transition' AND rts_handoff_id IS NOT NULL AND successor_challenge_sha256 IS NULL)
            ))
            OR (kind = 'checked-out' AND reason = 'signed-checkout')
            OR (kind = 'retired' AND reason = 'owner-retirement')
            OR (kind NOT IN ('expired', 'superseded', 'checked-out', 'retired') AND reason IS NULL)
        ) IS TRUE);

CREATE INDEX mdm_ade_event_rts_handoff
    ON public.mdm_ade_bridge_events (rts_handoff_id)
    WHERE rts_handoff_id IS NOT NULL;

-- #2941 and #2358: register mdm_device_channel_reinstatements and
-- mdm_rts_successor_handoffs as cohort sources and update
-- lock_mdm_cohort_sources() in exact COLLATE "C" order to match
-- internal/mdm/cohort/sources.go.
INSERT INTO public.mdm_cohort_source_registry (source_name, key_columns) VALUES
    ('mdm_device_channel_reinstatements', ARRAY['retirement_id']),
    ('mdm_rts_successor_handoffs', ARRAY['id']);

CREATE TRIGGER mdm_cohort_source_movement
    AFTER INSERT OR UPDATE OR DELETE ON public.mdm_device_channel_reinstatements
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate
    BEFORE TRUNCATE ON public.mdm_device_channel_reinstatements
    FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_mdm_cohort_receipt_mutation();

CREATE TRIGGER mdm_cohort_source_movement
    AFTER INSERT OR UPDATE OR DELETE ON public.mdm_rts_successor_handoffs
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate
    BEFORE TRUNCATE ON public.mdm_rts_successor_handoffs
    FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_mdm_cohort_receipt_mutation();

CREATE OR REPLACE FUNCTION public.lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
 LOCK TABLE public.advisory_findings,public.advisory_package_assessments,public.advisory_refreshes,public.custom_attribute_admin_values,public.custom_attribute_definition_sets,public.custom_attribute_reports,public.custom_attribute_values,public.device_custodian_assignments,public.device_details,public.device_fact_heads,public.device_fact_observations,public.device_group_memberships,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.device_operator_note_entries,public.device_operator_note_revisions,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_assignment_completions,public.mdm_ade_assignment_intents,public.mdm_ade_bridge_admissions,public.mdm_ade_bridge_assignment_receipts,public.mdm_ade_bridge_authentications,public.mdm_ade_bridge_events,public.mdm_ade_bridge_observations,public.mdm_ade_bridge_readbacks,public.mdm_ade_bridge_renewals,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_enrolment_bridges,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profile_provenance,public.mdm_ade_profiles,public.mdm_ade_sync_attempts,public.mdm_ade_sync_receipts,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_channel_reinstatements,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_device_os_observations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_reveal_challenge_bindings,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_rts_successor_handoffs,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_update_latest_group_links,public.mdm_update_latest_group_resolutions,public.mdm_update_latest_intents,public.mdm_users,public.policy_device_heads,public.posture_rule_result_states,public.posture_verdict_states IN SHARE MODE NOWAIT;
END;
$$;
REVOKE ALL ON FUNCTION public.lock_mdm_cohort_sources() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lock_mdm_cohort_sources() TO brewmdm_app;

-- Keep ReturnToService payloads out of mdm_commands.raw_payload while
-- preserving fragment 000000001043's XML-parsed key inspection against CDATA,
-- whitespace and character references.
ALTER TABLE public.mdm_commands DROP CONSTRAINT mdm_commands_destructive_secret_free_check;
ALTER TABLE public.mdm_commands ADD CONSTRAINT mdm_commands_destructive_secret_free_check CHECK (
    request_type NOT IN ('DeviceLock', 'EraseDevice', 'ClearPasscode')
    OR (
        substring(raw_payload FROM 1 FOR 5) = convert_to('<?xml', 'UTF8')
        AND NOT xpath_exists(
            '//*[local-name()="key"][normalize-space(.)="PIN" or normalize-space(.)="UnlockToken" or normalize-space(.)="ReturnToService" or normalize-space(.)="WiFiProfileData" or normalize-space(.)="MDMProfileData" or normalize-space(.)="BootstrapToken"]',
            XMLPARSE(DOCUMENT convert_from(raw_payload, 'UTF8'))
        )
    )
) NOT VALID;

-- Admit closed Return to Service modes ('ade', 'profile') on iOS EraseDevice
-- in the existing value-free destructive command audit event.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_destructive_command_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_destructive_command_check CHECK (
    event_type <> 'mdm.destructive-command.requested' OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '2'::jsonb
        AND data ?& ARRAY['schemaVersion', 'sessionKind', 'commandUuid', 'command', 'platform', 'messageIncluded', 'phoneNumberIncluded', 'pinIncluded', 'preserveDataPlan', 'disallowProximitySetup', 'obliterationBehavior', 'returnToService', 'unlockTokenSource']
        AND data - ARRAY['schemaVersion', 'sessionKind', 'commandUuid', 'command', 'platform', 'messageIncluded', 'phoneNumberIncluded', 'pinIncluded', 'preserveDataPlan', 'disallowProximitySetup', 'obliterationBehavior', 'returnToService', 'unlockTokenSource'] = '{}'::jsonb
        AND jsonb_typeof(data -> 'sessionKind') = 'string'
        AND data ->> 'sessionKind' IN ('credential', 'oidc', 'agent-credential')
        AND jsonb_typeof(data -> 'commandUuid') = 'string'
        AND data ->> 'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data ->> 'commandUuid' <> '00000000-0000-0000-0000-000000000000'
        AND jsonb_typeof(data -> 'command') = 'string'
        AND data ->> 'command' IN ('DeviceLock', 'EraseDevice', 'ClearPasscode')
        AND jsonb_typeof(data -> 'platform') = 'string'
        AND data ->> 'platform' IN ('macOS', 'iOS')
        AND jsonb_typeof(data -> 'messageIncluded') = 'boolean'
        AND jsonb_typeof(data -> 'phoneNumberIncluded') = 'boolean'
        AND jsonb_typeof(data -> 'pinIncluded') = 'boolean'
        AND jsonb_typeof(data -> 'preserveDataPlan') = 'boolean'
        AND jsonb_typeof(data -> 'disallowProximitySetup') = 'boolean'
        AND jsonb_typeof(data -> 'obliterationBehavior') = 'string'
        AND data ->> 'obliterationBehavior' IN ('DoNotObliterate', 'not-applicable')
        AND jsonb_typeof(data -> 'returnToService') = 'string'
        AND data ->> 'returnToService' IN ('not-requested', 'not-applicable', 'ade', 'profile')
        AND (data ->> 'returnToService' NOT IN ('ade', 'profile') OR (data ->> 'platform' = 'iOS' AND data ->> 'command' = 'EraseDevice'))
        AND jsonb_typeof(data -> 'unlockTokenSource') = 'string'
        AND data ->> 'unlockTokenSource' IN ('escrow', 'not-applicable')
        AND (data ->> 'platform' = 'iOS' OR (data ->> 'command' <> 'ClearPasscode' AND data ->> 'returnToService' = 'not-applicable' AND data ->> 'unlockTokenSource' = 'not-applicable'))
        AND (data ->> 'platform' = 'macOS' OR (data -> 'pinIncluded' = 'false'::jsonb AND data ->> 'obliterationBehavior' = 'not-applicable'))
    ) IS TRUE
) NOT VALID;

ALTER TABLE mdm_declarations DROP CONSTRAINT mdm_declarations_legacy_origin_check;
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_legacy_origin_check CHECK (
    (declaration_type NOT IN ('com.apple.configuration.legacy', 'com.apple.configuration.legacy.interactive')
        OR origin = 'profile_route')
    AND (origin <> 'profile_route' OR
        (declaration_class = 'configuration'
            AND declaration_type IN ('com.apple.configuration.legacy', 'com.apple.configuration.legacy.interactive')) OR
        (declaration_class = 'activation' AND declaration_type = 'com.apple.activation.simple') OR
        (declaration_class = 'asset' AND declaration_type = 'com.apple.asset.data'))
) NOT VALID;

ALTER TABLE mdm_profile_assignments
    ADD COLUMN presentation text NOT NULL DEFAULT 'automatic'
        CONSTRAINT mdm_profile_assignments_presentation_kind_check CHECK (presentation IN ('automatic', 'interactive')),
    ADD COLUMN visible_name text,
    ADD CONSTRAINT mdm_profile_assignments_presentation_check CHECK (
        (visible_name IS NULL OR (
            octet_length(visible_name) > 0
            AND visible_name !~ E'[\\x01-\\x1F\\x7F-\\x9F\\u202A-\\u202E\\u2066-\\u2069\\u2028\\u2029\\u200E\\u200F\\u061C\\u200B\\u200C\\u200D\\u2060\\uFEFF]'
            AND visible_name !~ E'^[[:space:]]|[[:space:]]$'
        ))
        AND (
            (presentation = 'automatic' AND visible_name IS NULL)
            OR (presentation = 'interactive'
                AND owner = 'direct'
                AND desired_route = 'declarative'
                AND (NOT desired_present OR visible_name IS NOT NULL))
        )
    );
GRANT UPDATE (presentation, visible_name) ON mdm_profile_assignments TO brewmdm_app;

ALTER TABLE mdm_profile_intent_receipts
    ADD COLUMN presentation text NOT NULL DEFAULT 'automatic'
        CONSTRAINT mdm_profile_intent_receipts_presentation_kind_check CHECK (presentation IN ('automatic', 'interactive')),
    ADD COLUMN visible_name text,
    ADD CONSTRAINT mdm_profile_intent_receipts_presentation_check CHECK (
        (visible_name IS NULL OR (
            octet_length(visible_name) > 0
            AND visible_name !~ E'[\\x01-\\x1F\\x7F-\\x9F\\u202A-\\u202E\\u2066-\\u2069\\u2028\\u2029\\u200E\\u200F\\u061C\\u200B\\u200C\\u200D\\u2060\\uFEFF]'
            AND visible_name !~ E'^[[:space:]]|[[:space:]]$'
        ))
        AND (
            (presentation = 'automatic' AND visible_name IS NULL)
            OR (presentation = 'interactive'
                AND authority <> 'layer_composition'
                AND (NOT desired_present OR visible_name IS NOT NULL))
        )
    );

CREATE OR REPLACE FUNCTION mdm_profile_assignment_adopt_layer()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.owner <> 'direct' OR NEW.owner <> 'layer'
       OR OLD.presentation <> 'automatic' OR NEW.presentation <> 'automatic'
       OR OLD.desired_present OR OLD.transition_state <> 'absent'
       OR OLD.blocking_predecessor_queue_id IS NOT NULL
       OR EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership ownership
                  JOIN public.mdm_enrolment_queue queue ON queue.id = ownership.queue_id
                  WHERE ownership.assignment_id = OLD.id AND queue.state IN ('queued', 'in_flight'))
       OR EXISTS (SELECT 1 FROM public.mdm_profile_documents document WHERE document.assignment_id = OLD.id) THEN
        RAISE EXCEPTION 'layer adoption refused';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mdm_profile_assignment_adopt_layer() FROM PUBLIC;

ALTER TABLE mdm_profile_route_actions
    ADD COLUMN asset_server_token text
        CHECK (asset_server_token IS NULL OR octet_length(asset_server_token) = 64);

-- #3073 AC3: downloading any profile (including one carrying a Wi-Fi password
-- or other secret) records who downloaded which profile and revision, the
-- source route used and whether the returned bytes were signed. The subject is
-- the immutable mdm_profiles.id byte revision; no display name, profile bytes
-- or secret can enter audit_events.data.
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_profile_download_check CHECK (
    event_type <> 'mdm.profile.downloaded' OR (
        actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data ?& ARRAY['schemaVersion','profileId','source','signed']
        AND jsonb_typeof(data->'profileId') = 'string'
        AND data->>'profileId' = subject_id::text
        AND jsonb_typeof(data->'source') = 'string'
        AND jsonb_typeof(data->'signed') = 'boolean'
        AND CASE WHEN data ? 'sessionId' THEN
                jsonb_typeof(data->'sessionId') = 'string'
                AND (data->>'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'sessionId' <> '00000000-0000-0000-0000-000000000000'
                AND NOT (data ?| ARRAY['agentCredentialId','agentUseId'])
            ELSE
                data ?& ARRAY['agentCredentialId','agentUseId']
                AND jsonb_typeof(data->'agentCredentialId') = 'string'
                AND (data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data->'agentUseId') = 'string'
                AND (data->>'agentUseId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'agentUseId' <> '00000000-0000-0000-0000-000000000000'
            END
        AND CASE data->>'source'
            WHEN 'profile' THEN
                data - ARRAY['schemaVersion','profileId','source','signed','libraryRevision','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
                AND (NOT (data ? 'libraryRevision') OR brewmdm_filevault_positive_bigint(data->'libraryRevision'))
            WHEN 'assignment_revision' THEN
                data ?& ARRAY['assignmentId','revision']
                AND data - ARRAY['schemaVersion','profileId','source','signed','assignmentId','revision','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
                AND jsonb_typeof(data->'assignmentId') = 'string'
                AND (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'assignmentId' <> '00000000-0000-0000-0000-000000000000'
                AND brewmdm_filevault_positive_bigint(data->'revision')
            WHEN 'editor_document' THEN
                data ?& ARRAY['documentId','documentRevisionId']
                AND data - ARRAY['schemaVersion','profileId','source','signed','documentId','documentRevisionId','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
                AND jsonb_typeof(data->'documentId') = 'string'
                AND (data->>'documentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'documentId' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data->'documentRevisionId') = 'string'
                AND (data->>'documentRevisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'documentRevisionId' <> '00000000-0000-0000-0000-000000000000'
            WHEN 'delivery' THEN
                data ?& ARRAY['enrolmentId','deliveryId']
                AND data - ARRAY['schemaVersion','profileId','source','signed','enrolmentId','deliveryId','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
                AND jsonb_typeof(data->'enrolmentId') = 'string'
                AND (data->>'enrolmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'enrolmentId' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data->'deliveryId') = 'string'
                AND (data->>'deliveryId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'deliveryId' <> '00000000-0000-0000-0000-000000000000'
            WHEN 'enrolment_compiled' THEN
                data ?& ARRAY['enrolmentId','assignmentId','generation']
                AND data - ARRAY['schemaVersion','profileId','source','signed','enrolmentId','assignmentId','generation','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
                AND jsonb_typeof(data->'enrolmentId') = 'string'
                AND (data->>'enrolmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'enrolmentId' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data->'assignmentId') = 'string'
                AND (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'assignmentId' <> '00000000-0000-0000-0000-000000000000'
                AND brewmdm_filevault_positive_bigint(data->'generation')
            ELSE false
        END
    ) IS TRUE
) NOT VALID;

-- #389: Activation Lock server-created bypass code reveal selector,
-- crashed-admission recovery and closed audit shapes.

ALTER TABLE public.mdm_activation_lock_reveal_challenges
    ADD COLUMN escrow_source text NOT NULL DEFAULT 'device'
        CHECK (escrow_source IN ('device', 'server')),
    DROP CONSTRAINT mdm_activation_lock_reveal_challenges_legacy_selector_check,
    ADD CONSTRAINT mdm_activation_lock_reveal_challenges_source_selector_check CHECK (
        (escrow_source = 'device' AND escrow_id IS NULL)
        OR (escrow_source = 'server'
            AND escrow_id IS NOT NULL
            AND escrow_id <> '00000000-0000-0000-0000-000000000000'::uuid)
    );

CREATE INDEX mdm_activation_lock_server_attempts_open_idx
    ON public.mdm_activation_lock_server_attempts (admitted_at, confirmation_id)
    WHERE outcome IS NULL;

CREATE FUNCTION mdm_activation_lock_server_code_status(p_enrolment_id uuid)
RETURNS TABLE (
    server_code_id uuid,
    authentication_generation uuid,
    escrow_current boolean,
    product_family text,
    sealed_at timestamptz,
    latest_confirmation_id uuid,
    latest_admitted_at timestamptz,
    latest_outcome text,
    latest_settled_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT k.id,
        k.authentication_generation,
        k.authentication_generation IS NOT DISTINCT FROM d.authentication_generation,
        k.product_family,
        k.sealed_at,
        a.confirmation_id,
        a.admitted_at,
        a.outcome,
        a.settled_at
    FROM public.mdm_enrolments e
    JOIN public.mdm_devices d ON d.device_channel_id = e.device_channel_id
    JOIN public.mdm_activation_lock_server_codes k ON k.device_channel_id = e.device_channel_id
    LEFT JOIN LATERAL (
        SELECT x.confirmation_id, x.admitted_at, x.outcome, x.settled_at
        FROM public.mdm_activation_lock_server_attempts x
        WHERE x.server_code_id = k.id
        ORDER BY x.admitted_at DESC, x.confirmation_id DESC
        LIMIT 1
    ) a ON true
    WHERE e.id = p_enrolment_id AND k.dek_generation = 1 AND k.aad_version = 1
$$;

CREATE FUNCTION mdm_activation_lock_server_attempt_settle_stale(p_cutoff timestamptz, p_limit integer)
RETURNS TABLE (
    enrolment_id uuid,
    server_code_id uuid,
    confirmation_id uuid,
    settled_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
#variable_conflict use_column
BEGIN
    IF p_cutoff IS NULL OR NOT pg_catalog.isfinite(p_cutoff)
        OR p_limit IS NULL OR p_limit < 1 OR p_limit > 256 THEN
        RAISE EXCEPTION 'invalid stale Activation Lock attempt settlement bounds' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    WITH stale AS (
        SELECT a.confirmation_id
        FROM public.mdm_activation_lock_server_attempts a
        WHERE a.outcome IS NULL AND a.admitted_at <= p_cutoff
        ORDER BY a.admitted_at, a.confirmation_id
        LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    ), settled AS (
        UPDATE public.mdm_activation_lock_server_attempts a
        SET outcome = 'unknown',
            settled_at = GREATEST(pg_catalog.clock_timestamp(), a.admitted_at)
        FROM stale s
        WHERE a.confirmation_id = s.confirmation_id AND a.outcome IS NULL
        RETURNING a.server_code_id, a.confirmation_id, a.settled_at
    )
    SELECT k.enrolment_id, settled.server_code_id, settled.confirmation_id, settled.settled_at
    FROM settled
    JOIN public.mdm_activation_lock_server_codes k ON k.id = settled.server_code_id;
END;
$$;

REVOKE ALL ON FUNCTION
    mdm_activation_lock_server_code_status(uuid),
    mdm_activation_lock_server_attempt_settle_stale(timestamptz, integer)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    mdm_activation_lock_server_code_status(uuid),
    mdm_activation_lock_server_attempt_settle_stale(timestamptz, integer)
TO brewmdm_app;

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_activation_lock_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_activation_lock_check CHECK (
    event_type NOT IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') OR (
        actor_device_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND (event_type = 'mdm.activation-lock.bypass-code-baseline'
            OR (subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid))
        AND (
            (
                event_type = 'mdm.activation-lock.bypass-code-baseline'
                AND actor_user_id IS NULL
                AND subject_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'count']
                AND data - ARRAY['schemaVersion', 'count'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'count') = 'number'
                AND data ->> 'count' ~ '^[1-9][0-9]{0,8}$'
            ) OR (
                event_type = 'mdm.activation-lock.bypass-code-escrowed'
                AND actor_user_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'commandUuid']
                AND data - ARRAY['schemaVersion', 'commandUuid'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'commandUuid') = 'string'
                AND data ->> 'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            ) OR (
                event_type = 'mdm.activation-lock.bypass-code-missed'
                AND actor_user_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'platform', 'windowEndsAt']
                AND data - ARRAY['schemaVersion', 'platform', 'windowEndsAt'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'platform') = 'string'
                AND data ->> 'platform' IN ('ios', 'macos')
                AND jsonb_typeof(data -> 'windowEndsAt') = 'string'
                AND data ->> 'windowEndsAt' ~ 'Z$'
            ) OR (
                event_type = 'mdm.activation-lock.bypass-code-revealed'
                AND actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data ?& ARRAY['schemaVersion', 'escrowId', 'reasonCode', 'stepUp', 'escrowGeneration', 'escrowCurrent']
                AND data - ARRAY['schemaVersion', 'escrowId', 'reasonCode', 'stepUp', 'escrowGeneration', 'escrowCurrent', 'escrowSource'] = '{}'::jsonb
                AND (jsonb_typeof(data -> 'escrowGeneration') = 'null'
                    OR (jsonb_typeof(data -> 'escrowGeneration') = 'string' AND data ->> 'escrowGeneration' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
                AND jsonb_typeof(data -> 'escrowCurrent') = 'boolean'
                AND jsonb_typeof(data -> 'escrowId') = 'string'
                AND data ->> 'escrowId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND jsonb_typeof(data -> 'reasonCode') = 'string'
                AND data ->> 'reasonCode' IN ('user_locked_out', 'device_recovery', 'security_investigation', 'other')
                AND jsonb_typeof(data -> 'stepUp') = 'string'
                AND data ->> 'stepUp' IN ('per-reveal-assertion', 'step-up-window', 'agent-credential')
                AND (NOT (data ? 'escrowSource')
                    OR (jsonb_typeof(data -> 'escrowSource') = 'string' AND data ->> 'escrowSource' IN ('device', 'server')))
            ) OR (
                event_type = 'mdm.activation-lock.policy-requested'
                AND actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data ?& ARRAY['schemaVersion', 'commandUuid', 'allowedWhileSupervised']
                AND data - ARRAY['schemaVersion', 'commandUuid', 'allowedWhileSupervised'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'commandUuid') = 'string'
                AND data ->> 'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND jsonb_typeof(data -> 'allowedWhileSupervised') = 'boolean'
            )
        )
    ) IS TRUE
) NOT VALID;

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
        AND CASE event_type
            WHEN 'mdm.activation-lock.server-code-admitted' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data ?& ARRAY['schemaVersion', 'serverCodeId', 'confirmationId', 'previousConfirmationId', 'adeCredentialVersion', 'lostMessageIncluded']
                AND data - ARRAY['schemaVersion', 'serverCodeId', 'confirmationId', 'previousConfirmationId', 'adeCredentialVersion', 'lostMessageIncluded', 'sessionId', 'agentCredentialId', 'agentUseId'] = '{}'::jsonb
                AND (jsonb_typeof(data -> 'previousConfirmationId') = 'null'
                    OR (jsonb_typeof(data -> 'previousConfirmationId') = 'string'
                        AND (data ->> 'previousConfirmationId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        AND data ->> 'previousConfirmationId' <> '00000000-0000-0000-0000-000000000000'
                        AND data ->> 'previousConfirmationId' <> data ->> 'confirmationId'))
                AND jsonb_typeof(data -> 'adeCredentialVersion') = 'string'
                AND (data ->> 'adeCredentialVersion') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data ->> 'adeCredentialVersion' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data -> 'lostMessageIncluded') = 'boolean'
                AND CASE WHEN data ? 'sessionId' THEN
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
                AND data - ARRAY['schemaVersion', 'serverCodeId', 'confirmationId', 'outcome', 'responseStatus', 'cause'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'outcome') = 'string'
                AND data ->> 'outcome' IN ('enabled', 'refused', 'unknown')
                AND CASE data ->> 'outcome'
                    WHEN 'enabled' THEN
                        actor_user_id IS NOT NULL
                        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                        AND jsonb_typeof(data -> 'responseStatus') = 'string'
                        AND data ->> 'responseStatus' = 'SUCCESS'
                        AND jsonb_typeof(data -> 'cause') = 'null'
                    WHEN 'refused' THEN
                        actor_user_id IS NOT NULL
                        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                        AND jsonb_typeof(data -> 'responseStatus') = 'string'
                        AND data ->> 'responseStatus' IN ('NOT_ACCESSIBLE', 'ORG_NOT_SUPPORTED', 'DEVICE_NOT_SUPPORTED', 'DEVICE_ALREADY_LOCKED', 'FAILED')
                        AND jsonb_typeof(data -> 'cause') = 'null'
                    WHEN 'unknown' THEN
                        jsonb_typeof(data -> 'responseStatus') = 'null'
                        AND jsonb_typeof(data -> 'cause') = 'string'
                        AND data ->> 'cause' IN ('upstream', 'credential', 'guard-denied', 'invalid-response', 'cancelled', 'interrupted')
                        AND CASE WHEN data ->> 'cause' = 'interrupted'
                            THEN actor_user_id IS NULL
                            ELSE actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                        END
                    ELSE false
                END
            ELSE false
        END
    ) IS TRUE
) NOT VALID;

-- Homebrew catalogue presentation (#2901 AC3): operator-set description,
-- category and bounded PNG icon keyed by Homebrew package identity,
-- independent of request rows, inventory observations and taxonomy overrides.
CREATE TABLE catalogue_package_presentation (
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    description text NOT NULL DEFAULT '',
    category text NOT NULL DEFAULT '',
    icon_png bytea CHECK (octet_length(icon_png) <= 32768),
    updated_by_user_id uuid NOT NULL REFERENCES users(id),
    updated_at timestamptz NOT NULL CHECK (isfinite(updated_at)),
    PRIMARY KEY (package_kind, package_identity)
);

CREATE INDEX catalogue_package_presentation_category_idx
    ON catalogue_package_presentation (category)
    WHERE category <> '';

REVOKE ALL ON catalogue_package_presentation FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (description, category, icon_png, updated_by_user_id, updated_at)
    ON catalogue_package_presentation TO brewmdm_app;

-- Keep the existing predicates for all earlier events. Each new event has a dedicated shape check above.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (
CASE WHEN event_type IN ('mdm.account-driven.authenticated', 'mdm.account-driven.refused', 'mdm.account-driven.profile-issued', 'mdm.package-catalogue.release-source-changed', 'mdm.package-catalogue.release-checked', 'mdm.package-catalogue.patcher-label-changed', 'mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn', 'mdm.ade.sign-in.policy-saved', 'mdm.ade.sign-in.completed', 'mdm.ade.sign-in.refused', 'mdm.enrolment.acme-identity-issued', 'mdm.enrolment.identity-replacement-requested', 'mdm.profile.downloaded', 'mdm.activation-lock.server-code-admitted', 'mdm.activation-lock.server-code-settled') THEN true ELSE (
CASE WHEN event_type IN ('api-token.preauthorization-grant.changed', 'mdm.beta-programme.choice-set', 'mdm.apps-books.device-licences-set', 'mdm.apps-books.removal-queued', 'device.attachment.added', 'device.attachment.removed', 'mdm.service-ca.issuing-retired', 'mdm.service-ca.certificate-issued', 'mdm.service-ca.certificate-revoked', 'mdm.package-catalogue.scripts-changed') THEN true ELSE (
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
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_actor_subject_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_actor_subject_check CHECK (
CASE WHEN event_type IN ('mdm.account-driven.authenticated', 'mdm.account-driven.refused', 'mdm.account-driven.profile-issued', 'mdm.package-catalogue.release-source-changed', 'mdm.package-catalogue.release-checked', 'mdm.package-catalogue.patcher-label-changed', 'mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn', 'mdm.ade.sign-in.policy-saved', 'mdm.ade.sign-in.completed', 'mdm.ade.sign-in.refused', 'mdm.enrolment.acme-identity-issued', 'mdm.enrolment.identity-replacement-requested', 'mdm.profile.downloaded', 'mdm.activation-lock.server-code-admitted', 'mdm.activation-lock.server-code-settled') THEN true ELSE (
CASE WHEN event_type IN ('api-token.preauthorization-grant.changed', 'mdm.beta-programme.choice-set', 'mdm.apps-books.device-licences-set', 'mdm.apps-books.removal-queued', 'device.attachment.added', 'device.attachment.removed', 'mdm.service-ca.issuing-retired', 'mdm.service-ca.certificate-issued', 'mdm.service-ca.certificate-revoked', 'mdm.package-catalogue.scripts-changed') THEN true ELSE (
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
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_check CHECK (
CASE WHEN event_type IN ('mdm.account-driven.authenticated', 'mdm.account-driven.refused', 'mdm.account-driven.profile-issued', 'mdm.package-catalogue.release-source-changed', 'mdm.package-catalogue.release-checked', 'mdm.package-catalogue.patcher-label-changed', 'mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn', 'mdm.ade.sign-in.policy-saved', 'mdm.ade.sign-in.completed', 'mdm.ade.sign-in.refused', 'mdm.enrolment.acme-identity-issued', 'mdm.enrolment.identity-replacement-requested', 'mdm.profile.downloaded', 'mdm.activation-lock.server-code-admitted', 'mdm.activation-lock.server-code-settled') THEN true ELSE (
CASE WHEN event_type IN ('api-token.preauthorization-grant.changed', 'mdm.beta-programme.choice-set', 'mdm.apps-books.device-licences-set', 'mdm.apps-books.removal-queued', 'device.attachment.added', 'device.attachment.removed', 'mdm.service-ca.issuing-retired', 'mdm.service-ca.certificate-issued', 'mdm.service-ca.certificate-revoked', 'mdm.package-catalogue.scripts-changed') THEN true ELSE (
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
) END
) END
) NOT VALID;

-- Fresh Mac setup may request an agent declaration.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_application_delivery_actor_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_application_delivery_actor_check CHECK (
    CASE
        WHEN event_type <> 'mdm.application.delivery-requested' THEN true
        WHEN jsonb_typeof(data) = 'object' THEN (
            actor_device_id IS NULL
            AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data ?& ARRAY['schemaVersion','deliveryId','purpose','route','bundleIdentifier','expectedVersion','packageSha256']
            AND data - ARRAY['schemaVersion','deliveryId','purpose','route','bundleIdentifier','expectedVersion','packageSha256','commandUuid','sessionId','agentCredentialId','actorKind'] = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'deliveryId') = 'string'
            AND (data->>'deliveryId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'deliveryId' <> '00000000-0000-0000-0000-000000000000'
            AND data->'purpose' IN ('"application"'::jsonb,'"agent"'::jsonb)
            AND jsonb_typeof(data->'bundleIdentifier') = 'string'
            AND octet_length(data->>'bundleIdentifier') BETWEEN 1 AND 255
            AND jsonb_typeof(data->'expectedVersion') = 'string'
            AND octet_length(data->>'expectedVersion') BETWEEN 1 AND 255
            AND jsonb_typeof(data->'packageSha256') = 'string'
            AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
            AND data->>'packageSha256' <> repeat('0', 64)
            AND CASE data->'route'
                WHEN '"command"'::jsonb THEN
                    jsonb_typeof(data->'commandUuid') = 'string'
                    AND (data->>'commandUuid') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'commandUuid' <> '00000000-0000-0000-0000-000000000000'
                WHEN '"declaration"'::jsonb THEN data->'purpose' = '"agent"'::jsonb AND NOT (data ? 'commandUuid')
                ELSE false
            END
            AND CASE
                WHEN data ? 'actorKind' THEN
                    actor_user_id IS NULL
                    AND NOT (data ?| ARRAY['sessionId','agentCredentialId'])
                    AND CASE data->'actorKind'
                        WHEN '"catalogue-scheduler"'::jsonb THEN
                            data->'purpose' = '"application"'::jsonb AND data->'route' = '"command"'::jsonb
                        WHEN '"fresh-mac-sequence"'::jsonb THEN
                            data->'purpose' = '"agent"'::jsonb AND data->'route' = '"declaration"'::jsonb
                        ELSE false
                    END
                WHEN data ? 'sessionId' THEN
                    actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND NOT (data ? 'agentCredentialId')
                    AND jsonb_typeof(data->'sessionId') = 'string'
                    AND (data->>'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'sessionId' <> '00000000-0000-0000-0000-000000000000'
                ELSE
                    actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND jsonb_typeof(data->'agentCredentialId') = 'string'
                    AND (data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'
            END
        ) IS TRUE
        ELSE false
    END
) NOT VALID;

ALTER TABLE mdm_package_catalogue_delivery_attempts
    ADD COLUMN update_deadline_at timestamptz,
    ADD CONSTRAINT mdm_catalogue_attempt_update_clock_check CHECK (
        update_deadline_at IS NULL OR (
            isfinite(update_deadline_at) AND reason IN ('update', 'retry') AND inventory_queue_id IS NOT NULL
        )
    );

-- Optional Apps and Books installs use declarations and never enter the command queue.
ALTER TABLE mdm_apps_books_installs
    ADD COLUMN install_mode text NOT NULL DEFAULT 'Required'
        CONSTRAINT mdm_apps_books_installs_install_mode_check CHECK (install_mode IN ('Required', 'Optional')),
    ADD CONSTRAINT mdm_apps_books_optional_declaration_only CHECK (
        install_mode <> 'Optional' OR (queue_id IS NULL AND queued_at IS NULL)
    );

-- Reader capability sets remain strictly ordered and duplicate-free on both records.
ALTER TABLE device_authentication_challenges
    DROP CONSTRAINT device_authentication_challenges_reader_capabilities_check,
    ADD CONSTRAINT device_authentication_challenges_reader_capabilities_check CHECK (
        reader_capabilities = array_remove(ARRAY[
            CASE WHEN 'managed-scripts-reader/v2' = ANY(reader_capabilities) THEN 'managed-scripts-reader/v2' END,
            CASE WHEN 'managed-tap-trust-reader/v1' = ANY(reader_capabilities) THEN 'managed-tap-trust-reader/v1' END,
            CASE WHEN 'upgrade-safety-reader/v1' = ANY(reader_capabilities) THEN 'upgrade-safety-reader/v1' END,
            CASE WHEN 'version-ceilings-enforcement/v1' = ANY(reader_capabilities) THEN 'version-ceilings-enforcement/v1' END
        ]::text[], NULL));
ALTER TABLE device_sessions
    DROP CONSTRAINT device_sessions_reader_capabilities_check,
    ADD CONSTRAINT device_sessions_reader_capabilities_check CHECK (
        reader_capabilities = array_remove(ARRAY[
            CASE WHEN 'managed-scripts-reader/v2' = ANY(reader_capabilities) THEN 'managed-scripts-reader/v2' END,
            CASE WHEN 'managed-tap-trust-reader/v1' = ANY(reader_capabilities) THEN 'managed-tap-trust-reader/v1' END,
            CASE WHEN 'upgrade-safety-reader/v1' = ANY(reader_capabilities) THEN 'upgrade-safety-reader/v1' END,
            CASE WHEN 'version-ceilings-enforcement/v1' = ANY(reader_capabilities) THEN 'version-ceilings-enforcement/v1' END
        ]::text[], NULL));

-- #1724, migration only: scrub credential status items from previously stored
-- DDM status reports and projected facts without changing report_digest.
-- Flat keys may coexist with arrays at either nested prefix. Only follow
-- object paths, since PostgreSQL interprets array path elements as indexes.
UPDATE public.mdm_declaration_status_reports
SET report = jsonb_set(
    jsonb_set(
        jsonb_set(report, '{StatusItems,mdm.push-magic}', '"[masked]"'::jsonb, false),
        '{StatusItems,mdm.push-token}', '"[masked]"'::jsonb, false),
    '{StatusItems,enhanced-logging.applecare-token}', '"[masked]"'::jsonb, false)
WHERE jsonb_typeof(report -> 'StatusItems') = 'object'
  AND (report -> 'StatusItems') ?| ARRAY['mdm.push-magic', 'mdm.push-token', 'enhanced-logging.applecare-token'];

UPDATE public.mdm_declaration_status_reports
SET report = jsonb_set(
    jsonb_set(report, '{StatusItems,mdm,push-magic}', '"[masked]"'::jsonb, false),
    '{StatusItems,mdm,push-token}', '"[masked]"'::jsonb, false)
WHERE jsonb_typeof(report #> '{StatusItems,mdm}') = 'object'
  AND (report #> '{StatusItems,mdm}') ?| ARRAY['push-magic', 'push-token'];

UPDATE public.mdm_declaration_status_reports
SET report = jsonb_set(report, '{StatusItems,enhanced-logging,applecare-token}', '"[masked]"'::jsonb, false)
WHERE jsonb_typeof(report #> '{StatusItems,enhanced-logging}') = 'object'
  AND (report #> '{StatusItems,enhanced-logging}') ? 'applecare-token';

DELETE FROM public.mdm_declaration_status_facts
WHERE status_item IN ('mdm.push-magic', 'mdm.push-token', 'enhanced-logging.applecare-token');
