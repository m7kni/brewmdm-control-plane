-- brewmdm-migration: 125
-- from-digest: fe014a91c7257658949ca994bd50b275494591a7e9c557ebfcd4d949e18d0d6b
-- to-digest: fc4ba0eedb8d7e57758c130dd2e58a911403a9afc7ae97493de3d72b293a196f

CREATE TABLE mdm_apps_books_registration_intents (
    unit_id uuid PRIMARY KEY,
    instance_id uuid NOT NULL,
    library_uid text NOT NULL CHECK (length(library_uid) BETWEEN 1 AND 128),
    candidate_sha256 bytea NOT NULL CHECK (octet_length(candidate_sha256) = 32),
    UNIQUE (instance_id, library_uid)
);

CREATE TABLE mdm_apps_books_registration_dispatches (
    id uuid PRIMARY KEY,
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_registration_intents(unit_id),
    actor_user_id uuid NOT NULL,
    agent_use_id uuid,
    browser_session_id uuid,
    CHECK ((agent_use_id IS NULL) <> (browser_session_id IS NULL)),
    operation text NOT NULL CHECK (operation IN ('claim', 'verify')),
    admitted_at timestamptz NOT NULL,
    provider_verified_at timestamptz CHECK (provider_verified_at >= admitted_at),
    activated_at timestamptz CHECK (activated_at IS NULL OR (provider_verified_at IS NOT NULL AND activated_at >= provider_verified_at))
);

CREATE INDEX mdm_apps_books_registration_dispatches_unit_time
    ON mdm_apps_books_registration_dispatches (unit_id, admitted_at DESC)
    WHERE operation = 'claim' OR provider_verified_at IS NOT NULL;

REVOKE ALL ON mdm_apps_books_registration_intents, mdm_apps_books_registration_dispatches FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_apps_books_registration_intents, mdm_apps_books_registration_dispatches TO brewmdm_app;
-- SELECT FOR UPDATE requires UPDATE on at least one column. The trigger
-- keeps the registration identity immutable even for that role.
CREATE TRIGGER mdm_apps_books_registration_intent_immutable
    BEFORE UPDATE OR DELETE ON mdm_apps_books_registration_intents
    FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_immutable_record();
GRANT UPDATE(unit_id) ON mdm_apps_books_registration_intents TO brewmdm_app;
GRANT UPDATE(provider_verified_at, activated_at) ON mdm_apps_books_registration_dispatches TO brewmdm_app;
