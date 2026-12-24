-- brewmdm-migration: 187
-- from-digest: 003a39c3af7d8feffda2b342d9277b86b7e1cc1e2f16941bcabf0cc00f58bedb
-- to-digest: 9061e8385912a535b4a5598c9093548739f40aaebfc6508f7f78f1ca017f7f3c

-- The Third-Party-Patcher profile (#1706): append-only settings revisions edited
-- in the console, and append-only publications holding the exact profile bytes a
-- delivery may install. A publication is the customer's profile: a later release
-- of the patcher, of its catalogue or of this server changes none of it. The
-- settings hold no secret. Both histories record who acted, in which browser
-- session and when; the application role cannot rewrite or remove either.
CREATE TABLE third_party_patcher_profile_revisions (
    revision bigint PRIMARY KEY CHECK (revision >= 1),
    catalogue_release text NOT NULL CHECK (catalogue_release COLLATE "C" ~ '^[0-9]+(\.[0-9]+){1,3}$' AND length(catalogue_release) <= 32),
    settings jsonb NOT NULL CHECK (jsonb_typeof(settings) = 'object' AND octet_length(settings::text) <= 131072),
    saved_by_user_id uuid NOT NULL REFERENCES users (id),
    saved_by_session_id uuid NOT NULL CHECK (saved_by_session_id <> '00000000-0000-0000-0000-000000000000'),
    saved_at timestamptz NOT NULL CHECK (isfinite(saved_at))
);
REVOKE ALL ON third_party_patcher_profile_revisions FROM PUBLIC;
GRANT SELECT, INSERT ON third_party_patcher_profile_revisions TO brewmdm_app;

CREATE TABLE third_party_patcher_profile_publications (
    publication bigint PRIMARY KEY CHECK (publication >= 1),
    revision bigint NOT NULL REFERENCES third_party_patcher_profile_revisions (revision),
    catalogue_release text NOT NULL CHECK (catalogue_release COLLATE "C" ~ '^[0-9]+(\.[0-9]+){1,3}$' AND length(catalogue_release) <= 32),
    preferences_profile bytea NOT NULL CHECK (octet_length(preferences_profile) BETWEEN 1 AND 131072),
    notifications_profile bytea CHECK (octet_length(notifications_profile) BETWEEN 1 AND 131072),
    access_profile bytea CHECK (octet_length(access_profile) BETWEEN 1 AND 131072),
    published_by_user_id uuid NOT NULL REFERENCES users (id),
    published_by_session_id uuid NOT NULL CHECK (published_by_session_id <> '00000000-0000-0000-0000-000000000000'),
    published_at timestamptz NOT NULL CHECK (isfinite(published_at))
);
REVOKE ALL ON third_party_patcher_profile_publications FROM PUBLIC;
GRANT SELECT, INSERT ON third_party_patcher_profile_publications TO brewmdm_app;
