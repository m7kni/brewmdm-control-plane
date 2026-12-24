-- brewmdm-migration: 055
-- from-digest: e42e64cdf9073d766bcf87484c15567318b215ef5f09ea690d166c62affb31fa
-- to-digest: e77c79b7988654b53cd2889710233f6602ee3eaa4e13edb2bd9e763ecae5bca7
-- Explicit prospective declaration authority, never a recovered publication.
-- No backfill: historical publication sources and NULL modes remain unchanged.
-- Only positively witnessed fleet publications are admitted by the service.
-- Keep this receipt after live-resource or browser-session retention.
CREATE TABLE brewfile_legacy_publication_adoptions (
    brewfile_id uuid PRIMARY KEY,
    configuration_revision bigint NOT NULL CHECK (configuration_revision > 0),
    name text NOT NULL CHECK (name <> ''),
    source bytea NOT NULL CHECK (octet_length(source) > 0),
    source_digest bytea NOT NULL CHECK (octet_length(source_digest) = 32),
    authoritative boolean NOT NULL,
    observed_legacy_policy_revision bigint NOT NULL CHECK (observed_legacy_policy_revision > 0),
    fleet_selector_witness text NOT NULL CHECK (fleet_selector_witness IN ('stored-contribution','current-fleet-head')),
    reviewed_by_user_id uuid NOT NULL,
    reviewed_session_id uuid NOT NULL,
    reviewed_at timestamptz NOT NULL
);
REVOKE ALL ON brewfile_legacy_publication_adoptions FROM PUBLIC;
GRANT SELECT, INSERT ON brewfile_legacy_publication_adoptions TO brewmdm_app;
CREATE FUNCTION refuse_brewfile_legacy_adoption_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Brewfile legacy adoption receipts are immutable';
END;
$$;
REVOKE ALL ON FUNCTION refuse_brewfile_legacy_adoption_mutation() FROM PUBLIC;
CREATE TRIGGER brewfile_legacy_adoptions_immutable
    BEFORE UPDATE OR DELETE ON brewfile_legacy_publication_adoptions
    FOR EACH ROW EXECUTE FUNCTION refuse_brewfile_legacy_adoption_mutation();
CREATE TRIGGER brewfile_legacy_adoptions_no_truncate
    BEFORE TRUNCATE ON brewfile_legacy_publication_adoptions
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_brewfile_legacy_adoption_mutation();
-- This reader is Brewfile compilation, not the MDM cohort target graph. It
-- grants no cohort own-write exemption or historical publication qualification.
