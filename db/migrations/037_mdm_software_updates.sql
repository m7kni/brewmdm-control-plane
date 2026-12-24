-- brewmdm-migration: 037
-- from-digest: 10c99ad8f0b9bd8911770713a13083039197a76cc4133e0aa9fa14c580c71d41
-- to-digest: 724a384c84a5c40f7a97a4d78b015f710b8fbe675581a6028fb0092c047672d6

-- Immutable recorded catalogue receipts and durable, fleet-wide daily polling reservation.
CREATE TABLE mdm_software_update_catalogue_snapshots (
    id uuid PRIMARY KEY,
    source_url text NOT NULL CHECK (source_url = 'https://gdmf.apple.com/v2/pmv'),
    fetched_at timestamptz NOT NULL,
    response_status smallint NOT NULL CHECK (response_status = 200),
    content_type text NOT NULL,
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 1048576),
    body_sha256 bytea NOT NULL CHECK (octet_length(body_sha256) = 32 AND body_sha256 = sha256(body)),
    parser_version integer NOT NULL CHECK (parser_version = 1)
);
CREATE INDEX mdm_software_update_catalogue_snapshots_receipt_idx ON mdm_software_update_catalogue_snapshots (fetched_at DESC, id DESC);

CREATE TABLE mdm_software_update_catalogue_state (
    singleton boolean PRIMARY KEY CHECK (singleton),
    last_attempt_at timestamptz,
    next_attempt_at timestamptz,
    last_success_at timestamptz,
    last_error_code text CHECK (last_error_code IN ('transport','http-status','invalid-content-type','oversized','malformed-catalogue')),
    current_snapshot_id uuid REFERENCES mdm_software_update_catalogue_snapshots(id) ON DELETE RESTRICT,
    CHECK ((last_attempt_at IS NULL) = (next_attempt_at IS NULL)),
    CHECK (next_attempt_at = last_attempt_at + interval '24 hours'),
    CHECK ((last_success_at IS NULL) = (current_snapshot_id IS NULL))
);
INSERT INTO mdm_software_update_catalogue_state(singleton) VALUES (true);

CREATE FUNCTION refuse_mdm_software_update_catalogue_snapshot_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'software update catalogue snapshot is immutable';
END;
$$;
CREATE TRIGGER mdm_software_update_catalogue_snapshots_immutable
BEFORE UPDATE OR DELETE ON mdm_software_update_catalogue_snapshots
FOR EACH ROW EXECUTE FUNCTION refuse_mdm_software_update_catalogue_snapshot_mutation();

CREATE FUNCTION validate_mdm_software_update_catalogue_state() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.singleton IS DISTINCT FROM OLD.singleton THEN
        RAISE EXCEPTION 'software update catalogue singleton is immutable';
    END IF;
    IF NEW.current_snapshot_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM mdm_software_update_catalogue_snapshots snapshot
        WHERE snapshot.id = NEW.current_snapshot_id AND snapshot.fetched_at = NEW.last_success_at
    ) THEN
        RAISE EXCEPTION 'software update catalogue success provenance is invalid';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_software_update_catalogue_state_provenance
BEFORE UPDATE ON mdm_software_update_catalogue_state
FOR EACH ROW EXECUTE FUNCTION validate_mdm_software_update_catalogue_state();

REVOKE ALL ON mdm_software_update_catalogue_snapshots, mdm_software_update_catalogue_state FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_software_update_catalogue_snapshots TO brewmdm_app;
GRANT SELECT ON mdm_software_update_catalogue_state TO brewmdm_app;
GRANT UPDATE (last_attempt_at,next_attempt_at,last_success_at,last_error_code,current_snapshot_id) ON mdm_software_update_catalogue_state TO brewmdm_app;
