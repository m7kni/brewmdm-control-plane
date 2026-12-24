-- brewmdm-migration: 205
-- from-digest: 5d939ecfb543c3802e5a8d26dc34d93553cbcd651becb249a76a353d26ce1bc4
-- to-digest: 132b15541c0cdb02108dc67c18e4aff1f0011a60a371a62ad2cf8c48444ccc38

ALTER TABLE mdm_agent_package_deliveries
    ADD COLUMN superseded_at timestamptz,
    ADD CONSTRAINT mdm_agent_package_supersession_declaration_only
        CHECK (superseded_at IS NULL OR route = 'declaration');

DROP INDEX mdm_agent_package_deliveries_native_target_idx;
CREATE UNIQUE INDEX mdm_agent_package_deliveries_native_target_idx
    ON mdm_agent_package_deliveries (enrolment_id, bundle_identifier)
    WHERE route = 'declaration' AND superseded_at IS NULL;

CREATE FUNCTION mdm_agent_package_supersession_once()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.superseded_at IS NOT NULL THEN
            RAISE EXCEPTION 'new agent package deliveries cannot start superseded';
        END IF;
    ELSIF OLD.superseded_at IS NOT NULL OR NEW.superseded_at IS NULL THEN
        RAISE EXCEPTION 'agent package supersession is write-once';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION mdm_agent_package_supersession_once() FROM PUBLIC;
CREATE TRIGGER mdm_agent_package_supersession_once
    BEFORE INSERT OR UPDATE OF superseded_at ON mdm_agent_package_deliveries
    FOR EACH ROW EXECUTE FUNCTION mdm_agent_package_supersession_once();

GRANT UPDATE (superseded_at) ON mdm_agent_package_deliveries TO brewmdm_app;
