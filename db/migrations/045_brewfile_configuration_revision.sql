-- brewmdm-migration: 045
-- from-digest: 0c1c4fc3dbc3f30ebc830f1820313250189fda3f6c913ccea298dd342500b381
-- to-digest: 07f8ad6ee2afe96e2f326250b631d69efe89aa36f04d122c786a3d733a5f7609
-- Baseline 1 begins explicit author-configuration tracking. It makes no claim
-- about revisions before this column existed; policy activation is not authoring.
ALTER TABLE brewfiles ADD COLUMN configuration_revision bigint NOT NULL DEFAULT 1
    CHECK (configuration_revision > 0);

CREATE FUNCTION maintain_brewfile_configuration_revision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.configuration_revision <> 1 THEN
            RAISE EXCEPTION 'invalid initial Brewfile configuration revision';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.configuration_revision IS DISTINCT FROM OLD.configuration_revision THEN
        RAISE EXCEPTION 'Brewfile configuration revision is database maintained';
    END IF;
    IF ROW(NEW.name, NEW.source, NEW.authoritative, NEW.target_group_id,
           NEW.target_group_revision, NEW.target_group_priority, NEW.target_device_id)
       IS DISTINCT FROM
       ROW(OLD.name, OLD.source, OLD.authoritative, OLD.target_group_id,
           OLD.target_group_revision, OLD.target_group_priority, OLD.target_device_id) THEN
        IF OLD.configuration_revision = 9223372036854775807 THEN
            RAISE EXCEPTION 'Brewfile configuration revision exhausted';
        END IF;
        NEW.configuration_revision := OLD.configuration_revision + 1;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER brewfiles_configuration_revision
    BEFORE INSERT OR UPDATE ON brewfiles
    FOR EACH ROW EXECUTE FUNCTION maintain_brewfile_configuration_revision();
REVOKE ALL ON FUNCTION maintain_brewfile_configuration_revision() FROM PUBLIC;
