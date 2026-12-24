-- brewmdm-migration: 031
-- from-digest: 71bcb026c413ff47b51f827b3a477518a5d9835e7512155e91c655a799569561
-- to-digest: 65d5fdbac177d60af048fcee0e37d8f628ae95ab12295f0109dfcdb89a5f5968

-- Registry extension: retained v1 documents are not rewritten.
ALTER TABLE mdm_enrolment_device_facts DROP CONSTRAINT mdm_enrolment_device_facts_projection_version_check;
ALTER TABLE mdm_enrolment_device_facts ADD CONSTRAINT mdm_enrolment_device_facts_projection_version_check
    CHECK (projection_version IN (1, 2));
ALTER TABLE mdm_enrolment_device_facts ADD CONSTRAINT mdm_enrolment_device_facts_document_version_check
    CHECK ((device_facts->'schemaVersion' = to_jsonb(projection_version)) IS TRUE);

CREATE FUNCTION mdm_device_facts_refuse_downgrade() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.projection_version > NEW.projection_version THEN
        RAISE EXCEPTION 'MDM_DEVICE_FACTS_VERSION_DOWNGRADE' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mdm_device_facts_refuse_downgrade() FROM PUBLIC;
CREATE TRIGGER mdm_device_facts_monotonic_version
    BEFORE UPDATE ON mdm_enrolment_device_facts
    FOR EACH ROW EXECUTE FUNCTION mdm_device_facts_refuse_downgrade();
