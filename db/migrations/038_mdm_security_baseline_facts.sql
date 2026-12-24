-- brewmdm-migration: 038
-- from-digest: 724a384c84a5c40f7a97a4d78b015f710b8fbe675581a6028fb0092c047672d6
-- to-digest: 55737daae59eabd2b79a1da8ed09f91e8ece17aa26768655bddda05d923b592b

-- Retained typed DDM formats are immutable; v3 adds registration observations.
ALTER TABLE mdm_enrolment_device_facts DROP CONSTRAINT mdm_enrolment_device_facts_projection_version_check;
ALTER TABLE mdm_enrolment_device_facts ADD CONSTRAINT mdm_enrolment_device_facts_projection_version_check
    CHECK (projection_version IN (1, 2, 3));

-- Only this new inventory path has a typed, closed envelope. All older generic
-- paths retain their existing representation and command-result provenance.
CREATE FUNCTION mdm_safe_firewall_fact(document jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE
    settings jsonb;
    application jsonb;
    field_name text;
BEGIN
    IF jsonb_typeof(document) IS DISTINCT FROM 'object'
       OR NOT (document ?& ARRAY['schemaVersion','state','settings'])
       OR document - ARRAY['schemaVersion','state','settings'] <> '{}'::jsonb
       OR jsonb_typeof(document->'schemaVersion') IS DISTINCT FROM 'number'
       OR document->>'schemaVersion' IS DISTINCT FROM '1'
       OR octet_length(document::text) > 131072 THEN
        RETURN false;
    END IF;
    IF document->>'state' = 'invalid' THEN
        RETURN document->'settings' = 'null'::jsonb;
    END IF;
    IF document->>'state' IS DISTINCT FROM 'reported' THEN
        RETURN false;
    END IF;
    settings := document->'settings';
    IF jsonb_typeof(settings) IS DISTINCT FROM 'object'
       OR settings - ARRAY['FirewallEnabled','BlockAllIncoming','StealthMode','Applications','LoggingEnabled','LoggingOption'] <> '{}'::jsonb THEN
        RETURN false;
    END IF;
    FOREACH field_name IN ARRAY ARRAY['FirewallEnabled','BlockAllIncoming','StealthMode','LoggingEnabled'] LOOP
        IF settings ? field_name AND jsonb_typeof(settings->field_name) IS DISTINCT FROM 'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;
    IF settings ? 'LoggingOption' AND (jsonb_typeof(settings->'LoggingOption') IS DISTINCT FROM 'string'
       OR settings->>'LoggingOption' NOT IN ('throttled','brief','detail')) THEN
        RETURN false;
    END IF;
    IF settings ? 'Applications' THEN
        IF jsonb_typeof(settings->'Applications') IS DISTINCT FROM 'array' THEN
            RETURN false;
        END IF;
        IF jsonb_array_length(settings->'Applications') > 256 THEN
            RETURN false;
        END IF;
        FOR application IN SELECT value FROM jsonb_array_elements(settings->'Applications') LOOP
            IF jsonb_typeof(application) IS DISTINCT FROM 'object'
               OR application - ARRAY['Allowed','BundleID','Name'] <> '{}'::jsonb THEN
                RETURN false;
            END IF;
            IF application ? 'Allowed' AND jsonb_typeof(application->'Allowed') IS DISTINCT FROM 'boolean' THEN
                RETURN false;
            END IF;
            FOREACH field_name IN ARRAY ARRAY['BundleID','Name'] LOOP
                IF application ? field_name AND (jsonb_typeof(application->field_name) IS DISTINCT FROM 'string'
                   OR octet_length(application->>field_name) > 4096) THEN
                    RETURN false;
                END IF;
            END LOOP;
        END LOOP;
    END IF;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION mdm_safe_firewall_fact(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_safe_firewall_fact(jsonb) TO brewmdm_app;
ALTER TABLE mdm_inventory_facts ADD CONSTRAINT mdm_inventory_firewall_version_check
    CHECK (path <> 'SecurityInfo/SecurityInfo/FirewallSettings'
           OR (request_type = 'SecurityInfo' AND mdm_safe_firewall_fact(value) IS TRUE));
