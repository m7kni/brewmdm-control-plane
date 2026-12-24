-- brewmdm-migration: 258
-- from-digest: 4dca303cf6266d5780c689e508e302793b41d469fca735d0aa4f18c275881853
-- to-digest: 3e0586fbe29f61dd9e40448babfe3453fac1cd4a81bc1dc2db31d5d8b42cb92a
ALTER TABLE device_authentication_challenges
    DROP CONSTRAINT device_authentication_challenges_reader_capabilities_check,
    ADD CONSTRAINT device_authentication_challenges_reader_capabilities_check CHECK (
        reader_capabilities = array_remove(ARRAY[
            CASE WHEN 'managed-scripts-reader/v2' = ANY(reader_capabilities) THEN 'managed-scripts-reader/v2' END,
            CASE WHEN 'managed-tap-trust-reader/v1' = ANY(reader_capabilities) THEN 'managed-tap-trust-reader/v1' END,
            CASE WHEN 'upgrade-safety-reader/v1' = ANY(reader_capabilities) THEN 'upgrade-safety-reader/v1' END,
            CASE WHEN 'version-ceilings-enforcement/v1' = ANY(reader_capabilities) THEN 'version-ceilings-enforcement/v1' END
        ]::text[], NULL)
        OR reader_capabilities = ARRAY['version-locking-visibility/v1']::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-locking-visibility/v1']::text[]
        OR reader_capabilities = ARRAY['version-ceilings-enforcement/v1', 'version-locking-visibility/v1']::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-ceilings-enforcement/v1', 'version-locking-visibility/v1']::text[]);

ALTER TABLE device_sessions
    DROP CONSTRAINT device_sessions_reader_capabilities_check,
    ADD CONSTRAINT device_sessions_reader_capabilities_check CHECK (
        reader_capabilities = array_remove(ARRAY[
            CASE WHEN 'managed-scripts-reader/v2' = ANY(reader_capabilities) THEN 'managed-scripts-reader/v2' END,
            CASE WHEN 'managed-tap-trust-reader/v1' = ANY(reader_capabilities) THEN 'managed-tap-trust-reader/v1' END,
            CASE WHEN 'upgrade-safety-reader/v1' = ANY(reader_capabilities) THEN 'upgrade-safety-reader/v1' END,
            CASE WHEN 'version-ceilings-enforcement/v1' = ANY(reader_capabilities) THEN 'version-ceilings-enforcement/v1' END
        ]::text[], NULL)
        OR reader_capabilities = ARRAY['version-locking-visibility/v1']::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-locking-visibility/v1']::text[]
        OR reader_capabilities = ARRAY['version-ceilings-enforcement/v1', 'version-locking-visibility/v1']::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-ceilings-enforcement/v1', 'version-locking-visibility/v1']::text[]);
