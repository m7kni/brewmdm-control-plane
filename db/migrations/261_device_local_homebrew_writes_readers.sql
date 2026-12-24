-- brewmdm-migration: 261
-- from-digest: 5b68bbcd03e56393fd53286ddcffc84c2192f0136a484bb0318f7ffc97092e4b
-- to-digest: 89cb2d1f3eda7b93be4db5f0dfa817d5e10753d24430fb18f405f25cb67e8deb
-- Preserve the earlier reader sets. The v6 branch requires the local-write
-- reader and admits only the other v9 readers, in exact byte order.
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
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-ceilings-enforcement/v1', 'version-locking-visibility/v1']::text[]
        OR reader_capabilities = array_remove(ARRAY[
            'local-homebrew-writes-reader/v1',
            CASE WHEN 'managed-scripts-reader/v2' = ANY(reader_capabilities) THEN 'managed-scripts-reader/v2' END,
            CASE WHEN 'upgrade-safety-reader/v1' = ANY(reader_capabilities) THEN 'upgrade-safety-reader/v1' END,
            CASE WHEN 'version-ceilings-enforcement/v1' = ANY(reader_capabilities) THEN 'version-ceilings-enforcement/v1' END,
            CASE WHEN 'version-locking-visibility/v1' = ANY(reader_capabilities) THEN 'version-locking-visibility/v1' END
        ]::text[], NULL));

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
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-ceilings-enforcement/v1', 'version-locking-visibility/v1']::text[]
        OR reader_capabilities = array_remove(ARRAY[
            'local-homebrew-writes-reader/v1',
            CASE WHEN 'managed-scripts-reader/v2' = ANY(reader_capabilities) THEN 'managed-scripts-reader/v2' END,
            CASE WHEN 'upgrade-safety-reader/v1' = ANY(reader_capabilities) THEN 'upgrade-safety-reader/v1' END,
            CASE WHEN 'version-ceilings-enforcement/v1' = ANY(reader_capabilities) THEN 'version-ceilings-enforcement/v1' END,
            CASE WHEN 'version-locking-visibility/v1' = ANY(reader_capabilities) THEN 'version-locking-visibility/v1' END
        ]::text[], NULL));
