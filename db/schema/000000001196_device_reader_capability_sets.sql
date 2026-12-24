-- Device-session reader capability sets (#1416). The protocol's V2 reader
-- capability candidate accepts any strictly ascending set of
-- upgrade-safety-reader/v1 and version-ceilings-enforcement/v1. Both tables
-- store exactly those sets and nothing else; the vocabulary and its order stay
-- owned by the protocol.
ALTER TABLE device_authentication_challenges
    DROP CONSTRAINT device_authentication_challenges_reader_capabilities_check,
    ADD CONSTRAINT device_authentication_challenges_reader_capabilities_check CHECK (
        reader_capabilities = ARRAY[]::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1']::text[]
        OR reader_capabilities = ARRAY['version-ceilings-enforcement/v1']::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-ceilings-enforcement/v1']::text[]);

ALTER TABLE device_sessions
    DROP CONSTRAINT device_sessions_reader_capabilities_check,
    ADD CONSTRAINT device_sessions_reader_capabilities_check CHECK (
        reader_capabilities = ARRAY[]::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1']::text[]
        OR reader_capabilities = ARRAY['version-ceilings-enforcement/v1']::text[]
        OR reader_capabilities = ARRAY['upgrade-safety-reader/v1', 'version-ceilings-enforcement/v1']::text[]);
