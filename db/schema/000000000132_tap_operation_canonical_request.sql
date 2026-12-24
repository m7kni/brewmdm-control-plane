-- Authoring persists the exact typed request from which every per-endpoint
-- offer derives. This is immutable public operation material, never a
-- credential handoff.
ALTER TABLE tap_operations
    ADD COLUMN request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    ADD COLUMN request_json bytea NOT NULL CHECK (octet_length(request_json) > 0),
    ADD CONSTRAINT tap_operations_request_digest_key UNIQUE (request_digest);

GRANT SELECT (request_digest, request_json) ON tap_operations TO brewmdm_app;
