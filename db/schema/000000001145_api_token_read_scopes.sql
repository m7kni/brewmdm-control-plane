-- Read scopes for API tokens (#1096, design docs/design/api-token-read-scopes.md).
--
-- Each read scope is a closed "<resource>:read" string mapped in Go to exactly
-- one existing capability. Widening this check does not enable them: minting and
-- bearer admission stay off until a composition turns them on.

ALTER TABLE api_token_scopes DROP CONSTRAINT api_token_scopes_scope_check;
ALTER TABLE api_token_scopes ADD CONSTRAINT api_token_scopes_scope_check
    CHECK (scope IN ('fleet-config:export','fleet-config:plan','fleet-config:apply','agent:operations','fleet:read','vulnerabilities:read','policy:read'));
