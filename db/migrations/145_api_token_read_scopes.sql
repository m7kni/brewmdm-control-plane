-- brewmdm-migration: 145
-- from-digest: 853350908d57249a67b25df96b0a1c98968674133361b7600c0cb7a06cfafa81
-- to-digest: b48093e4bf8847818e4a880aaf08be965776129cd583022fa7d76389bf98cf92

-- Read scopes for API tokens (#1096, design docs/design/api-token-read-scopes.md).
--
-- Each read scope is a closed "<resource>:read" string mapped in Go to exactly
-- one existing capability. Widening this check does not enable them: minting and
-- bearer admission stay off until a composition turns them on.

ALTER TABLE api_token_scopes DROP CONSTRAINT api_token_scopes_scope_check;
ALTER TABLE api_token_scopes ADD CONSTRAINT api_token_scopes_scope_check
    CHECK (scope IN ('fleet-config:export','fleet-config:plan','fleet-config:apply','agent:operations','fleet:read','vulnerabilities:read','policy:read'));
