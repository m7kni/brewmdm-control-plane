-- brewmdm-migration: 179
-- from-digest: 4a3cfe066910829e6aa2ae0b0b9eeaada92e483883627761ca13191f3fa9e560
-- to-digest: 3fc0b4392ec39267522f9de10405073218b6a289919e16f64f93352eea855feb

-- An agent credential may issue MDM enrolment profiles (#1767) only with an
-- explicit capability beside agent:operations. No existing credential has it:
-- scopes are written once, when an Owner mints the credential.
ALTER TABLE api_token_scopes DROP CONSTRAINT api_token_scopes_scope_check;
ALTER TABLE api_token_scopes ADD CONSTRAINT api_token_scopes_scope_check
    CHECK (scope IN ('fleet-config:export','fleet-config:plan','fleet-config:apply','agent:operations','agent:enrolment-profiles','fleet:read','vulnerabilities:read','policy:read'));

-- An issuance an agent credential made names the exact credential use that
-- admitted it; a browser issuance has none. One use issues at most one profile.
ALTER TABLE mdm_profile_issuance_receipts
    ADD COLUMN agent_use_id uuid UNIQUE REFERENCES api_token_audit_events(id);
