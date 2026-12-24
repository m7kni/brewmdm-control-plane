-- Apps and Books token expiry alarm (#328). The token's active custody record
-- already holds its expiry and is immutable, so the alarm reads it there: the
-- step only widens the alarm kinds, with the kind name the instance credential
-- table uses.
ALTER TABLE mdm_credential_expiry_alarms DROP CONSTRAINT mdm_credential_expiry_alarms_credential_kind_check;
ALTER TABLE mdm_credential_expiry_alarms ADD CONSTRAINT mdm_credential_expiry_alarms_credential_kind_check
    CHECK (credential_kind IN ('push-certificate', 'ade-token', 'tls-chain', 'apple-business-api', 'apps-and-books-token'));