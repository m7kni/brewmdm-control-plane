-- brewmdm-migration: 175
-- from-digest: eeeefbd9d0363d59a448b61a103255bd43639d408626887193a91e28ff30c1b2
-- to-digest: d697ff3934c878ec62b5c5018cd690ddd0b93a655d8b3c6829488a4907620530

-- Apps and Books token expiry alarm (#328). The token's active custody record
-- already holds its expiry and is immutable, so the alarm reads it there: the
-- step only widens the alarm kinds, with the kind name the instance credential
-- table uses.
ALTER TABLE mdm_credential_expiry_alarms DROP CONSTRAINT mdm_credential_expiry_alarms_credential_kind_check;
ALTER TABLE mdm_credential_expiry_alarms ADD CONSTRAINT mdm_credential_expiry_alarms_credential_kind_check
    CHECK (credential_kind IN ('push-certificate', 'ade-token', 'tls-chain', 'apple-business-api', 'apps-and-books-token'));