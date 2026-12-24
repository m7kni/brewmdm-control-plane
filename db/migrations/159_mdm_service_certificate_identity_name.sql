-- brewmdm-migration: 159
-- from-digest: 9a6f001b619c9755f45fc521162e537abd80ccddaf211bd26656939de471eeed
-- to-digest: cf6c00249c167b96a5abd140da63b81b7cc882084101b3ec188ad23317b4f0c6

-- ACME issuer and renewal from observed expiry for service certificates
-- (#1599). A delivery records the common name its identity requests, as
-- resolved for the target, so renewal can follow the not-after the device
-- reports for that identity (mdm_device_certificates) instead of the stated
-- validity. NULL when the subject names no common name or was not resolved;
-- renewal then uses the stated validity.
ALTER TABLE mdm_service_certificate_deliveries
    ADD COLUMN identity_common_name text CHECK (identity_common_name IS NULL OR (identity_common_name <> '' AND octet_length(identity_common_name) <= 4096));
