-- ACME issuer and renewal from observed expiry for service certificates
-- (#1599). A delivery records the common name its identity requests, as
-- resolved for the target, so renewal can follow the not-after the device
-- reports for that identity (mdm_device_certificates) instead of the stated
-- validity. NULL when the subject names no common name or was not resolved;
-- renewal then uses the stated validity.
ALTER TABLE mdm_service_certificate_deliveries
    ADD COLUMN identity_common_name text CHECK (identity_common_name IS NULL OR (identity_common_name <> '' AND octet_length(identity_common_name) <= 4096));
