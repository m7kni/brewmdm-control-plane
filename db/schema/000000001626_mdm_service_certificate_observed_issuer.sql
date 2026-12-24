-- Renewal remembers the issuer name of the first matched certificate for
-- this installed generation. Unobserved and replacement generations start
-- unpinned. This does not configure trust in a certificate authority.
ALTER TABLE mdm_service_certificate_deliveries
    ADD COLUMN observed_issuer text CHECK (observed_issuer IS NULL OR (outcome = 'installed' AND observed_issuer <> ''));
GRANT UPDATE (observed_issuer) ON mdm_service_certificate_deliveries TO brewmdm_app;
