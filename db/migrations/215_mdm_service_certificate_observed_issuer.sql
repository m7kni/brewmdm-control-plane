-- brewmdm-migration: 215
-- from-digest: 1cb28b29a6487913f7eb20c1729f8c9d2d00205d6e99b63bf48edc08e888cde3
-- to-digest: 2e0b5639dc17596a59e9c9908c9532301772d8161470402813888c97fc5aeb19

-- Renewal remembers the issuer name of the first matched certificate for
-- this installed generation. Unobserved and replacement generations start
-- unpinned. This does not configure trust in a certificate authority.
ALTER TABLE mdm_service_certificate_deliveries
    ADD COLUMN observed_issuer text CHECK (observed_issuer IS NULL OR (outcome = 'installed' AND observed_issuer <> ''));
GRANT UPDATE (observed_issuer) ON mdm_service_certificate_deliveries TO brewmdm_app;
