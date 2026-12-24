ALTER TABLE managed_endpoints
    ADD COLUMN enrollment_approving_owner_user_id uuid NOT NULL,
    ADD COLUMN authority_version bigint NOT NULL DEFAULT 1 CHECK (authority_version > 0);

ALTER TABLE device_authority_receipts
    DROP CONSTRAINT device_authority_receipts_operation_check;

ALTER TABLE device_authority_receipts
    ADD CONSTRAINT device_authority_receipts_operation_check
    CHECK (operation IN ('claim-consumption', 'device-session', 'key-rotation', 'owner-revocation'));

GRANT UPDATE (authority_version) ON managed_endpoints TO brewmdm_app;
