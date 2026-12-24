-- Provisional payload only. No historical row is copied, changed or qualified.
CREATE TABLE mdm_device_certificate_expiry_receipts (
    enrolment_id uuid NOT NULL,
    source text NOT NULL,
    item_key text NOT NULL,
    receipt_id uuid NOT NULL,
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at)),
    last_positive_receipt_id uuid,
    last_positive_at timestamptz CHECK (isfinite(last_positive_at)),
    PRIMARY KEY (enrolment_id, source, item_key),
    FOREIGN KEY (enrolment_id, source, item_key)
        REFERENCES mdm_device_certificates (enrolment_id, source, item_key) ON DELETE CASCADE,
    CHECK ((last_positive_receipt_id IS NULL) = (last_positive_at IS NULL)),
    CHECK (last_positive_at <= observed_at)
);

REVOKE ALL ON mdm_device_certificate_expiry_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_device_certificate_expiry_receipts TO brewmdm_app;
GRANT UPDATE (receipt_id, observed_at, last_positive_receipt_id, last_positive_at)
    ON mdm_device_certificate_expiry_receipts TO brewmdm_app;
