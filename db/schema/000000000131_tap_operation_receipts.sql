-- The tap result projection reuses the existing operation result/receipt and
-- containment evidence shapes. It contains no Git output or credential data.
CREATE TABLE tap_operation_result_receipts (
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    offer_digest bytea NOT NULL CHECK (octet_length(offer_digest) = 32),
    result_digest bytea NOT NULL CHECK (octet_length(result_digest) = 32),
    result_json bytea NOT NULL CHECK (octet_length(result_json) > 0),
    receipt_json bytea NOT NULL CHECK (octet_length(receipt_json) > 0),
    journal_digest bytea NOT NULL CHECK (octet_length(journal_digest) = 32),
    post_state_digest bytea,
    manifest_digest bytea NOT NULL CHECK (octet_length(manifest_digest) = 32),
    containment_report_digest bytea NOT NULL CHECK (octet_length(containment_report_digest) = 32),
    terminal_state text NOT NULL CHECK (terminal_state IN ('succeeded', 'failed')),
    terminal_disposition text NOT NULL CHECK (terminal_disposition IN ('succeeded', 'failed')),
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (operation_id, endpoint_id),
    UNIQUE (operation_id, endpoint_id, result_digest),
    FOREIGN KEY (operation_id, endpoint_id)
        REFERENCES tap_operation_targets (operation_id, endpoint_id),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES tap_operation_delivery_attempts (id, operation_id, endpoint_id, offer_digest),
    FOREIGN KEY (endpoint_id, operation_id, containment_report_digest)
        REFERENCES homebrew_containment_reports (device_id, execution_id, request_digest),
    CHECK (post_state_digest IS NULL OR octet_length(post_state_digest) = 32),
    CHECK (terminal_state = terminal_disposition)
);

REVOKE ALL ON tap_operation_result_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON tap_operation_result_receipts TO brewmdm_app;
