-- The tap executor advances a distinct, durable attempt journal. These rows
-- retain each canonical request/receipt so retries cannot replace evidence.
ALTER TABLE tap_operation_targets
    DROP CONSTRAINT tap_operation_targets_state_check,
    ADD CONSTRAINT tap_operation_targets_state_check CHECK (state IN ('queued','offered','acknowledged','running','succeeded','failed'));
ALTER TABLE tap_operation_delivery_attempts
    DROP CONSTRAINT tap_operation_delivery_attempts_state_check,
    ADD CONSTRAINT tap_operation_delivery_attempts_state_check CHECK (state IN ('offered','acknowledged','running','completed','lease-lost'));

CREATE TABLE tap_operation_acknowledgements (
    delivery_attempt_id uuid PRIMARY KEY REFERENCES tap_operation_delivery_attempts (id),
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    offer_digest bytea NOT NULL CHECK (octet_length(offer_digest)=32),
    request_digest bytea NOT NULL UNIQUE CHECK (octet_length(request_digest)=32), request_json bytea NOT NULL,
    receipt_json bytea NOT NULL, journal_digest bytea NOT NULL CHECK (octet_length(journal_digest)=32), acknowledged_at timestamptz NOT NULL,
    FOREIGN KEY (delivery_attempt_id,operation_id,endpoint_id,offer_digest) REFERENCES tap_operation_delivery_attempts (id,operation_id,endpoint_id,offer_digest)
);
CREATE TABLE tap_operation_starts (
    delivery_attempt_id uuid PRIMARY KEY REFERENCES tap_operation_delivery_attempts (id),
    operation_id uuid NOT NULL, endpoint_id uuid NOT NULL, offer_digest bytea NOT NULL CHECK (octet_length(offer_digest)=32),
    request_digest bytea NOT NULL UNIQUE CHECK (octet_length(request_digest)=32), request_json bytea NOT NULL, receipt_json bytea NOT NULL,
    journal_digest bytea NOT NULL CHECK (octet_length(journal_digest)=32), pre_state_digest bytea NOT NULL CHECK (octet_length(pre_state_digest)=32),
    plan_digest bytea NOT NULL CHECK (octet_length(plan_digest)=32), started_at timestamptz NOT NULL,
    FOREIGN KEY (delivery_attempt_id,operation_id,endpoint_id,offer_digest) REFERENCES tap_operation_delivery_attempts (id,operation_id,endpoint_id,offer_digest)
);
CREATE TABLE tap_operation_failure_receipts (
    operation_id uuid NOT NULL, endpoint_id uuid NOT NULL, delivery_attempt_id uuid NOT NULL, offer_digest bytea NOT NULL CHECK (octet_length(offer_digest)=32),
    failure_digest bytea NOT NULL CHECK (octet_length(failure_digest)=32), failure_json bytea NOT NULL, receipt_json bytea NOT NULL,
    journal_digest bytea NOT NULL CHECK (octet_length(journal_digest)=32), stage text NOT NULL CHECK (stage IN ('prelaunch','post-start')), failure_reason text NOT NULL, failed_at timestamptz NOT NULL, accepted_at timestamptz NOT NULL,
    PRIMARY KEY (operation_id,endpoint_id), UNIQUE (delivery_attempt_id),
    FOREIGN KEY (delivery_attempt_id,operation_id,endpoint_id,offer_digest) REFERENCES tap_operation_delivery_attempts (id,operation_id,endpoint_id,offer_digest)
);
REVOKE ALL ON tap_operation_acknowledgements,tap_operation_starts,tap_operation_failure_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON tap_operation_acknowledgements,tap_operation_starts,tap_operation_failure_receipts TO brewmdm_app;
