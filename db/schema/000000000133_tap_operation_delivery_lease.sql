-- The persisted attempt lease is the same lease in the canonical offer. A
-- terminal receipt cannot resurrect an expired delivery coordinate.
ALTER TABLE tap_operation_delivery_attempts
    DROP CONSTRAINT tap_operation_delivery_attempts_state_check,
    ADD CONSTRAINT tap_operation_delivery_attempts_state_check
        CHECK (state IN ('offered', 'completed', 'lease-lost')),
    ADD COLUMN lease_expires_at timestamptz NOT NULL,
    ADD CONSTRAINT tap_operation_delivery_attempts_lease_check
        CHECK (lease_expires_at > offered_at);
