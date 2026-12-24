-- Retention is the only application path that physically removes terminal
-- command evidence. Its queries are FK-safe and admit only time-expired rows.
ALTER TABLE retention_maintenance_receipts
    DROP CONSTRAINT retention_maintenance_receipts_retention_class_check;
ALTER TABLE retention_maintenance_receipts
    ADD CONSTRAINT retention_maintenance_receipts_retention_class_check CHECK (retention_class IN (
        'raw-inventory-evidence', 'command-output', 'normalized-inventory-history',
        'audit-events', 'transient-auth-device-state', 'operation-delivery-attempts',
        'operations'
    ));

GRANT DELETE ON operations, operation_create_receipts, operation_cancel_receipts,
    operation_targets, operation_delivery_attempts, operation_acknowledgements,
    operation_starts, operation_output_chunks, operation_output_manifests,
    operation_result_receipts, operation_failure_receipts, operation_dead_letters
    TO brewmdm_app;

-- Audit deletion was already FK-safe through its terminal outbox query; this
-- makes the scheduled class executable under the application role.
GRANT DELETE ON audit_events, outbox_events TO brewmdm_app;
