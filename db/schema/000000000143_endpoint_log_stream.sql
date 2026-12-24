CREATE TABLE endpoint_log_stream_configurations (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    state text NOT NULL CHECK (state IN ('disabled', 'enabled')),
    retention_class text NOT NULL CHECK (retention_class IN ('diagnostic', 'audit')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
    revision bigint NOT NULL CHECK (revision > 0),
    configured_by_user_id uuid NOT NULL REFERENCES users(id),
    configured_at timestamptz NOT NULL
);
CREATE TABLE endpoint_log_stream_usage (
    instance_id uuid PRIMARY KEY REFERENCES brewmdm_instance_identity(instance_id) ON DELETE CASCADE,
    payload_bytes bigint NOT NULL CHECK (payload_bytes >= 0),
    batch_count bigint NOT NULL CHECK (batch_count >= 0)
);
INSERT INTO endpoint_log_stream_usage (instance_id, payload_bytes, batch_count)
SELECT instance_id, 0, 0
FROM brewmdm_instance_identity
WHERE singleton;
CREATE TABLE endpoint_log_stream_batches (
    id uuid PRIMARY KEY,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity(instance_id),
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    batch_id uuid NOT NULL,
    first_sequence bigint NOT NULL CHECK (first_sequence >= 0),
    last_sequence bigint NOT NULL CHECK (last_sequence >= first_sequence),
    record_count bigint NOT NULL CHECK (record_count > 0),
    payload bytea NOT NULL,
	batch_sha256 bytea NOT NULL CHECK (octet_length(batch_sha256) = 32),
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    loss_ledger_sha256 bytea NOT NULL CHECK (octet_length(loss_ledger_sha256) = 32),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    retention_class text NOT NULL CHECK (retention_class IN ('diagnostic', 'audit')),
    received_at timestamptz NOT NULL,
    receipt_id uuid NOT NULL UNIQUE,
    UNIQUE (instance_id, device_id, batch_id)
);
CREATE TABLE endpoint_log_stream_records (
    batch_id uuid NOT NULL REFERENCES endpoint_log_stream_batches(id) ON DELETE CASCADE,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity(instance_id),
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    occurred_at timestamptz NOT NULL,
    component text NOT NULL, event text NOT NULL, stage text, cause text, disposition text
);
CREATE TABLE endpoint_log_stream_refused_receipts (
    id uuid PRIMARY KEY,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity(instance_id),
    device_id uuid NOT NULL REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    batch_id uuid NOT NULL,
    first_sequence bigint NOT NULL CHECK (first_sequence >= 0),
    last_sequence bigint NOT NULL CHECK (last_sequence >= first_sequence),
    batch_sha256 bytea NOT NULL CHECK (octet_length(batch_sha256) = 32),
    retention_class text NOT NULL CHECK (retention_class IN ('diagnostic', 'audit')),
    received_at timestamptz NOT NULL,
    receipt_id uuid NOT NULL UNIQUE,
    UNIQUE (instance_id, device_id, batch_id)
);
CREATE INDEX endpoint_log_stream_records_device_time_idx ON endpoint_log_stream_records (instance_id, device_id, occurred_at DESC);
CREATE TABLE endpoint_log_stream_loss_intervals (
    batch_id uuid NOT NULL REFERENCES endpoint_log_stream_batches(id) ON DELETE CASCADE,
    first_sequence bigint NOT NULL, last_sequence bigint NOT NULL CHECK (last_sequence >= first_sequence),
    severity text NOT NULL CHECK (severity IN ('debug', 'info', 'error')),
    reason text NOT NULL
);
CREATE TABLE endpoint_log_stream_audit_events (
    id uuid PRIMARY KEY,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity(instance_id),
    device_id uuid NOT NULL REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    actor_user_id uuid REFERENCES users(id),
    batch_id uuid REFERENCES endpoint_log_stream_batches(id) ON DELETE SET NULL,
    event text NOT NULL CHECK (event IN ('batch-accepted', 'configuration-set', 'records-queried')),
    prior_state text CHECK (prior_state IN ('absent', 'disabled', 'enabled')),
    new_state text CHECK (new_state IN ('disabled', 'enabled')),
    configuration_expires_at timestamptz,
    occurred_at timestamptz NOT NULL,
    CHECK (
        (event = 'configuration-set' AND actor_user_id IS NOT NULL AND batch_id IS NULL
            AND prior_state IS NOT NULL AND new_state IS NOT NULL AND configuration_expires_at IS NOT NULL)
        OR (event = 'batch-accepted' AND actor_user_id IS NULL
            AND prior_state IS NULL AND new_state IS NULL AND configuration_expires_at IS NULL)
        OR (event = 'records-queried' AND actor_user_id IS NOT NULL AND batch_id IS NULL
            AND prior_state IS NULL AND new_state IS NULL AND configuration_expires_at IS NULL)
    )
);
CREATE INDEX endpoint_log_stream_audit_events_device_time_idx ON endpoint_log_stream_audit_events (instance_id, device_id, occurred_at DESC);
CREATE FUNCTION endpoint_log_stream_adjust_usage()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    usage_instance_id uuid;
    payload_delta bigint;
    batch_delta bigint;
    updated_payload_bytes bigint;
    updated_batch_count bigint;
BEGIN
    IF TG_OP = 'INSERT' THEN
        usage_instance_id := NEW.instance_id;
        payload_delta := octet_length(NEW.payload);
        batch_delta := 1;
    ELSIF TG_OP = 'DELETE' THEN
        usage_instance_id := OLD.instance_id;
        payload_delta := -octet_length(OLD.payload);
        batch_delta := -1;
    ELSE
        RAISE EXCEPTION 'unsupported endpoint log stream usage operation: %', TG_OP;
    END IF;

    UPDATE public.endpoint_log_stream_usage
    SET payload_bytes = payload_bytes + payload_delta,
        batch_count = batch_count + batch_delta
    WHERE instance_id = usage_instance_id
      AND (payload_delta >= 0 OR payload_bytes >= -payload_delta)
      AND (batch_delta >= 0 OR batch_count >= -batch_delta)
    RETURNING payload_bytes, batch_count INTO updated_payload_bytes, updated_batch_count;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'endpoint log stream usage invariant failed for instance %', usage_instance_id;
    END IF;

    RETURN CASE WHEN TG_OP = 'INSERT' THEN NEW ELSE OLD END;
END;
$$;
REVOKE ALL ON FUNCTION endpoint_log_stream_adjust_usage() FROM PUBLIC;
CREATE FUNCTION endpoint_log_stream_lock_usage(requested_instance_id uuid)
RETURNS TABLE (payload_bytes bigint, batch_count bigint)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT usage.payload_bytes, usage.batch_count
    FROM public.endpoint_log_stream_usage AS usage
    WHERE usage.instance_id = requested_instance_id
    FOR UPDATE;
$$;
REVOKE ALL ON FUNCTION endpoint_log_stream_lock_usage(uuid) FROM PUBLIC;
CREATE TRIGGER endpoint_log_stream_batches_adjust_usage
AFTER INSERT OR DELETE ON endpoint_log_stream_batches
FOR EACH ROW EXECUTE FUNCTION endpoint_log_stream_adjust_usage();
REVOKE ALL ON endpoint_log_stream_configurations, endpoint_log_stream_usage, endpoint_log_stream_batches, endpoint_log_stream_records, endpoint_log_stream_loss_intervals, endpoint_log_stream_refused_receipts, endpoint_log_stream_audit_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON endpoint_log_stream_configurations TO brewmdm_app;
GRANT SELECT ON endpoint_log_stream_usage TO brewmdm_app;
GRANT EXECUTE ON FUNCTION endpoint_log_stream_lock_usage(uuid) TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON endpoint_log_stream_batches TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON endpoint_log_stream_refused_receipts TO brewmdm_app;
GRANT SELECT, INSERT ON endpoint_log_stream_records, endpoint_log_stream_loss_intervals TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON endpoint_log_stream_audit_events TO brewmdm_app;

DO $$
DECLARE
    audit_data_constraint_name text;
    audit_data_constraint_definition text;
    updated_audit_data_constraint_definition text;
BEGIN
    SELECT conname, pg_get_constraintdef(oid)
    INTO audit_data_constraint_name, audit_data_constraint_definition
    FROM pg_constraint
    WHERE conrelid = 'public.audit_events'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%retention.maintenance.completed%'
      AND pg_get_constraintdef(oid) LIKE '%affectedCount%';

    IF audit_data_constraint_name IS NULL THEN
        RAISE EXCEPTION 'audit retention-maintenance data constraint is missing';
    END IF;

    IF position('endpoint-log-diagnostic' IN audit_data_constraint_definition) = 0 THEN
        updated_audit_data_constraint_definition := replace(
            audit_data_constraint_definition,
            '''operations''',
            '''operations'', ''endpoint-log-diagnostic'', ''endpoint-log-audit'''
        );
        IF updated_audit_data_constraint_definition = audit_data_constraint_definition THEN
            RAISE EXCEPTION 'audit retention-maintenance class list is missing operations';
        END IF;

        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', audit_data_constraint_name);
        EXECUTE format(
            'ALTER TABLE audit_events ADD CONSTRAINT %I %s',
            audit_data_constraint_name,
            updated_audit_data_constraint_definition
        );
    END IF;
END $$;

DO $$
BEGIN
    IF to_regclass('public.retention_maintenance_receipts') IS NOT NULL THEN
        ALTER TABLE retention_maintenance_receipts
            DROP CONSTRAINT retention_maintenance_receipts_retention_class_check;
        ALTER TABLE retention_maintenance_receipts
            ADD CONSTRAINT retention_maintenance_receipts_retention_class_check CHECK (retention_class IN (
                'raw-inventory-evidence', 'command-output', 'normalized-inventory-history',
                'audit-events', 'transient-auth-device-state', 'operation-delivery-attempts',
                'operations', 'command-analytics', 'endpoint-log-diagnostic', 'endpoint-log-audit'
            ));
    END IF;
END $$;
