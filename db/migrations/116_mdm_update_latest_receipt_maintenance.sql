-- brewmdm-migration: 116
-- from-digest: 96b8dbe6fb253bd71469bcd08f5543d8f2699973daecfa7a7ddda6554f496fd1
-- to-digest: 16e14cf059340fd914e41ba8f7ff34a044a8334f8cba0059fd04af3fa9805a0d

-- Resolve receipts are transient replay state. The authenticated maintenance
-- job alone may remove expired receipts; the application keeps SELECT/INSERT
-- only. Provision the dedicated LOGIN before applying this fragment/migration.
-- No credential or LOGIN is created by schema application.
GRANT USAGE ON SCHEMA public TO brewmdm_receipt_maintenance;

CREATE INDEX mdm_update_latest_receipts_expiry_idx
    ON mdm_update_latest_resolve_receipts (created_at, idempotency_digest);

-- Numeric bounds come from pinned retention-maintenance-limits.v1.json:
-- transientStateRetentionSeconds and maintenanceBatchSizeMinimum/Maximum.
-- A real-PG proof reconciles this SQL to the generated protocol binding.
CREATE FUNCTION prune_mdm_update_latest_resolve_receipts(p_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    cutoff timestamptz := clock_timestamp() - make_interval(secs => 86400);
    pruned integer;
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 10000 THEN
        RAISE EXCEPTION 'invalid enforce-latest receipt maintenance batch' USING ERRCODE = '22023';
    END IF;
    WITH expired AS (
        SELECT idempotency_digest
        FROM public.mdm_update_latest_resolve_receipts
        WHERE created_at < cutoff
        ORDER BY created_at, idempotency_digest
        LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    )
    DELETE FROM public.mdm_update_latest_resolve_receipts AS receipt
    USING expired
    WHERE receipt.idempotency_digest = expired.idempotency_digest;
    GET DIAGNOSTICS pruned = ROW_COUNT;
    RETURN pruned;
END;
$$;
REVOKE ALL ON FUNCTION prune_mdm_update_latest_resolve_receipts(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prune_mdm_update_latest_resolve_receipts(integer) TO brewmdm_receipt_maintenance;
