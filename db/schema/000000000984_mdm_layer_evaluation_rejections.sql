-- Unit-level adoption refusals are recorded on the just-inserted evaluation
-- after delivery attempts within that same transaction. No other evaluation
-- fields become mutable to the application role.
ALTER TABLE mdm_layer_evaluations
    ADD COLUMN unit_rejections_txid xid8 NOT NULL DEFAULT pg_current_xact_id();
GRANT UPDATE (unit_rejections) ON mdm_layer_evaluations TO brewmdm_app;

CREATE FUNCTION mdm_layer_guard_unit_rejections()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.unit_rejections_txid IS DISTINCT FROM pg_current_xact_id() THEN
        RAISE EXCEPTION 'committed layer evaluation is immutable';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mdm_layer_guard_unit_rejections() FROM PUBLIC;
CREATE TRIGGER mdm_layer_unit_rejections_same_transaction
    BEFORE UPDATE OF unit_rejections ON mdm_layer_evaluations
    FOR EACH ROW EXECUTE FUNCTION mdm_layer_guard_unit_rejections();
