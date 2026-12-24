-- brewmdm-migration: 028
-- from-digest: f4529d4296d309c5d1dcf39089c103d171d8b9f8373c37e946cd0402d75ca427
-- to-digest: bdfb7298d792385e4038a2bcd7130ef798dff1c9f9661854f3d7c465de5a38af
-- Permit the composer to record a unit-scoped refusal on its own evaluation
-- inside the same transaction, without permitting edits to selected claims.
ALTER TABLE mdm_layer_evaluations
    ADD COLUMN unit_rejections_txid xid8 NOT NULL DEFAULT '0'::xid8;
ALTER TABLE mdm_layer_evaluations
    ALTER COLUMN unit_rejections_txid SET DEFAULT pg_current_xact_id();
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
