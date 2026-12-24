-- mdm_enrolments.ade belongs to one enrolment epoch: the enrolment an active
-- ADE bridge activated in the device's current authentication generation
-- (fragment 1033). The epoch ends when that bridge leaves active (superseded,
-- checked out or retired) or the enrolment is checked out, and the bit now
-- clears then, not at the device's next Authenticate. Fragment 1034's loss
-- clears match active bridges only, so a bit left on an ended epoch could
-- never be cleared afterwards.
--
-- Both paths only ever clear, are definers with no application grant, and
-- take no lock the ending transaction does not already hold: the enrolment
-- trigger edits the row being written, and every writer that moves a bridge
-- out of active (ADE Authenticate replacement, ADE terminal checkout, Owner
-- retirement) has already locked or updated that bridge's enrolment row.

-- No backfill is needed beyond this one-off clear of bits already left on an
-- ended epoch; it runs before the constraint that forbids them.
UPDATE mdm_enrolments enrolment SET ade=false
WHERE enrolment.ade AND (enrolment.checked_out OR NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges bridge
    WHERE bridge.state='active' AND bridge.actual_enrolment_id=enrolment.id));
ALTER TABLE mdm_enrolments ADD CONSTRAINT mdm_enrolments_ade_epoch_check CHECK (NOT (ade AND checked_out));

CREATE FUNCTION clear_mdm_ade_eligibility_on_checkout() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 NEW.ade := false;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_eligibility_on_checkout() FROM PUBLIC;
CREATE TRIGGER mdm_ade_eligibility_checkout BEFORE INSERT OR UPDATE ON mdm_enrolments
FOR EACH ROW WHEN (NEW.ade AND NEW.checked_out)
EXECUTE FUNCTION clear_mdm_ade_eligibility_on_checkout();

CREATE FUNCTION clear_mdm_ade_eligibility_on_bridge_end() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 UPDATE public.mdm_enrolments enrolment SET ade=false
 WHERE enrolment.id=OLD.actual_enrolment_id AND enrolment.ade;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_eligibility_on_bridge_end() FROM PUBLIC;
CREATE TRIGGER mdm_ade_eligibility_bridge_end AFTER UPDATE OF state ON mdm_ade_enrolment_bridges
FOR EACH ROW WHEN (OLD.state='active' AND NEW.state<>'active')
EXECUTE FUNCTION clear_mdm_ade_eligibility_on_bridge_end();
