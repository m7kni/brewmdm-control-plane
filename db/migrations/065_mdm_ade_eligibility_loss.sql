-- brewmdm-migration: 065
-- from-digest: f309f80bb9b5ebd1e584724c5ef1eaabc3ce78c9acf07de1b4e75b3606836a31
-- to-digest: 49adaf0ab512d17c85fd962644b77be0eacbd7ac22def16615983a20cbaa3666
-- An active ADE bridge keeps mdm_enrolments.ade only while its ADE evidence
-- still stands. These functions only ever clear the bit, on the enrolment an
-- active bridge activated; activation (fragment 1033) remains the only writer
-- that sets it. Like 1033 they are definers with no application grant.

-- Clears the bit for the active bridge on (server_id, serial_number) when the
-- current ADE device projection no longer shows that bridge's intended profile
-- assigned or pushed (deleted, absent, another profile, or another status), or
-- when the caller passes an observation that contradicts that profile.
CREATE FUNCTION clear_mdm_ade_eligibility_for_serial(server text, serial text, observed boolean, observed_profile text, observed_assigned boolean)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 UPDATE public.mdm_enrolments enrolment SET ade=false
 FROM public.mdm_ade_enrolment_bridges bridge
 JOIN public.mdm_ade_profile_provenance origin ON origin.challenge_sha256=bridge.challenge_sha256
 WHERE bridge.server_id=server COLLATE "C" AND bridge.serial_number=serial COLLATE "C" AND bridge.state='active'
   AND enrolment.id=bridge.actual_enrolment_id AND enrolment.ade
   AND ((observed AND (NOT observed_assigned OR observed_profile COLLATE "C" IS DISTINCT FROM origin.intended_profile_uuid))
     OR NOT EXISTS(SELECT 1 FROM public.mdm_ade_devices device
       WHERE device.server_id COLLATE "C"=bridge.server_id AND device.serial_number COLLATE "C"=bridge.serial_number AND NOT device.deleted
         AND (device.document->>'profile_uuid') COLLATE "C"=origin.intended_profile_uuid
         AND device.document->>'profile_status' IN ('assigned','pushed')));
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_eligibility_for_serial(text, text, boolean, text, boolean) FROM PUBLIC;

-- Deferred to commit (or SET CONSTRAINTS IMMEDIATE), after the device,
-- observation and assignment receipt writes of the sync or assignment
-- transaction, so a full refetch that deletes and re-inserts a still-assigned
-- device keeps the bit. Those writers hold the
-- sync-state row lock until commit, and activation reads the assignment under
-- a share lock on that row, so the two serialize. An observation contradicts
-- when it is a deletion, has no assigned or pushed status, or names another
-- profile; a receipt contradicts only as a SUCCESS for another profile.
CREATE FUNCTION clear_mdm_ade_eligibility_on_assignment_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE server text;
BEGIN
 IF TG_TABLE_NAME='mdm_ade_devices' THEN
  IF TG_OP IN ('UPDATE','DELETE') THEN
   PERFORM public.clear_mdm_ade_eligibility_for_serial(OLD.server_id, OLD.serial_number, false, NULL, false);
  END IF;
  IF TG_OP IN ('INSERT','UPDATE') THEN
   PERFORM public.clear_mdm_ade_eligibility_for_serial(NEW.server_id, NEW.serial_number, false, NULL, false);
  END IF;
 ELSIF TG_TABLE_NAME='mdm_ade_bridge_observations' THEN
  SELECT receipt.server_id INTO server FROM public.mdm_ade_sync_receipts receipt WHERE receipt.receipt_id=NEW.receipt_id;
  IF server IS NOT NULL THEN
   PERFORM public.clear_mdm_ade_eligibility_for_serial(server, NEW.serial_number, true, NEW.profile_uuid,
     NOT NEW.deleted AND NEW.profile_status IS NOT NULL AND NEW.profile_status IN ('assigned','pushed'));
  END IF;
 ELSIF TG_TABLE_NAME='mdm_ade_bridge_assignment_receipts' THEN
  PERFORM public.clear_mdm_ade_eligibility_for_serial(NEW.server_id, NEW.serial_number, NEW.state='SUCCESS', NEW.profile_uuid, true);
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_eligibility_on_assignment_change() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER mdm_ade_eligibility_device_change AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_devices
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION clear_mdm_ade_eligibility_on_assignment_change();
CREATE CONSTRAINT TRIGGER mdm_ade_eligibility_observation AFTER INSERT ON mdm_ade_bridge_observations
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION clear_mdm_ade_eligibility_on_assignment_change();
CREATE CONSTRAINT TRIGGER mdm_ade_eligibility_assignment_receipt AFTER INSERT ON mdm_ade_bridge_assignment_receipts
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION clear_mdm_ade_eligibility_on_assignment_change();

-- Replacing or removing the instance ADE token clears the bit for every
-- active bridge whose provenance names another server, reference or
-- credential version than the token row now holds. Activation compares the
-- prepared credential under a row lock on that token row, so the two
-- serialize.
CREATE FUNCTION clear_mdm_ade_eligibility_on_credential_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' OR NEW.credential_kind<>'ade-token' THEN
  UPDATE public.mdm_enrolments enrolment SET ade=false
  FROM public.mdm_ade_enrolment_bridges bridge
  WHERE bridge.state='active' AND enrolment.id=bridge.actual_enrolment_id AND enrolment.ade;
 ELSE
  UPDATE public.mdm_enrolments enrolment SET ade=false
  FROM public.mdm_ade_enrolment_bridges bridge
  JOIN public.mdm_ade_profile_provenance origin ON origin.challenge_sha256=bridge.challenge_sha256
  WHERE bridge.state='active' AND enrolment.id=bridge.actual_enrolment_id AND enrolment.ade
    AND (origin.server_id, origin.credential_reference, origin.credential_version::text)
        IS DISTINCT FROM (NEW.server_uuid COLLATE "C", NEW.secret_reference, NEW.secret_version_locator);
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_eligibility_on_credential_change() FROM PUBLIC;
CREATE TRIGGER mdm_ade_eligibility_credential_change AFTER UPDATE ON mdm_instance_credentials
FOR EACH ROW WHEN (OLD.credential_kind='ade-token' AND (NEW.credential_kind, NEW.secret_reference, NEW.secret_version_locator, NEW.server_uuid)
    IS DISTINCT FROM (OLD.credential_kind, OLD.secret_reference, OLD.secret_version_locator, OLD.server_uuid))
EXECUTE FUNCTION clear_mdm_ade_eligibility_on_credential_change();
CREATE TRIGGER mdm_ade_eligibility_credential_removal AFTER DELETE ON mdm_instance_credentials
FOR EACH ROW WHEN (OLD.credential_kind='ade-token')
EXECUTE FUNCTION clear_mdm_ade_eligibility_on_credential_change();
