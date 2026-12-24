-- brewmdm-migration: 127
-- from-digest: 2a947e825c4785753aaa354b2e5b50fca3062aa6a6a7f627d6e253615a9020ea
-- to-digest: fec7571c1b3c2838ad881507a0385ca4f0e06b505be15fe72bd0bc025e321978

-- A removed replacement is not a contradiction, provided the current device
-- projection still shows the intended profile assigned. Deletions and all
-- other contradictory observations continue to clear eligibility.
CREATE OR REPLACE FUNCTION clear_mdm_ade_eligibility_on_assignment_change() RETURNS trigger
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
   UPDATE public.mdm_enrolments enrolment SET ade=false
   FROM public.mdm_ade_enrolment_bridges bridge
   JOIN public.mdm_ade_profile_provenance origin ON origin.challenge_sha256=bridge.challenge_sha256
   WHERE bridge.server_id=server COLLATE "C" AND bridge.serial_number=NEW.serial_number COLLATE "C" AND bridge.state='active'
     AND enrolment.id=bridge.actual_enrolment_id AND enrolment.ade
     AND (NEW.deleted
       OR (NEW.profile_uuid COLLATE "C" IS NOT DISTINCT FROM origin.intended_profile_uuid AND (NEW.profile_status IS NULL OR NEW.profile_status NOT IN ('assigned','pushed')))
       OR (NEW.profile_uuid COLLATE "C" IS DISTINCT FROM origin.intended_profile_uuid AND (NEW.profile_uuid IS NULL OR NEW.profile_status IS DISTINCT FROM 'removed'))
       OR NOT EXISTS(SELECT 1 FROM public.mdm_ade_devices device
         WHERE device.server_id COLLATE "C"=bridge.server_id AND device.serial_number COLLATE "C"=bridge.serial_number AND NOT device.deleted
           AND (device.document->>'profile_uuid') COLLATE "C"=origin.intended_profile_uuid
           AND device.document->>'profile_status' IN ('assigned','pushed')));
  END IF;
 ELSIF TG_TABLE_NAME='mdm_ade_bridge_assignment_receipts' THEN
  PERFORM public.clear_mdm_ade_eligibility_for_serial(NEW.server_id, NEW.serial_number, NEW.state='SUCCESS', NEW.profile_uuid, true);
 END IF;
 RETURN NULL;
END;
$$;
