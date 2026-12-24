-- brewmdm-migration: 064
-- from-digest: 35aa31e8ec629a60c35f668a4b763e060b536060f8707f0b6a5defa45191b3fc
-- to-digest: f309f80bb9b5ebd1e584724c5ef1eaabc3ce78c9acf07de1b4e75b3606836a31
-- mdm_enrolments.ade is a database projection of the ADE bridge ledger. It is
-- true only for the plain device enrolment that a bridge activated in the
-- device's current authentication generation. The application role holds no
-- INSERT or UPDATE privilege on the column; only these two trigger functions
-- write it. No backfill: no production writer existed before this step, so an
-- earlier activation stays ineligible until its next ADE enrolment.
CREATE FUNCTION project_mdm_ade_enrolment_activation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 -- The deferred bridge history constraint refuses an incomplete ledger at
 -- commit and rolls this projection back with it. It cannot detect a complete
 -- ledger forged by the application role, which writes the ledger; the bit is
 -- only as trustworthy as that ledger.
 UPDATE public.mdm_enrolments enrolment SET ade=true
 WHERE enrolment.id=NEW.actual_enrolment_id AND NOT enrolment.ade
   AND enrolment.device_channel_id=NEW.device_channel_id AND enrolment.normalised_id=NEW.device_channel_id
   AND enrolment.user_channel_id IS NULL AND enrolment.enrolment_type='device'
   AND EXISTS(SELECT 1 FROM public.mdm_ade_bridge_events event
     WHERE event.challenge_sha256=NEW.challenge_sha256 AND event.revision=NEW.revision AND event.kind='activated'
       AND event.actual_enrolment_id=NEW.actual_enrolment_id AND event.device_channel_id=NEW.device_channel_id)
   AND EXISTS(SELECT 1 FROM public.mdm_ade_bridge_authentications authentication
     JOIN public.mdm_devices device ON device.device_channel_id=authentication.device_channel_id
     WHERE authentication.challenge_sha256=NEW.challenge_sha256 AND authentication.device_channel_id=NEW.device_channel_id
       AND authentication.certificate_sha256=NEW.initial_certificate_sha256
       AND device.authentication_generation=authentication.authentication_generation);
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION project_mdm_ade_enrolment_activation() FROM PUBLIC;
CREATE TRIGGER mdm_ade_enrolment_activation_projection AFTER UPDATE OF state ON mdm_ade_enrolment_bridges
FOR EACH ROW WHEN (OLD.state='authenticated' AND NEW.state='active')
EXECUTE FUNCTION project_mdm_ade_enrolment_activation();

-- A new Authenticate rotates the device generation. ADE provenance belongs to
-- one generation, so rotation clears the bit for the whole channel; a later
-- ADE activation sets it again, and a manual takeover never inherits it. An
-- active-signer retry or renewal attachment does not rotate and keeps the bit
-- by design.
CREATE FUNCTION clear_mdm_ade_enrolment_projection() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 UPDATE public.mdm_enrolments enrolment SET ade=false
 WHERE enrolment.device_channel_id=NEW.device_channel_id AND enrolment.ade;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_enrolment_projection() FROM PUBLIC;
CREATE TRIGGER mdm_ade_enrolment_generation_clear AFTER UPDATE OF authentication_generation ON mdm_devices
FOR EACH ROW WHEN (OLD.authentication_generation IS DISTINCT FROM NEW.authentication_generation)
EXECUTE FUNCTION clear_mdm_ade_enrolment_projection();

REVOKE INSERT ON mdm_enrolments FROM brewmdm_app;
GRANT INSERT (id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex,
    enabled, checked_out, token_update_tally, last_seen_at, access_rights, server_capabilities, supervised,
    ddm_declarations_token, ddm_client_capabilities, created_at, updated_at) ON mdm_enrolments TO brewmdm_app;
-- Intentionally no application INSERT or UPDATE privilege on ade.

-- The projection only ever marks a plain device enrolment; a later change of
-- enrolment type or user channel on a marked row is refused.
ALTER TABLE mdm_enrolments ADD CONSTRAINT mdm_enrolments_ade_device_check
    CHECK (NOT ade OR (enrolment_type = 'device' AND user_channel_id IS NULL));
