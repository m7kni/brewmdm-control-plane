-- brewmdm-migration: 083
-- from-digest: 48660a2f0585182cd8dbe2e441187327e7156343857bbba5d60d84732926d000
-- to-digest: bcb8150c51ca40d37ccbd79d838b3648fced48143c66dd9209e8caad4ff844b3

-- User Enrollment (personally owned BYOD) identity fence. A User Enrollment
-- channel is keyed by EnrollmentID alone: its mdm_devices row never carries a
-- serial number or UDID, it never shares a channel with a device-namespace
-- enrolment, and no correlation ever promotes it to an owned agent device.
-- Triggers refuse each write that would break one of these; no data is rewritten.
CREATE FUNCTION refuse_mdm_user_enrollment_device_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF (NEW.serial_number IS NOT NULL OR NEW.hardware_udid IS NOT NULL OR NEW.provisioning_udid IS NOT NULL)
    AND (TG_OP='INSERT'
         OR NEW.serial_number IS DISTINCT FROM OLD.serial_number
         OR NEW.hardware_udid IS DISTINCT FROM OLD.hardware_udid
         OR NEW.provisioning_udid IS DISTINCT FROM OLD.provisioning_udid)
    AND EXISTS(SELECT 1 FROM public.mdm_enrolments enrolment
               WHERE enrolment.device_channel_id=NEW.device_channel_id
                 AND enrolment.enrolment_type IN ('user-enrollment-device','user-enrollment')) THEN
  RAISE EXCEPTION 'a User Enrollment device has no serial number or UDID'
   USING ERRCODE='23514', CONSTRAINT='mdm_devices_user_enrollment_identity_check';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION refuse_mdm_user_enrollment_device_identity() FROM PUBLIC;
CREATE TRIGGER mdm_devices_user_enrollment_identity BEFORE INSERT OR UPDATE OF serial_number, hardware_udid, provisioning_udid ON mdm_devices
FOR EACH ROW EXECUTE FUNCTION refuse_mdm_user_enrollment_device_identity();

CREATE FUNCTION refuse_mdm_user_enrollment_namespace_mix() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
 user_enrollment boolean := NEW.enrolment_type IN ('user-enrollment-device','user-enrollment');
BEGIN
 IF EXISTS(SELECT 1 FROM public.mdm_enrolments other
           WHERE other.device_channel_id=NEW.device_channel_id AND other.id<>NEW.id
             AND (other.enrolment_type IN ('user-enrollment-device','user-enrollment'))<>user_enrollment)
    OR (user_enrollment AND EXISTS(SELECT 1 FROM public.mdm_devices device
           WHERE device.device_channel_id=NEW.device_channel_id
             AND (device.serial_number IS NOT NULL OR device.hardware_udid IS NOT NULL OR device.provisioning_udid IS NOT NULL))) THEN
  RAISE EXCEPTION 'a device channel cannot mix User Enrollment and device identity namespaces'
   USING ERRCODE='23514', CONSTRAINT='mdm_enrolments_user_enrollment_namespace_check';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION refuse_mdm_user_enrollment_namespace_mix() FROM PUBLIC;
CREATE TRIGGER mdm_enrolments_user_enrollment_namespace BEFORE INSERT ON mdm_enrolments
FOR EACH ROW EXECUTE FUNCTION refuse_mdm_user_enrollment_namespace_mix();

CREATE FUNCTION refuse_mdm_user_enrollment_correlation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.status IN ('verified','high')
    AND EXISTS(SELECT 1 FROM public.mdm_enrolments enrolment
               WHERE enrolment.device_channel_id=NEW.device_channel_id
                 AND enrolment.enrolment_type IN ('user-enrollment-device','user-enrollment')) THEN
  RAISE EXCEPTION 'a User Enrollment device is never correlated to an owned device'
   USING ERRCODE='23514', CONSTRAINT='mdm_agent_device_correlations_user_enrollment_check';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION refuse_mdm_user_enrollment_correlation() FROM PUBLIC;
CREATE TRIGGER mdm_agent_device_correlations_user_enrollment BEFORE INSERT OR UPDATE ON mdm_agent_device_correlations
FOR EACH ROW EXECUTE FUNCTION refuse_mdm_user_enrollment_correlation();

-- The identity namespace a device channel first authenticated in. A later
-- check-in from the other namespace is refused even when no serial number or
-- UDID exists to expose the collision. Written once, at Authenticate.
CREATE TABLE mdm_channel_identity_namespaces (
    device_channel_id varchar(255) PRIMARY KEY REFERENCES mdm_devices(device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    namespace text NOT NULL CHECK (namespace IN ('device', 'user-enrollment')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON mdm_channel_identity_namespaces FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_channel_identity_namespaces TO brewmdm_app;
