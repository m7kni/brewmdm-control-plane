-- brewmdm-migration: 184
-- from-digest: 71727d360c49d1294c2919fd334a12105321374c6ff9405e3bfdc40b7034b27f
-- to-digest: c6025e3243a55bc58a968c06fd7707e40032611791c2c2136410cccd866c68d5

-- Apple TV, Apple Watch and Apple Vision targets (#1722). The discriminator pair
-- stays complete and consistent; no row is rewritten, because an earlier device
-- of these platforms was stored without one and is classified again by its next
-- Authenticate, DeviceInformation answer or status report. Shared iPad stays an
-- iPad only. The view keeps its columns, its owner and its grants.
ALTER TABLE mdm_devices
    DROP CONSTRAINT mdm_devices_platform_check,
    DROP CONSTRAINT mdm_devices_model_family_check,
    DROP CONSTRAINT mdm_devices_platform_model_family_check,
    ADD CONSTRAINT mdm_devices_platform_check CHECK (platform IS NULL OR platform IN ('macos','ios','tvos','watchos','visionos')),
    ADD CONSTRAINT mdm_devices_model_family_check CHECK (model_family IS NULL OR model_family IN ('Mac','iPhone','iPad','Apple TV','Apple Watch','Apple Vision')),
    ADD CONSTRAINT mdm_devices_platform_model_family_check CHECK (
        (platform IS NULL AND model_family IS NULL) OR
        (platform IS NOT NULL AND model_family IS NOT NULL AND
         ((platform='macos' AND model_family='Mac') OR
          (platform='ios' AND model_family IN ('iPhone','iPad')) OR
          (platform='tvos' AND model_family='Apple TV') OR
          (platform='watchos' AND model_family='Apple Watch') OR
          (platform='visionos' AND model_family='Apple Vision'))));

CREATE OR REPLACE VIEW mdm_enrolment_validation_target AS
SELECT enrolment.id AS enrolment_id, enrolment.normalised_id, enrolment.device_channel_id,
       enrolment.user_channel_id, enrolment.enrolment_type, enrolment.enabled, enrolment.checked_out,
       device.platform, device.model_family,
       CASE device.platform WHEN 'macos' THEN 'macOS' WHEN 'ios' THEN 'iOS' WHEN 'tvos' THEN 'tvOS'
            WHEN 'watchos' THEN 'watchOS' WHEN 'visionos' THEN 'visionOS' ELSE NULL::text END AS operating_system,
       CASE WHEN device.platform IS NOT NULL THEN device.os_version ELSE NULL::text END AS os_version,
       CASE WHEN enrolment.user_channel_id IS NULL THEN 'device' ELSE 'user' END AS channel,
       CASE WHEN enrolment.enrolment_type IN ('user-enrollment','user-enrollment-device') THEN 'user'
            WHEN enrolment.supervised IS TRUE THEN 'supervised' ELSE 'device' END AS enrollment,
       CASE WHEN enrolment.user_channel_id IS NULL THEN 'system' ELSE 'user' END AS scope,
       (enrolment.supervised IS NOT NULL)::boolean AS supervision_known, (enrolment.supervised IS TRUE)::boolean AS supervised,
       enrolment.ade, device.shared_ipad
FROM mdm_enrolments enrolment JOIN mdm_devices device USING (device_channel_id);
