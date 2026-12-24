-- A device refusal uses the existing closed rotation-failed audit fact.
-- Notification delivery is opt-in through the existing Owner subscriptions.
INSERT INTO notification_event_catalogue (event_type, display_name)
VALUES ('mdm.filevault.rotation-failed', 'Device refused FileVault key rotation');
