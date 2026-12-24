-- brewmdm-migration: 112
-- from-digest: 073e33236e0df669487429d8c9608ba992363a1b38e8d733a8b6f1d662f71632
-- to-digest: 9ae7154608e11e1476a8cc53424a64e63e974ca6a806097c8fc43c5492fa43cd
-- A device refusal uses the existing closed rotation-failed audit fact.
-- Notification delivery is opt-in through the existing Owner subscriptions.
INSERT INTO notification_event_catalogue (event_type, display_name)
VALUES ('mdm.filevault.rotation-failed', 'Device refused FileVault key rotation');
