-- brewmdm-migration: 166
-- from-digest: 681ee2884d17355c84a86ce2540ff870ca66e8685d4a372cf82e8a656835d59c
-- to-digest: 2e605333fa0da3e365f691e946f5e4b9c92c95ea9320b252dae87f346efdd8f3

-- MDM command outcome events (#1604): completed when the device acknowledged
-- a command, failed when it answered Error or CommandFormatError.
INSERT INTO notification_event_catalogue (event_type, display_name) VALUES
    ('mdm.command.completed', 'MDM command completed'),
    ('mdm.command.failed', 'MDM command failed')
ON CONFLICT (event_type) DO NOTHING;
