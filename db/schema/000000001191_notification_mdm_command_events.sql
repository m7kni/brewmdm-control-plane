-- MDM command outcome events (#1604). An automation receiver can act when an
-- MDM command a device answered reaches its terminal state: completed when the
-- device acknowledged it, failed when it answered Error or CommandFormatError.
-- Each event record names the command as the subject and the MDM enrolment it
-- ran on as the related identity.
INSERT INTO notification_event_catalogue (event_type, display_name) VALUES
    ('mdm.command.completed', 'MDM command completed'),
    ('mdm.command.failed', 'MDM command failed')
ON CONFLICT (event_type) DO NOTHING;
