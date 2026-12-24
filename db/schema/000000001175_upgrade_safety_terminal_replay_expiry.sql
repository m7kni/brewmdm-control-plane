-- Terminal exact-replay material (stored statuses and their receipts) is kept
-- for the protocol's terminalReplayRetentionSeconds after the terminal status
-- is accepted, then removed by the maintenance runner's sweep without waiting
-- for the endpoint to report again. The deferral row keeps the expiry so an
-- expired coordinate stays gone. The bound itself lives in the protocol
-- limits file; the server writes the expiry, this schema only binds it to the
-- terminal instant.
ALTER TABLE upgrade_safety_deferrals
    ADD COLUMN terminal_replay_expires_at timestamptz,
    ADD CONSTRAINT upgrade_safety_deferrals_terminal_replay_expiry_check CHECK (
        (terminal_at IS NULL) = (terminal_replay_expires_at IS NULL)
        AND (terminal_replay_expires_at IS NULL OR terminal_replay_expires_at >= terminal_at));

CREATE INDEX upgrade_safety_deferrals_terminal_replay_expiry_idx
    ON upgrade_safety_deferrals (terminal_replay_expires_at)
    WHERE terminal_replay_expires_at IS NOT NULL;

-- Replay entries belong to one device's deferral: bind them to the parent's
-- (device_id, deferral_id) key rather than to the deferral id alone.
ALTER TABLE upgrade_safety_deferral_events
    ADD COLUMN device_id uuid NOT NULL,
    DROP CONSTRAINT upgrade_safety_deferral_events_deferral_id_fkey,
    ADD CONSTRAINT upgrade_safety_deferral_events_parent_fkey
        FOREIGN KEY (device_id, deferral_id) REFERENCES upgrade_safety_deferrals (device_id, deferral_id);
