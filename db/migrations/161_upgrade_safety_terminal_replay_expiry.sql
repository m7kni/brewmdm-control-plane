-- brewmdm-migration: 161
-- from-digest: 359a8e9f6dc80c57f906c775a36446a9166e2c8682649bd01c00dc92a761fe66
-- to-digest: f17002a6e9b25bf03461cbebc0b504d111f39f029692bfb8c81c3354c4408cfe

-- Upgrade-safety terminal replay retention (#1088). Terminal exact-replay
-- material is kept for the protocol's terminalReplayRetentionSeconds after the
-- terminal status, then swept by the maintenance runner. A terminal row
-- written before this step has no recorded expiry, so it is backfilled as
-- already expired (the expiry is its terminal instant) before the constraint
-- is added: its replay material is retired by the first sweep, and a replay of
-- it is gone at once.
ALTER TABLE upgrade_safety_deferrals
    ADD COLUMN terminal_replay_expires_at timestamptz;

UPDATE upgrade_safety_deferrals
SET terminal_replay_expires_at = terminal_at
WHERE terminal_at IS NOT NULL;

ALTER TABLE upgrade_safety_deferrals
    ADD CONSTRAINT upgrade_safety_deferrals_terminal_replay_expiry_check CHECK (
        (terminal_at IS NULL) = (terminal_replay_expires_at IS NULL)
        AND (terminal_replay_expires_at IS NULL OR terminal_replay_expires_at >= terminal_at));

CREATE INDEX upgrade_safety_deferrals_terminal_replay_expiry_idx
    ON upgrade_safety_deferrals (terminal_replay_expires_at)
    WHERE terminal_replay_expires_at IS NOT NULL;

-- Bind each retained replay entry to its parent's (device_id, deferral_id)
-- key. Every existing entry takes the device of the deferral it belongs to.
ALTER TABLE upgrade_safety_deferral_events
    ADD COLUMN device_id uuid;

UPDATE upgrade_safety_deferral_events AS event
SET device_id = deferral.device_id
FROM upgrade_safety_deferrals AS deferral
WHERE deferral.deferral_id = event.deferral_id;

ALTER TABLE upgrade_safety_deferral_events
    ALTER COLUMN device_id SET NOT NULL,
    DROP CONSTRAINT upgrade_safety_deferral_events_deferral_id_fkey,
    ADD CONSTRAINT upgrade_safety_deferral_events_parent_fkey
        FOREIGN KEY (device_id, deferral_id) REFERENCES upgrade_safety_deferrals (device_id, deferral_id);
