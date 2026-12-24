-- brewmdm-migration: 120
-- from-digest: 927af747b8dc08abac833c3b169364bfb632ebee3ebfc871a5a25356af5b5358
-- to-digest: 49978371344f63b02b4a91dead57b14e47ef65027dd3efb71b18e2133375398a

-- The existing MDM maintenance tick drives this per-configured-server schedule.
-- Claiming advances the cadence durably before transport: process loss cannot
-- replay an admitted run. Cursor recovery remains in the ADE sync service.
CREATE TABLE mdm_ade_scheduled_syncs (
 id uuid PRIMARY KEY,
 server_id text NOT NULL CHECK (length(server_id) BETWEEN 1 AND 255),
 started_at timestamptz NOT NULL,
 completed_at timestamptz,
 succeeded boolean,
 CHECK ((completed_at IS NULL AND succeeded IS NULL) OR (completed_at IS NOT NULL AND succeeded IS NOT NULL AND completed_at >= started_at))
);
CREATE TABLE mdm_ade_sync_schedule (
 server_id text PRIMARY KEY CHECK (length(server_id) BETWEEN 1 AND 255),
 next_due_at timestamptz NOT NULL,
 run_id uuid NOT NULL REFERENCES mdm_ade_scheduled_syncs(id)
);
REVOKE ALL ON mdm_ade_scheduled_syncs,mdm_ade_sync_schedule FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_ade_scheduled_syncs,mdm_ade_sync_schedule TO brewmdm_app;
GRANT UPDATE (completed_at,succeeded) ON mdm_ade_scheduled_syncs TO brewmdm_app;
GRANT UPDATE (next_due_at,run_id) ON mdm_ade_sync_schedule TO brewmdm_app;
INSERT INTO notification_event_catalogue(event_type,display_name)
VALUES ('mdm.ade.sync-failed','ADE device sync failed');
