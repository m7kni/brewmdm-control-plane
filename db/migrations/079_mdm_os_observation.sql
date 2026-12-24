-- brewmdm-migration: 079
-- from-digest: 44375d35519335d6cbdf18fecf769c679e786d1c05030b985b8c3a359feb66fc
-- to-digest: 4b42715bfd7a60db1b9f805f2d0a5452346370c658d927444b41e7e2f5433b16
-- Absence means unknown, including every legacy scalar. Never backfill from
-- device activity, inventory, authentication time or unrelated status facts.
CREATE TABLE mdm_device_os_observations (
    device_channel_id text PRIMARY KEY REFERENCES mdm_devices(device_channel_id) ON DELETE CASCADE,
    os_version text NOT NULL CHECK (os_version <> ''),
    observed_at timestamptz NOT NULL,
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    source_kind text NOT NULL CHECK (source_kind IN ('authenticate','device_information','ddm_status')),
    source_id uuid NOT NULL CHECK (source_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CHECK (source_kind <> 'authenticate' OR source_id = authentication_generation)
);
-- Source IDs are copied provenance, deliberately not FKs to transient command,
-- report or session history. Only the stable device owns the witness lifetime.
REVOKE ALL ON mdm_device_os_observations FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON mdm_device_os_observations TO brewmdm_app;
