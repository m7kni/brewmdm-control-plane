-- brewmdm-migration: 214
-- from-digest: 2b0e3b73e0df6c3c88b881b88c2a032e976c465ca2cd69a369cfe3d8a65821bc
-- to-digest: 1cb28b29a6487913f7eb20c1729f8c9d2d00205d6e99b63bf48edc08e888cde3

-- The catalogue scheduler records its own attempts, not the editor of an
-- assignment, and resumes its sweep without borrowing a person's session.
ALTER TABLE mdm_package_catalogue_delivery_attempts ALTER COLUMN queued_by_user_id DROP NOT NULL;
ALTER TABLE mdm_package_catalogue_delivery_attempts ADD COLUMN queued_by_scheduler boolean NOT NULL DEFAULT false;
ALTER TABLE mdm_package_catalogue_delivery_attempts DROP CONSTRAINT mdm_package_catalogue_delivery_attempts_check;
ALTER TABLE mdm_package_catalogue_delivery_attempts ADD CONSTRAINT mdm_package_catalogue_attempt_actor_check CHECK (
    CASE WHEN queued_by_scheduler THEN num_nonnulls(queued_by_user_id, queued_by_session_id, agent_use_id) = 0
         ELSE queued_by_user_id IS NOT NULL AND num_nonnulls(queued_by_session_id, agent_use_id) = 1
    END
);

-- The standing scheduler is a third, exclusive arm of the existing event.
-- Session and credential event payloads keep their existing shape.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_application_delivery_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_application_delivery_actor_check CHECK (
    CASE
        WHEN event_type <> 'mdm.application.delivery-requested' THEN true
        WHEN jsonb_typeof(data) = 'object' THEN (
            actor_device_id IS NULL
            AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data ?& ARRAY['schemaVersion','deliveryId','purpose','route','bundleIdentifier','expectedVersion','packageSha256']
            AND data - ARRAY['schemaVersion','deliveryId','purpose','route','bundleIdentifier','expectedVersion','packageSha256','commandUuid','sessionId','agentCredentialId','actorKind'] = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'deliveryId') = 'string'
            AND (data->>'deliveryId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'deliveryId' <> '00000000-0000-0000-0000-000000000000'
            AND data->'purpose' IN ('"application"'::jsonb,'"agent"'::jsonb)
            AND jsonb_typeof(data->'bundleIdentifier') = 'string'
            AND octet_length(data->>'bundleIdentifier') BETWEEN 1 AND 255
            AND jsonb_typeof(data->'expectedVersion') = 'string'
            AND octet_length(data->>'expectedVersion') BETWEEN 1 AND 255
            AND jsonb_typeof(data->'packageSha256') = 'string'
            AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
            AND data->>'packageSha256' <> repeat('0', 64)
            AND CASE data->'route'
                WHEN '"command"'::jsonb THEN
                    jsonb_typeof(data->'commandUuid') = 'string'
                    AND (data->>'commandUuid') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'commandUuid' <> '00000000-0000-0000-0000-000000000000'
                WHEN '"declaration"'::jsonb THEN data->'purpose' = '"agent"'::jsonb AND NOT (data ? 'commandUuid')
                ELSE false
            END
            AND CASE
                WHEN data ? 'actorKind' THEN
                    data->'actorKind' = '"catalogue-scheduler"'::jsonb
                    AND actor_user_id IS NULL
                    AND NOT (data ?| ARRAY['sessionId','agentCredentialId'])
                    AND data->'purpose' = '"application"'::jsonb AND data->'route' = '"command"'::jsonb
                WHEN data ? 'sessionId' THEN
                    actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND NOT (data ? 'agentCredentialId')
                    AND jsonb_typeof(data->'sessionId') = 'string'
                    AND (data->>'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'sessionId' <> '00000000-0000-0000-0000-000000000000'
                ELSE
                    actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND jsonb_typeof(data->'agentCredentialId') = 'string'
                    AND (data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'
            END
        ) IS TRUE
        ELSE false
    END
) NOT VALID;

-- One checkpoint for a finite sweep round. The bounds and last visited pair
-- are ordered keys, not a claim of authority or references to live rows.
-- A disappearance or an insertion behind the cursor cannot reset progress.
CREATE TABLE mdm_package_catalogue_sweep_checkpoint (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    round_id uuid CHECK (round_id <> '00000000-0000-0000-0000-000000000000'),
    upper_item_id uuid CHECK (upper_item_id <> '00000000-0000-0000-0000-000000000000'),
    upper_enrolment_id uuid CHECK (upper_enrolment_id <> '00000000-0000-0000-0000-000000000000'),
    last_item_id uuid CHECK (last_item_id <> '00000000-0000-0000-0000-000000000000'),
    last_enrolment_id uuid CHECK (last_enrolment_id <> '00000000-0000-0000-0000-000000000000'),
    CHECK (num_nonnulls(round_id, upper_item_id, upper_enrolment_id) IN (0, 3)),
    CHECK (num_nonnulls(last_item_id, last_enrolment_id) IN (0, 2)),
    CHECK (last_item_id IS NULL OR (round_id IS NOT NULL AND last_item_id <= upper_item_id AND last_enrolment_id <= upper_enrolment_id))
);
INSERT INTO mdm_package_catalogue_sweep_checkpoint DEFAULT VALUES;
REVOKE ALL ON mdm_package_catalogue_sweep_checkpoint FROM PUBLIC;
GRANT SELECT ON mdm_package_catalogue_sweep_checkpoint TO brewmdm_app;
GRANT UPDATE (round_id, upper_item_id, upper_enrolment_id, last_item_id, last_enrolment_id)
    ON mdm_package_catalogue_sweep_checkpoint TO brewmdm_app;
-- Provisional body only. Append after the catalogue scheduler's actor column.
-- No backfill: queue state and command history alone cannot establish that a
-- response was authenticated and accepted on the first in-flight transition.
CREATE TABLE mdm_catalogue_inventory_receipts (
    queue_id uuid PRIMARY KEY REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    enrolment_id uuid NOT NULL,
    command_id uuid NOT NULL,
    device_channel_id varchar(255) NOT NULL,
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'),
    received_at timestamptz NOT NULL,
    -- NULL records an accepted but insufficient answer, so it cannot make an
    -- earlier list authoritative again. Store only the bounded, redacted body.
    raw_payload bytea
);
CREATE INDEX mdm_catalogue_inventory_receipts_current_idx ON mdm_catalogue_inventory_receipts
    (enrolment_id, authentication_generation, received_at DESC, queue_id DESC);
REVOKE ALL ON mdm_catalogue_inventory_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_catalogue_inventory_receipts TO brewmdm_app;

-- This historical citation does not pin native queue retention. Losing its
-- receipt makes the final delivery check fail closed, never backfill proof.
ALTER TABLE mdm_package_catalogue_delivery_attempts ADD COLUMN inventory_queue_id uuid;
ALTER TABLE mdm_package_catalogue_delivery_attempts ADD CONSTRAINT mdm_catalogue_attempt_inventory_citation_check
    CHECK (queued_by_scheduler = (inventory_queue_id IS NOT NULL)) NOT VALID;
