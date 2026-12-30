-- brewmdm-migration: 332
-- from-digest: 20a9c027aa16cc940e88fcddaf9ea6f234ae741481190ed7663755f6662b0bb5
-- to-digest: 92ff4b1b77c8c55527de9c2fbb9edcdd5d5b1552480f957a38ad8d7a0a2e785b
CREATE TABLE public.mdm_enrolment_rebind_requests (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments(id) ON DELETE RESTRICT
        CHECK (enrolment_id <> '00000000-0000-0000-0000-000000000000'),
    device_channel_id varchar(255) NOT NULL REFERENCES public.mdm_devices(device_channel_id) ON DELETE RESTRICT,
    authentication_generation uuid CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'),
    retirement_id uuid REFERENCES public.mdm_enrolment_retirement_receipts(id) ON DELETE RESTRICT
        CHECK (retirement_id <> '00000000-0000-0000-0000-000000000000'),
    certificate_sha256 bytea NOT NULL REFERENCES public.mdm_scep_identities(certificate_sha256) ON DELETE RESTRICT
        CHECK (octet_length(certificate_sha256) = 32),
    refused_at timestamptz NOT NULL CHECK (isfinite(refused_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > refused_at),
    approved_by uuid REFERENCES public.users(id) ON DELETE RESTRICT
        CHECK (approved_by <> '00000000-0000-0000-0000-000000000000'),
    approved_at timestamptz CHECK (isfinite(approved_at) AND refused_at <= approved_at AND approved_at < expires_at),
    consumed_at timestamptz,
    CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
    CHECK (consumed_at IS NULL OR (approved_at IS NOT NULL AND isfinite(consumed_at)
        AND approved_at <= consumed_at AND consumed_at < expires_at)),
    -- Membership survives reinstatement, unlike the current channel tombstone.
    FOREIGN KEY (retirement_id, enrolment_id)
        REFERENCES public.mdm_retirement_enrolments(retirement_id, enrolment_id) ON DELETE RESTRICT,
    CONSTRAINT mdm_enrolment_rebind_requests_epoch_key UNIQUE NULLS NOT DISTINCT
        (enrolment_id, authentication_generation, retirement_id, certificate_sha256)
);
CREATE INDEX mdm_enrolment_rebind_requests_channel_idx
    ON public.mdm_enrolment_rebind_requests (device_channel_id, refused_at DESC, id DESC);
REVOKE ALL ON public.mdm_enrolment_rebind_requests FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (approved_by, approved_at, consumed_at)
    ON public.mdm_enrolment_rebind_requests TO brewmdm_app;

INSERT INTO public.audit_event_types(event_type) VALUES
    ('mdm.enrolment.rebind-approved'), ('mdm.enrolment.rebind-consumed');

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_channel_rebind_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_channel_rebind_check CHECK (
    event_type NOT IN ('mdm.enrolment.rebind-refused', 'mdm.enrolment.channel-released',
                       'mdm.enrolment.rebind-approved', 'mdm.enrolment.rebind-consumed') OR (
        actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND (NOT data ? 'requestId' OR (
            jsonb_typeof(data -> 'requestId') = 'string'
            AND data ->> 'requestId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data ->> 'requestId' <> '00000000-0000-0000-0000-000000000000'
        ))
        AND (
            (
                event_type = 'mdm.enrolment.rebind-refused'
                AND actor_user_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'reason', 'certificateSha256', 'subjectKind']
                AND data - ARRAY['schemaVersion', 'reason', 'certificateSha256', 'subjectKind', 'requestId'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'certificateSha256') = 'string'
                AND data ->> 'certificateSha256' ~ '^[0-9a-f]{64}$'
                AND CASE WHEN data ? 'requestId' THEN
                    data -> 'reason' = '"approval-required"'::jsonb AND data -> 'subjectKind' = '"enrolment"'::jsonb
                ELSE
                    data -> 'reason' = '"foreign-lineage-held-channel"'::jsonb
                    AND data -> 'subjectKind' IN ('"enrolment"'::jsonb, '"device-channel"'::jsonb)
                END
            ) OR (
                data ?& ARRAY['schemaVersion', 'requestId']
                AND data - ARRAY['schemaVersion', 'requestId'] = '{}'::jsonb
                AND ((event_type = 'mdm.enrolment.rebind-approved' AND actor_user_id IS NOT NULL
                      AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid)
                  OR (event_type = 'mdm.enrolment.rebind-consumed' AND actor_user_id IS NULL))
            ) OR (
                event_type = 'mdm.enrolment.channel-released'
                AND actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data ?& ARRAY['schemaVersion', 'targetEnrolmentId', 'enrolmentCount', 'releasedAt']
                AND data - ARRAY['schemaVersion', 'targetEnrolmentId', 'enrolmentCount', 'releasedAt'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'targetEnrolmentId') = 'string'
                AND data ->> 'targetEnrolmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data ->> 'targetEnrolmentId' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data -> 'enrolmentCount') = 'number'
                AND data ->> 'enrolmentCount' ~ '^[1-9][0-9]{0,3}$'
                AND jsonb_typeof(data -> 'releasedAt') = 'string'
                AND data ->> 'releasedAt' ~ 'Z$'
            )
        )
    ) IS TRUE
) NOT VALID;
ALTER TABLE public.audit_events VALIDATE CONSTRAINT audit_events_mdm_channel_rebind_check;
