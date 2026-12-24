-- #2944: scripts around a catalogue package. An item approves one exact revision
-- of each script it names. Existing items name none, so nothing is filled in.
ALTER TABLE public.mdm_package_catalogue_items
    ADD COLUMN preinstall_script_revision bigint,
    ADD COLUMN postinstall_script_revision bigint,
    ADD COLUMN uninstall_script_revision bigint,
    ADD CONSTRAINT catalogue_item_preinstall_script_fkey FOREIGN KEY (preinstall_script_id, preinstall_script_revision)
        REFERENCES public.managed_script_revisions (script_id, revision),
    ADD CONSTRAINT catalogue_item_postinstall_script_fkey FOREIGN KEY (postinstall_script_id, postinstall_script_revision)
        REFERENCES public.managed_script_revisions (script_id, revision),
    ADD CONSTRAINT catalogue_item_uninstall_script_fkey FOREIGN KEY (uninstall_script_id, uninstall_script_revision)
        REFERENCES public.managed_script_revisions (script_id, revision),
    ADD CONSTRAINT catalogue_item_scripts_approved CHECK (
        (preinstall_script_id IS NULL) = (preinstall_script_revision IS NULL)
        AND (postinstall_script_id IS NULL) = (postinstall_script_revision IS NULL)
        AND (uninstall_script_id IS NULL) = (uninstall_script_revision IS NULL)),
    ADD CONSTRAINT catalogue_item_scripts_route CHECK (
        delivery_route = 'command' OR num_nonnulls(preinstall_script_id, postinstall_script_id, uninstall_script_id) = 0);
GRANT UPDATE (preinstall_script_revision, postinstall_script_revision, uninstall_script_revision) ON public.mdm_package_catalogue_items TO brewmdm_app;

-- The scripts fact names the approved revision beside each script.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_package_catalogue_scripts_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_scripts_check CHECK (
    event_type <> 'mdm.package-catalogue.scripts-changed' OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data ?& ARRAY['schemaVersion','itemId','preinstallScriptId','preinstallScriptRevision','postinstallScriptId','postinstallScriptRevision','uninstallScriptId','uninstallScriptRevision']
        AND data - ARRAY['schemaVersion','itemId','preinstallScriptId','preinstallScriptRevision','postinstallScriptId','postinstallScriptRevision','uninstallScriptId','uninstallScriptRevision','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
        AND data->>'itemId' = subject_id::text
        AND (data->'preinstallScriptId' = 'null'::jsonb OR (data->>'preinstallScriptId') = ((data->>'preinstallScriptId')::uuid)::text)
        AND (data->'postinstallScriptId' = 'null'::jsonb OR (data->>'postinstallScriptId') = ((data->>'postinstallScriptId')::uuid)::text)
        AND (data->'uninstallScriptId' = 'null'::jsonb OR (data->>'uninstallScriptId') = ((data->>'uninstallScriptId')::uuid)::text)
        AND (data->'preinstallScriptId' = 'null'::jsonb) = (data->'preinstallScriptRevision' = 'null'::jsonb)
        AND (data->'postinstallScriptId' = 'null'::jsonb) = (data->'postinstallScriptRevision' = 'null'::jsonb)
        AND (data->'uninstallScriptId' = 'null'::jsonb) = (data->'uninstallScriptRevision' = 'null'::jsonb)
        AND (data->'preinstallScriptRevision' = 'null'::jsonb OR (jsonb_typeof(data->'preinstallScriptRevision') = 'number' AND data->>'preinstallScriptRevision' ~ '^[1-9][0-9]{0,15}$'))
        AND (data->'postinstallScriptRevision' = 'null'::jsonb OR (jsonb_typeof(data->'postinstallScriptRevision') = 'number' AND data->>'postinstallScriptRevision' ~ '^[1-9][0-9]{0,15}$'))
        AND (data->'uninstallScriptRevision' = 'null'::jsonb OR (jsonb_typeof(data->'uninstallScriptRevision') = 'number' AND data->>'uninstallScriptRevision' ~ '^[1-9][0-9]{0,15}$'))
        AND CASE WHEN data ? 'sessionId' THEN
                (data->>'sessionId') = ((data->>'sessionId')::uuid)::text
                AND (data->>'sessionId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND NOT (data ?| ARRAY['agentCredentialId','agentUseId'])
            ELSE
                (data->>'agentCredentialId') = ((data->>'agentCredentialId')::uuid)::text
                AND (data->>'agentCredentialId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (data->>'agentUseId') = ((data->>'agentUseId')::uuid)::text
                AND (data->>'agentUseId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            END
    ) IS TRUE
) NOT VALID;

-- A retry names the failed delivery or the failed script step, never both.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_package_catalogue_delivery_retry_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_delivery_retry_check CHECK (
    CASE WHEN event_type <> 'mdm.package-catalogue.delivery-retried' THEN true ELSE (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'itemId' = subject_id::text
        AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
        AND COALESCE(data->>'sessionId', data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (data ? 'deliveryId') <> (data ? 'scriptStepId')
        AND COALESCE(data->>'deliveryId', data->>'scriptStepId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (data->>'enrolmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (NOT (data ? 'assignmentId') OR (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
        AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','revisionId','deliveryId','scriptStepId','enrolmentId','assignmentId'] = '{}'::jsonb
    ) IS TRUE END
) NOT VALID;

-- The catalogue asks a Mac to run a script with an ordinary run request. No person
-- asked for that run, so it names nobody.
ALTER TABLE public.managed_script_run_requests
    DROP CONSTRAINT managed_script_run_requests_origin_check,
    ADD CONSTRAINT managed_script_run_requests_origin_check CHECK (origin IN ('run-now', 'retry', 'catalogue'));

-- #2944: a person's ask to install or uninstall one catalogue item on one Mac, when
-- scripts run around it. An assignment keeps its own steps. This row holds an ask that
-- has no assignment: a one-off install, a self-service install or an uninstall. An
-- install's package is sent under the ask's own id, so the id names the delivery
-- before it exists.
CREATE TABLE public.mdm_package_catalogue_mac_requests (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    kind text NOT NULL CHECK (kind IN ('install', 'uninstall')),
    item_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments (id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    device_id uuid NOT NULL REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    self_service_request_id uuid UNIQUE REFERENCES public.mdm_self_service_requests (id) ON DELETE CASCADE,
    runs_postinstall boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    checked_at timestamptz NOT NULL CHECK (isfinite(checked_at)),
    closed_at timestamptz CHECK (isfinite(closed_at)),
    closed_reason text CHECK (closed_reason IN ('done', 'script-failed', 'not-installed', 'still-installed', 'changed', 'expired')),
    FOREIGN KEY (item_id, revision_id) REFERENCES public.mdm_package_catalogue_revisions (item_id, id),
    CHECK ((closed_at IS NULL) = (closed_reason IS NULL)),
    CHECK (kind = 'install' OR (self_service_request_id IS NULL AND NOT runs_postinstall))
);
CREATE UNIQUE INDEX mdm_package_catalogue_mac_requests_open_idx ON public.mdm_package_catalogue_mac_requests (item_id, enrolment_id) WHERE closed_at IS NULL;
CREATE INDEX mdm_package_catalogue_mac_requests_due_idx ON public.mdm_package_catalogue_mac_requests (checked_at, id) WHERE closed_at IS NULL;
CREATE INDEX mdm_package_catalogue_mac_requests_latest_idx ON public.mdm_package_catalogue_mac_requests (item_id, created_at DESC, id);
REVOKE ALL ON public.mdm_package_catalogue_mac_requests FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_package_catalogue_mac_requests TO brewmdm_app;
GRANT UPDATE (runs_postinstall, checked_at, closed_at, closed_reason) ON public.mdm_package_catalogue_mac_requests TO brewmdm_app;

-- One run of an item's script on one Mac. A pre-install step has no delivery until
-- its package is queued, and lets exactly one package through. A post-install step
-- names the delivery that installed the package. A step belongs to an assignment, or to
-- the request that it names, and only a request uninstalls. closed_reason is how it
-- ended, and the script's output stays with the run itself.
CREATE TABLE public.mdm_package_catalogue_script_steps (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    item_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments (id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    device_id uuid NOT NULL REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    stage text NOT NULL CHECK (stage IN ('pre-install', 'post-install', 'uninstall')),
    script_id uuid NOT NULL,
    script_revision bigint NOT NULL,
    request_id uuid NOT NULL UNIQUE REFERENCES public.managed_script_run_requests (id) ON DELETE CASCADE,
    delivery_id uuid REFERENCES public.mdm_enterprise_application_deliveries (id) ON DELETE CASCADE,
    mac_request_id uuid REFERENCES public.mdm_package_catalogue_mac_requests (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    closed_at timestamptz CHECK (isfinite(closed_at)),
    closed_reason text CHECK (closed_reason IN ('passed', 'failed', 'timed-out', 'signalled', 'interrupted', 'interpreter-unavailable',
        'start-failed', 'no-result', 'not-issued', 'superseded')),
    exit_code smallint,
    retry_reset boolean NOT NULL DEFAULT false,
    FOREIGN KEY (item_id, revision_id) REFERENCES public.mdm_package_catalogue_revisions (item_id, id),
    FOREIGN KEY (script_id, script_revision) REFERENCES public.managed_script_revisions (script_id, revision),
    CHECK ((closed_at IS NULL) = (closed_reason IS NULL)),
    CHECK (exit_code IS NULL OR (closed_reason IS NOT NULL AND closed_reason IN ('passed', 'failed') AND (exit_code = 0) = (closed_reason = 'passed'))),
    CHECK (CASE stage WHEN 'post-install' THEN delivery_id IS NOT NULL
        ELSE delivery_id IS NULL OR (closed_reason IS NOT NULL AND closed_reason = 'passed') END),
    CONSTRAINT mdm_package_catalogue_script_steps_uninstall_check CHECK (
        stage <> 'uninstall' OR (mac_request_id IS NOT NULL AND delivery_id IS NULL))
);
CREATE UNIQUE INDEX mdm_package_catalogue_script_steps_open_idx ON public.mdm_package_catalogue_script_steps (item_id, enrolment_id) WHERE closed_at IS NULL;
CREATE INDEX mdm_package_catalogue_script_steps_latest_idx ON public.mdm_package_catalogue_script_steps (item_id, enrolment_id, created_at DESC, id);
CREATE INDEX mdm_package_catalogue_script_steps_device_idx ON public.mdm_package_catalogue_script_steps (device_id) WHERE closed_at IS NULL;
CREATE INDEX mdm_package_catalogue_script_steps_delivery_idx ON public.mdm_package_catalogue_script_steps (delivery_id) WHERE delivery_id IS NOT NULL;
CREATE INDEX mdm_package_catalogue_script_steps_mac_request_idx ON public.mdm_package_catalogue_script_steps (mac_request_id) WHERE mac_request_id IS NOT NULL;
REVOKE ALL ON public.mdm_package_catalogue_script_steps FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_package_catalogue_script_steps TO brewmdm_app;
GRANT UPDATE (delivery_id, closed_at, closed_reason, exit_code, retry_reset) ON public.mdm_package_catalogue_script_steps TO brewmdm_app;

-- Whether the item had a post-install script when this package was queued. A script
-- attached later never runs on a Mac that already has the package.
ALTER TABLE public.mdm_package_catalogue_delivery_attempts
    ADD COLUMN runs_postinstall boolean NOT NULL DEFAULT false;

-- A run that a person asked for on one Mac for one catalogue item names both.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_managed_script_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_managed_script_check CHECK (
    event_type NOT IN ('managed-script.revision-created', 'managed-script.assignment-changed', 'managed-script.run-requested') OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'scriptId' = subject_id::text
        AND data - ARRAY['schemaVersion', 'scriptId', 'revision', 'frequency', 'groupCount', 'deviceCount', 'itemId', 'enrolmentId', 'sessionId', 'agentCredentialId', 'agentUseId'] = '{}'::jsonb
        AND (data ? 'itemId') = (data ? 'enrolmentId')
        AND (NOT (data ? 'itemId') OR (event_type = 'managed-script.run-requested'
            AND (data->>'itemId') = ((data->>'itemId')::uuid)::text
            AND (data->>'enrolmentId') = ((data->>'enrolmentId')::uuid)::text))
        AND CASE WHEN data ? 'sessionId' THEN
                (data->>'sessionId') = ((data->>'sessionId')::uuid)::text
                AND NOT (data ?| ARRAY['agentCredentialId', 'agentUseId'])
            ELSE
                (data->>'agentCredentialId') = ((data->>'agentCredentialId')::uuid)::text
                AND (data->>'agentUseId') = ((data->>'agentUseId')::uuid)::text
            END
    ) IS TRUE
) NOT VALID;
