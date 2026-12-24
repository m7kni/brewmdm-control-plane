-- brewmdm-migration: 308
-- from-digest: fa0e10b50fd9b3cb036aa97d6ed2080b5c5f71ddd7988fea7a3aae93722c004d
-- to-digest: 650b8ff1b46291974f44e253f5ce650606e88392b751f8b1fdf08a41545c9d76
-- Locks are taken in the order of an agent request: the credential log first, then what it
-- changes, then audit_events.
-- An agent credential rotates a token with its issuing Owner's authority. A SCIM
-- credential never does.
ALTER TABLE public.api_token_audit_events
    DROP CONSTRAINT api_token_audit_events_operation_check,
    ADD CONSTRAINT api_token_audit_events_operation_check
    CHECK (operation IN ('mint', 'use', 'revoke') OR (operation = 'rotate' AND actor_kind IN ('browser-user', 'api-token')));

-- Whoever finishes an interrupted Apps and Books registration may replace its
-- token. The table already names exactly one browser session or credential use.
ALTER TABLE public.mdm_apps_books_registration_dispatches
    DROP CONSTRAINT mdm_apps_books_registration_recovered_candidate,
    ADD CONSTRAINT mdm_apps_books_registration_recovered_candidate
    CHECK (recovered_candidate_sha256 IS NULL
        OR (octet_length(recovered_candidate_sha256) = 32 AND candidate_generation > 0 AND operation = 'verify'));

-- An offer without approval names who made it: a person's browser session, or the
-- use of an agent credential, which has its issuing Owner's authority.
ALTER TABLE public.mdm_self_service_offers
    ADD COLUMN created_by_agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    DROP CONSTRAINT mdm_self_service_offers_unattended_check,
    ADD CONSTRAINT mdm_self_service_offers_unattended_check
    CHECK (approval = 'required' OR (version_policy = 'fixed' AND num_nonnulls(created_by_session_id, created_by_agent_use_id) = 1)),
    ADD CONSTRAINT mdm_self_service_offers_creator_check
    CHECK (num_nonnulls(created_by_session_id, created_by_agent_use_id) <= 1);

-- #1573: macOS can list a placeholder row beside an app during and after a package
-- install. It is not a second copy. A placeholder has no size or a size of 1, is not
-- installing, repeats one value as both versions and shares its identifier with a
-- row that has a real size: the rule of internal/mdm/applist. As in fragment 1668
-- apart from the rows it leaves out.
CREATE OR REPLACE VIEW public.advisory_current_mdm_apps WITH (security_invoker = true) AS
WITH inventory AS (
    SELECT f.enrolment_id,f.command_id,f.path,f.value,f.observed_at,
        CASE WHEN d.platform='ios' AND d.model_family='iPad' THEN 'ipados' ELSE d.platform END AS platform
    FROM mdm_inventory_facts f
    JOIN mdm_enrolments e ON e.id=f.enrolment_id AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
    JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform IN ('macos','ios')
    JOIN mdm_enrolment_queue q ON q.enrolment_id=f.enrolment_id AND q.command_id=f.command_id AND q.state='acknowledged'
    JOIN mdm_command_results r ON r.queue_id=q.id AND r.enrolment_id=q.enrolment_id AND r.command_id=q.command_id AND r.status='Acknowledged'
    JOIN mdm_commands c ON c.id=f.command_id AND c.request_type=f.request_type
    WHERE f.request_type='InstalledApplicationList'
), raw_apps AS (
    SELECT enrolment_id,command_id,platform,max(observed_at) AS observed_at,
        max(value#>>'{}') FILTER (WHERE path LIKE '%/Identifier' AND jsonb_typeof(value)='string') AS bundle,
        max(value#>>'{}') FILTER (WHERE path LIKE '%/ShortVersion' AND jsonb_typeof(value)='string') AS version,
        bool_or(path LIKE '%/Installing' AND value <> 'false'::jsonb) AS installing,
        COALESCE(max(value#>>'{}') FILTER (WHERE path LIKE '%/Version' AND jsonb_typeof(value)='string'),'') AS build,
        COALESCE(max((value#>>'{}')::numeric) FILTER (WHERE path LIKE '%/BundleSize' AND jsonb_typeof(value)='number'),0) AS size,
        bool_or((path LIKE '%/AdHocCodeSigned' AND value <> 'false'::jsonb)
             OR (path LIKE '%/IsValidated' AND value <> 'true'::jsonb)
             OR (path LIKE '%/AppStoreVendable' AND value <> 'false'::jsonb)
             OR (path LIKE '%/DistributorIdentifier' AND value = '"com.apple.AppStore"'::jsonb)) AS ambiguous
    FROM inventory
    WHERE platform='macos' AND path ~ '^InstalledApplicationList/InstalledApplicationList/[0-9]+/(Identifier|ShortVersion|Version|BundleSize|Installing|AdHocCodeSigned|IsValidated|AppStoreVendable|DistributorIdentifier)$'
    GROUP BY enrolment_id,command_id,platform,split_part(path,'/',3)
    UNION ALL
    SELECT i.enrolment_id,i.command_id,i.platform,i.observed_at,app->>'Identifier',app->>'ShortVersion',
        COALESCE(app->'Installing' <> 'false'::jsonb,false),NULL,NULL,true
    FROM inventory i
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN i.value->'schemaVersion'='1'::jsonb AND i.value->>'state'='reported' AND jsonb_typeof(i.value->'items')='array'
        THEN i.value->'items' ELSE '[]'::jsonb END) AS app
    WHERE i.platform IN ('ios','ipados') AND i.path='InstalledApplicationList/InstalledApplicationList'
      AND jsonb_typeof(app->'Identifier')='string'
), sized AS (
    SELECT *,bool_or(size>1) OVER (PARTITION BY enrolment_id,command_id,bundle) AS beside_app
    FROM raw_apps WHERE bundle<>''
), classified AS (
    SELECT *,count(*) OVER (PARTITION BY enrolment_id,command_id,bundle)=1 AND NOT ambiguous AS unambiguous
    FROM sized
    WHERE (beside_app AND size<=1 AND NOT installing AND COALESCE(version,'')=build) IS NOT TRUE
), projected AS (
    SELECT enrolment_id,command_id,platform,max(observed_at) AS observed_at,bundle,COALESCE(version,'') AS version,
        bool_and(unambiguous) AS unambiguous
    FROM classified WHERE NOT installing
    GROUP BY enrolment_id,command_id,platform,bundle,COALESCE(version,'')
)
-- Keep variable-width binary index keys bounded. Long or reserved-prefix
-- text is still visible as unassessed through the current inventory join.
SELECT enrolment_id,command_id,platform,observed_at,bundle,version,
    CASE WHEN octet_length(bundle)>512 OR bundle LIKE 'sha256:%' THEN 'sha256:'||encode(sha256(convert_to(bundle,'UTF8')),'hex') ELSE bundle END AS bundle_key,
    CASE WHEN octet_length(version)>512 OR version LIKE 'sha256:%' THEN 'sha256:'||encode(sha256(convert_to(version,'UTF8')),'hex') ELSE version END AS version_key,
    unambiguous AND octet_length(version)<=512 AS unambiguous
FROM projected;

-- #4845: the team that signed the installed copy of the app, as the Mac read it with
-- its latest sample. Empty when the Mac named no team: an unsigned app, a signature
-- that it could not read, or an agent that does not send it.
ALTER TABLE public.mdm_app_reporting
    ADD COLUMN installed_team text
        CONSTRAINT mdm_app_reporting_installed_team_check CHECK (installed_team COLLATE "C" ~ '^[A-Z0-9]{10}$'),
    ADD CONSTRAINT mdm_app_reporting_installed_team_sample_check CHECK (installed_team IS NULL OR sampled_at IS NOT NULL);

-- A package request from an agent credential names the use that made or approved
-- it, so that a request which waits for a script can check the credential again
-- before anything goes to the Mac. credential-ended is a request that stopped there.
ALTER TABLE public.mdm_package_catalogue_mac_requests
    ADD COLUMN agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    DROP CONSTRAINT mdm_package_catalogue_mac_requests_closed_reason_check,
    ADD CONSTRAINT mdm_package_catalogue_mac_requests_closed_reason_check
    CHECK (closed_reason IN ('done', 'script-failed', 'not-installed', 'still-installed', 'changed', 'expired', 'credential-ended'));

-- A request that already waits for its script keeps the use that asked for it. An
-- install or uninstall is that use's own resource. An approval's use is the one with
-- the credential that the approval names. A person's request has none.
UPDATE public.mdm_package_catalogue_mac_requests AS request
   SET agent_use_id = made.use_id
  FROM (
      SELECT DISTINCT ON (open.id) open.id, use.id AS use_id
        FROM public.mdm_package_catalogue_mac_requests AS open
        JOIN public.api_agent_resource_effects AS effect ON effect.resource_id = COALESCE(open.self_service_request_id, open.id)
        JOIN public.api_token_audit_events AS use ON use.id = effect.use_event_id AND use.operation = 'use' AND use.actor_user_id IS NOT NULL
       WHERE open.closed_at IS NULL
         AND (open.self_service_request_id IS NULL OR EXISTS (
             SELECT FROM public.audit_events AS approval
              WHERE approval.event_type = 'mdm.self-service.approved' AND approval.subject_id = open.self_service_request_id
                AND approval.data->>'agentCredentialId' = use.actor_token_id::text))
       ORDER BY open.id, use.occurred_at, use.id
  ) AS made
 WHERE request.id = made.id;

-- Audit events for assigning an App Store app to a device group, or changing or
-- withdrawing that assignment. The unit that holds the licences is the subject.
-- before and after are the assignment's options. No event uses these names yet.
INSERT INTO public.audit_event_types (event_type) VALUES
    ('mdm.apps-books.assignment-set'),
    ('mdm.apps-books.assignment-withdrawn');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_apps_books_assignment_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.apps-books.assignment-set', 'mdm.apps-books.assignment-withdrawn') THEN true
        ELSE (
            actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion','unitId','adamId','pricingParam','groupId','assignmentId']
            AND data - ARRAY['schemaVersion','unitId','adamId','pricingParam','groupId','assignmentId',
                'sessionId','agentCredentialId','agentUseId','before','after'] = '{}'::jsonb
            AND data->>'unitId' = subject_id::text
            AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
            AND COALESCE(data->>'sessionId', data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            AND (NOT data ? 'agentUseId' OR (data ? 'agentCredentialId'
                AND (data->>'agentUseId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'))
            AND (data->>'groupId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            AND (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            AND jsonb_typeof(data->'adamId') = 'string' AND jsonb_typeof(data->'pricingParam') = 'string'
            AND CASE event_type
                WHEN 'mdm.apps-books.assignment-set' THEN
                    jsonb_typeof(data->'after') = 'object'
                    AND (NOT data ? 'before' OR jsonb_typeof(data->'before') = 'object')
                ELSE jsonb_typeof(data->'before') = 'object' AND NOT data ? 'after'
            END
        ) IS TRUE
    END
) NOT VALID;
