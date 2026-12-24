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
