-- brewmdm-migration: 248
-- from-digest: 847a5ecda23d3bf91afd667196eabc9f188765d4444533bb9b4ec2eed0186415
-- to-digest: 85714d7ee14567f4394aafa15169255108c66f77bd8218c8d7a6581495fe7a5c
-- Catalogue update policy (#1608), macOS app advisory assessment (#2919),
-- inventory-derived compliance checks (#2924) and restricted-apps checks (#2933).
-- Plain DDL, shared by the fresh schema and migration 248. No backfill: existing
-- assignments stay required with no timing gates, existing policy revisions carry
-- neither a custom check nor restricted bundle identifiers.

-- #1608
-- Existing standing assignments keep required intent with no timing gates.
ALTER TABLE mdm_package_catalogue_assignments
    ADD COLUMN mode text NOT NULL DEFAULT 'required' CHECK (mode IN ('required', 'update-only')),
    ADD COLUMN release_delay_days integer NOT NULL DEFAULT 0 CHECK (release_delay_days >= 0),
    ADD COLUMN deadline_days integer NOT NULL DEFAULT 0 CHECK (deadline_days >= 0);

-- A deadline follows the outstanding update, not each approved release.
CREATE TABLE mdm_package_catalogue_update_deadlines (
    item_id uuid NOT NULL REFERENCES mdm_package_catalogue_items(id),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    assignment_id uuid NOT NULL REFERENCES mdm_package_catalogue_assignments(id) ON DELETE CASCADE,
    started_at timestamptz NOT NULL CHECK (isfinite(started_at)),
    due_at timestamptz NOT NULL CHECK (isfinite(due_at) AND due_at > started_at),
    PRIMARY KEY (item_id, enrolment_id)
);
CREATE INDEX mdm_package_catalogue_update_deadlines_enrolment_idx ON mdm_package_catalogue_update_deadlines(enrolment_id);
CREATE INDEX mdm_package_catalogue_update_deadlines_assignment_idx ON mdm_package_catalogue_update_deadlines(assignment_id);
REVOKE ALL ON mdm_package_catalogue_update_deadlines FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_package_catalogue_update_deadlines TO brewmdm_app;
GRANT UPDATE (authentication_generation, assignment_id, started_at, due_at) ON mdm_package_catalogue_update_deadlines TO brewmdm_app;

-- Both the automatic sweep and an operator reconciling a timed or update-only
-- assignment must cite current native inventory. Operator attribution is unchanged.
ALTER TABLE mdm_package_catalogue_delivery_attempts
    DROP CONSTRAINT mdm_catalogue_attempt_inventory_citation_check,
    ADD CONSTRAINT mdm_catalogue_attempt_inventory_citation_check CHECK (NOT queued_by_scheduler OR inventory_queue_id IS NOT NULL) NOT VALID,
    ADD COLUMN queued_after_update_deadline boolean NOT NULL DEFAULT false,
    ADD COLUMN update_only boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT mdm_catalogue_attempt_update_only_check CHECK (NOT update_only OR inventory_queue_id IS NOT NULL),
    ADD CONSTRAINT mdm_catalogue_attempt_update_deadline_check CHECK (
        NOT queued_after_update_deadline OR (reason IN ('update','retry') AND inventory_queue_id IS NOT NULL)
    );

-- #2919
-- Keep source-specific foreign keys for Homebrew
-- and MDM instead of pretending that an MDM-only enrolment has an agent.
ALTER TABLE advisory_package_assessments
    DROP CONSTRAINT advisory_package_assessments_kind_check,
    DROP CONSTRAINT advisory_package_assessments_installed_version_check,
    DROP CONSTRAINT advisory_package_assessments_device_id_observation_id_fkey,
    ADD COLUMN homebrew_device_id uuid GENERATED ALWAYS AS (CASE WHEN kind IN ('formula','cask') THEN device_id END) STORED,
    ADD COLUMN mdm_enrolment_id uuid GENERATED ALWAYS AS (CASE WHEN kind = 'mdm-app' THEN device_id END) STORED,
    ADD CONSTRAINT advisory_package_assessments_kind_check CHECK (kind IN ('formula','cask','mdm-app')),
    ADD CONSTRAINT advisory_package_assessments_installed_version_check CHECK (installed_version <> '' OR (kind = 'mdm-app' AND assessment_state = 'unmapped')),
    ADD CONSTRAINT advisory_package_assessments_homebrew_observation_fk FOREIGN KEY (homebrew_device_id, observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id) ON DELETE CASCADE,
    ADD CONSTRAINT advisory_package_assessments_mdm_enrolment_fk FOREIGN KEY (mdm_enrolment_id)
        REFERENCES mdm_enrolments (id) ON DELETE CASCADE;

CREATE INDEX advisory_assessment_homebrew_observation_idx ON advisory_package_assessments (homebrew_device_id, observation_id) WHERE homebrew_device_id IS NOT NULL;
CREATE INDEX advisory_assessment_mdm_enrolment_idx ON advisory_package_assessments (mdm_enrolment_id) WHERE mdm_enrolment_id IS NOT NULL;

ALTER TABLE advisory_finding_transitions
    DROP CONSTRAINT advisory_finding_transitions_kind_check,
    DROP CONSTRAINT advisory_finding_transitions_device_id_fkey,
    ADD COLUMN homebrew_device_id uuid GENERATED ALWAYS AS (CASE WHEN kind IN ('formula','cask') THEN device_id END) STORED,
    ADD COLUMN mdm_enrolment_id uuid GENERATED ALWAYS AS (CASE WHEN kind = 'mdm-app' THEN device_id END) STORED,
    ADD CONSTRAINT advisory_finding_transitions_kind_check CHECK (kind IN ('formula','cask','mdm-app')),
    ADD CONSTRAINT advisory_finding_transitions_homebrew_device_fk FOREIGN KEY (homebrew_device_id) REFERENCES managed_endpoints (id),
    ADD CONSTRAINT advisory_finding_transitions_mdm_enrolment_fk FOREIGN KEY (mdm_enrolment_id) REFERENCES mdm_enrolments (id) ON DELETE CASCADE;

CREATE INDEX advisory_transition_homebrew_device_idx ON advisory_finding_transitions (homebrew_device_id) WHERE homebrew_device_id IS NOT NULL;
CREATE INDEX advisory_transition_mdm_enrolment_idx ON advisory_finding_transitions (mdm_enrolment_id) WHERE mdm_enrolment_id IS NOT NULL;

-- Inventory replaces all facts of one request type in the same transaction.
-- The macOS projection has one fact per field. Mobile has one closed list.
CREATE VIEW advisory_current_mdm_apps WITH (security_invoker = true) AS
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
        bool_or((path LIKE '%/AdHocCodeSigned' AND value <> 'false'::jsonb)
             OR (path LIKE '%/IsValidated' AND value <> 'true'::jsonb)
             OR (path LIKE '%/AppStoreVendable' AND value <> 'false'::jsonb)
             OR (path LIKE '%/DistributorIdentifier' AND value = '"com.apple.AppStore"'::jsonb)) AS ambiguous
    FROM inventory
    WHERE platform='macos' AND path ~ '^InstalledApplicationList/InstalledApplicationList/[0-9]+/(Identifier|ShortVersion|Installing|AdHocCodeSigned|IsValidated|AppStoreVendable|DistributorIdentifier)$'
    GROUP BY enrolment_id,command_id,platform,split_part(path,'/',3)
    UNION ALL
    SELECT i.enrolment_id,i.command_id,i.platform,i.observed_at,app->>'Identifier',app->>'ShortVersion',
        COALESCE(app->'Installing' <> 'false'::jsonb,false),true
    FROM inventory i
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN i.value->'schemaVersion'='1'::jsonb AND i.value->>'state'='reported' AND jsonb_typeof(i.value->'items')='array'
        THEN i.value->'items' ELSE '[]'::jsonb END) AS app
    WHERE i.platform IN ('ios','ipados') AND i.path='InstalledApplicationList/InstalledApplicationList'
      AND jsonb_typeof(app->'Identifier')='string'
), classified AS (
    SELECT *,count(*) OVER (PARTITION BY enrolment_id,command_id,bundle)=1 AND NOT ambiguous AS unambiguous
    FROM raw_apps WHERE bundle<>''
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

REVOKE ALL ON advisory_current_mdm_apps FROM PUBLIC;
GRANT SELECT ON advisory_current_mdm_apps TO brewmdm_app;

-- #2924
-- Policy revisions are insert-only.
ALTER TABLE compliance_check_policy_revisions
    ADD COLUMN custom_check jsonb,
    ADD CONSTRAINT compliance_check_policy_custom_check_object CHECK (
        custom_check IS NULL OR (
            jsonb_typeof(custom_check) = 'object'
            AND (custom_check->>'id' = ANY (rule_ids)) IS TRUE
        )
    );

-- #2933
-- Keep the restricted bundle identifiers with the immutable policy revision.
ALTER TABLE compliance_check_policy_revisions
    ADD COLUMN restricted_bundle_ids text[] NOT NULL DEFAULT '{}'::text[],
    ADD CONSTRAINT compliance_check_policy_revisions_restricted_apps_check
        CHECK (('restricted-apps' = ANY(rule_ids)) = (cardinality(restricted_bundle_ids) > 0));
