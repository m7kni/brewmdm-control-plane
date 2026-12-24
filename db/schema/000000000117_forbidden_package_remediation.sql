-- The immutable operation audit establishes the actor. This view adds the
-- endpoint, package, and signed baseline term that justified an explicit
-- forbidden-package uninstall without creating a second operation path.
DO $migration$
BEGIN
EXECUTE $view$
CREATE VIEW forbidden_package_remediation_audit AS
SELECT audit.id AS audit_event_id,
       audit.occurred_at,
       audit.actor_user_id,
       target.endpoint_id,
       operation.id AS operation_id,
       operation.package_kind,
       operation.package_identity,
       baseline.revision AS policy_revision,
       'forbidden-package'::text AS policy_term
FROM audit_events AS audit
JOIN operations AS operation
  ON operation.id = audit.subject_id
JOIN operation_targets AS target
  ON target.operation_id = operation.id
JOIN policy_effective_bundles AS bundle
  ON bundle.device_id = target.endpoint_id
 AND bundle.effective_revision = target.policy_effective_revision
JOIN policy_baselines AS baseline
  ON baseline.revision = bundle.baseline_revision
WHERE audit.event_type = 'operation.created'
  AND operation.creator_kind = 'console-user'
  AND operation.command_kind = 'homebrew-uninstall'
  AND (convert_from(baseline.canonical_payload, 'UTF8')::jsonb -> 'forbiddenPackages')
      @> jsonb_build_array(jsonb_build_object('kind', operation.package_kind, 'identity', operation.package_identity))
$view$;
EXECUTE 'REVOKE ALL ON forbidden_package_remediation_audit FROM PUBLIC';
EXECUTE 'GRANT SELECT ON forbidden_package_remediation_audit TO brewmdm_app';
END
$migration$;
