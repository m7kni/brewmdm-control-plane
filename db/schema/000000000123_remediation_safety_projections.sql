-- Automatic and operator-created formula upgrades share the ordinary
-- operation boundary, but must remain distinguishable to reports and audits.
-- The automatic side is determined only by the immutable attribution row; it
-- is not inferred from an actor, setting, or mutable configuration value.
DO $migration$
BEGIN
EXECUTE $view$
CREATE VIEW remediation_operation_projections AS
SELECT operation.id AS operation_id,
       CASE WHEN automatic.operation_id IS NULL THEN 'operator' ELSE 'automatic' END AS origin,
       operation.creator_user_id,
       operation.package_identity,
       automatic.ring,
       automatic.advisory_id,
       automatic.finding_id,
       target.endpoint_id,
       target.state AS target_state,
       target.terminal_at,
       target.terminal_disposition
FROM operations AS operation
LEFT JOIN remediation_automatic_actions AS automatic
  ON automatic.operation_id = operation.id
LEFT JOIN operation_targets AS target
  ON target.operation_id = operation.id
WHERE operation.command_kind = 'homebrew-upgrade'
  AND operation.package_kind = 'formula'
$view$;
EXECUTE 'REVOKE ALL ON remediation_operation_projections FROM PUBLIC';
EXECUTE 'GRANT SELECT ON remediation_operation_projections TO brewmdm_app';
END
$migration$;
