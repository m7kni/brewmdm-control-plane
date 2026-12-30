package schema_test

import (
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestMaintenanceContracts(t *testing.T) {
	current := currentSchemaCached(t)
	for _, mode := range []string{"fresh", "upgrade"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			h := startEmptyParallel(t)
			// The normal harness separates database and schema ownership. Use a
			// dedicated empty database with the deployment owner's privileges.
			db := pgx.Identifier{h.AdminPool().Config().ConnConfig.Database}.Sanitize()
			mustExec(ctx, t, h.AdminPool(), `ALTER DATABASE `+db+` OWNER TO brewmdm_migration`)
			if mode == "upgrade" {
				_, index := auditSchemaAt(t, current, "330")
				fingerprinttest.Apply(ctx, t, h, auditSchemaAfter(t, current, index))
			}
			fingerprinttest.Apply(ctx, t, h, current)
			if names := queryAuditStrings(ctx, t, h, `SELECT p.oid::regprocedure::text FROM pg_proc p
 LEFT JOIN LATERAL unnest(p.proconfig) AS config(setting) ON setting LIKE 'search_path=%'
 WHERE p.pronamespace='public'::regnamespace AND (
   ((p.prosecdef OR setting IS NOT NULL) AND coalesce(setting,'') NOT IN (
      'search_path=pg_catalog, pg_temp','search_path=pg_catalog, public, pg_temp','search_path=public, pg_temp'))
   OR (p.prosecdef AND EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
      WHERE a.grantee=0 AND a.privilege_type='EXECUTE'))) ORDER BY 1`); len(names) != 0 {
				t.Errorf("unexpected function settings: %v", names)
			}
			if names := queryAuditStrings(ctx, t, h, `SELECT role_name FROM (VALUES ('brewmdm_app'),('brewmdm_delivery'),
 ('brewmdm_mdm_assets'),('brewmdm_receipt_maintenance')) AS roles(role_name)
 WHERE has_database_privilege(role_name,current_database(),'TEMPORARY')
 OR has_function_privilege(role_name,'public.sweep_vetted_command_runs(timestamptz,bigint)','EXECUTE') <> (role_name='brewmdm_app')
 OR has_function_privilege(role_name,'public.record_cohort_movement_batch()','EXECUTE')`); len(names) != 0 {
				t.Errorf("unexpected maintenance privileges: %v", names)
			}
		})
	}
}
