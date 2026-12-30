package schema_test

import (
	"testing"

	"github.com/google/uuid"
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

			app := h.ApplicationPool()
			mustExec(ctx, t, app, `WITH events AS (
 INSERT INTO audit_events(event_type,occurred_at) SELECT 'foundation.started',now()-age
 FROM (VALUES (interval '366 days'),(interval '367 days'),(interval '364 days')) AS times(age)
 RETURNING id,occurred_at)
 INSERT INTO outbox_events(topic,payload,created_at,available_at,delivered_at)
 SELECT 'audit.event-recorded',jsonb_build_object('auditEventId',id),occurred_at,occurred_at,
 CASE WHEN occurred_at > now()-interval '367 days' THEN now() END FROM events`)
			if got := chainText(ctx, t, app, `SELECT prune_delivered_audit_events('infinity',10)::text`); got != "1" {
				t.Errorf("pruned %s events, want one", got)
			}
			if got := chainText(ctx, t, app, `SELECT count(*)::text FROM audit_events e JOIN outbox_events o
 ON o.payload->>'auditEventId'=e.id::text WHERE e.event_type='foundation.started'
 AND (o.delivered_at IS NULL OR e.occurred_at > now()-interval '365 days')`); got != "2" {
				t.Errorf("retained %s matching events and deliveries, want two", got)
			}
			actor := uuid.New()
			seedMigrationOwner(t, h, actor)
			mustExec(ctx, t, app, `INSERT INTO audit_export_artifacts(id,requested_by_user_id,format,applied_scope,
 maximum_rows,row_count,truncated,evidence_digest,content,created_at,expires_at)
 SELECT gen_random_uuid(),$1,'json','{}',1,0,false,sha256('example'),'example',now()-interval '2 days',expiry
 FROM (VALUES(now()-interval '1 day'),(now()+interval '1 day')) AS rows(expiry)`, actor)
			if got := chainText(ctx, t, app, `SELECT clear_expired_audit_exports(10)::text`); got != "1" {
				t.Errorf("cleared %s exports, want one", got)
			}
			if got := chainText(ctx, t, app, `SELECT count(*)::text FROM audit_export_artifacts
 WHERE (content IS NULL AND cleared_at >= expires_at) OR (content='example' AND expires_at > now())`); got != "2" {
				t.Errorf("retained %s expected export records, want two", got)
			}
		})
	}
}
