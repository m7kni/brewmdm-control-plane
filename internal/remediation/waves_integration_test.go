package remediation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

func TestSchedulerDatabaseWaves(t *testing.T) {
	for _, outcome := range []string{"succeeded", "failed"} {
		t.Run(outcome, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			harness := startRemediationSchema(t)
			pool := harness.ApplicationPool()
			actor, device := seedRemediationFinding(ctx, t, harness)
			store, session := NewStore(pool), remediationSession(ctx, t, harness, actor)
			exec := func(query string, args ...any) {
				t.Helper()
				if tag, err := pool.Exec(ctx, query, args...); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("fixture write: %v, %v", tag, err)
				}
			}
			exec(`UPDATE remediation_global_settings SET enabled=true,minimum_dwell_seconds=1,changed_by_user_id=$1`, actor)
			exec(`INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES('canary',true,5,$1)`, actor)
			exec(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, uuid.New(), device, []byte(uuid.NewString()))
			scheduler, err := NewScheduler(pool, &databaseUpgradeMaterializer{})
			if err != nil {
				t.Fatal(err)
			}
			run := func(advisory, want string) string {
				t.Helper()
				result, err := scheduler.Run(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range result.Decisions {
					if strings.HasSuffix(d.FindingID, ":"+advisory+":curl") {
						if d.Reason != want || (d.OperationID != "") != (want == "eligible") {
							t.Fatalf("wave: got %s, want %s", d.Reason, want)
						}
						return d.OperationID
					}
				}
				t.Fatalf("missing decision for %s", advisory)
				return ""
			}
			queue := func(operation string) {
				t.Helper()
				exec(`INSERT INTO operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at)
 SELECT $1,device_id,id,public_key,1,0,public_key,'queued',clock_timestamp(),clock_timestamp() FROM device_keys WHERE device_id=$2`, operation, device)
			}
			finish := func(operation, state string) {
				t.Helper()
				exec(`UPDATE operation_targets SET state=$2,terminal_at=clock_timestamp(),terminal_disposition=$2 WHERE operation_id=$1`, operation, state)
			}
			advisory := "OSV-" + device
			first := run(advisory, "eligible")
			queue(first)
			if outcome == "succeeded" {
				exec(`INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence)
 SELECT refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,'OSV-next',severity,affected_range,fixed_version,source,mapping_confidence FROM advisory_findings WHERE device_id=$1`, device)
				run("OSV-next", "concurrent-exclusion")
				finish(first, outcome)
				next := run("OSV-next", "eligible")
				var stored string
				if err := pool.QueryRow(ctx, `SELECT advisory_id FROM remediation_automatic_actions WHERE operation_id=$1 AND device_id=$2`, next, device).Scan(&stored); err != nil || stored != "OSV-next" {
					t.Fatalf("next advisory=%q, %v", stored, err)
				}
				return
			}
			finish(first, outcome)
			if err := store.ClearFailureHalt(ctx, session); err != nil {
				t.Fatal(err)
			}
			run(advisory, "already-acted-on")
			audit := uuid.NewString()
			exec(`INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'operation.target.terminal',$2,clock_timestamp(),jsonb_build_object('operationId',$3::text,'targetState','failed','terminalDisposition','policy-changed'))`, audit, device, first)
			dispatcher, err := NewAuditFailureHaltDispatcher(pool, &acceptingAuditDispatcher{})
			if err != nil {
				t.Fatal(err)
			}
			if err := dispatcher.Dispatch(ctx, outbox.Delivery{ID: uuid.NewString(), Topic: outbox.TopicAuditEventRecorded, AuditEventID: audit}); err != nil {
				t.Fatal(err)
			}
			run(advisory, "halted")
			if err := store.ClearFailureHalt(ctx, session); err != nil {
				t.Fatal(err)
			}
			retry := run(advisory, "eligible")
			var attempt int64
			if err := pool.QueryRow(ctx, `SELECT attempt FROM remediation_automatic_actions WHERE operation_id=$1`, retry).Scan(&attempt); err != nil || attempt != 2 {
				t.Fatalf("attempt=%d, %v", attempt, err)
			}
			queue(retry)
			finish(retry, "succeeded")
			run(advisory, "already-acted-on")
			_, early := seedRemediationFinding(ctx, t, harness)
			exec(`UPDATE managed_endpoints SET update_ring='early' WHERE id=$1`, early)
			if err := store.SetRing(ctx, session, RingEarly, true, 5, 3600, 0); err != nil {
				t.Fatal(err)
			}
			if err := store.SetPromotion(ctx, session, RingEarly, true, "reviewed"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(1200 * time.Millisecond)
			run("OSV-"+early, "eligible")
		})
	}
}
