package schema_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const fleetSizeStep = "307"

// upgradeToFleetSize seeds the schema before the fleet size step, applies the
// step and checks that the upgraded catalogue matches a fresh one.
func upgradeToFleetSize(t *testing.T, seed func(*testdb.Harness)) *testdb.Harness {
	t.Helper()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == fleetSizeStep })
	if index < 1 {
		t.Fatalf("missing transition %s", fleetSizeStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	seed(h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	return h
}

// An existing campaign gets the totals that a count of its targets gives (#4806).
func TestFleetSizeMigrationFillsStageTotals(t *testing.T) {
	campaign := uuid.New()
	states := []string{"queued", "running", "succeeded", "succeeded", "failed", "expired", "target-authority-revoked", "cancelled"}
	h := upgradeToFleetSize(t, func(h *testdb.Harness) {
		seed := func(statement string, args ...any) {
			t.Helper()
			if err := alone(t, h, statement, args...); err != nil {
				t.Fatal(err)
			}
		}
		seed(`INSERT INTO operation_campaigns(id,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,
				state,current_stage,stage_count,automatic_halt_failure_ratio_basis_points,staged_ratio_basis_points_denominator,created_at,updated_at)
			VALUES($1,gen_random_uuid(),'homebrew-install','formula','homebrew/core/tree',sha256('a'),'\x00','active',1,2,1000,10000,now(),now())`, campaign)
		seed(`INSERT INTO operation_campaign_stages(campaign_id,stage_number,cumulative_basis_points,start_target_ordinal,end_target_ordinal,promoted_at)
			VALUES($1,1,8000,0,8,now()),($1,2,10000,8,10,NULL)`, campaign)
		for batch := range 2 {
			operation := uuid.New()
			seed(`INSERT INTO operation_campaign_children(campaign_id,stage_number,batch_number,operation_id,created_at) VALUES($1,1,$2,$3,now())`, campaign, batch+1, operation)
			for _, state := range states[batch*4 : batch*4+4] {
				seed(`INSERT INTO operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,
						policy_envelope_digest,state,next_eligible_at,created_at,current_delivery_attempt_id,terminal_at,terminal_disposition)
					VALUES($1,gen_random_uuid(),gen_random_uuid(),'\x01',1,1,'\x01',$2,now(),now(),CASE WHEN $2='running' THEN gen_random_uuid() END,
						CASE WHEN $2 NOT IN ('queued','running') THEN now() END,CASE WHEN $2 NOT IN ('queued','running') THEN $2 END)`, operation, state)
			}
		}
	})
	got := ""
	for stage := 1; stage <= 2; stage++ {
		var open, finished, failed int64
		if err := h.AdminPool().QueryRow(t.Context(), `SELECT open_targets,finished_targets,failed_targets FROM operation_campaign_stages
			WHERE campaign_id=$1 AND stage_number=$2`, campaign, stage).Scan(&open, &finished, &failed); err != nil {
			t.Fatal(err)
		}
		got += fmt.Sprintf("%d/%d/%d ", open, finished, failed)
	}
	if got != "2/5/3 0/0/0 " {
		t.Fatalf("open/finished/failed totals after the upgrade = %s", got)
	}
}

// A schedule that already started an operation keeps it. From the step on, one
// that ran names one operation or one campaign, and no other names either (#4803).
func TestFleetSizeMigrationLetsAScheduleNameACampaign(t *testing.T) {
	stored, operation := uuid.New(), uuid.New()
	const insert = `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,operation_id,created_at,terminal_at)
		VALUES($1,gen_random_uuid(),'homebrew-install','formula','homebrew/core/tree',now(),now()+interval '1 hour','materialized',$2,now(),now())`
	h := upgradeToFleetSize(t, func(h *testdb.Harness) {
		if err := alone(t, h, insert, stored, operation); err != nil {
			t.Fatal(err)
		}
	})
	var kept, campaign *uuid.UUID
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT operation_id,campaign_id FROM operation_schedules WHERE id=$1`, stored).Scan(&kept, &campaign); err != nil ||
		kept == nil || *kept != operation || campaign != nil {
		t.Fatalf("the stored schedule names operation %v and campaign %v (%v)", kept, campaign, err)
	}
	const (
		both    = `UPDATE operation_schedules SET campaign_id=gen_random_uuid() WHERE id=$1`
		neither = `UPDATE operation_schedules SET operation_id=NULL WHERE id=$1`
		swap    = `UPDATE operation_schedules SET operation_id=NULL,campaign_id=gen_random_uuid() WHERE id=$1`
		pending = `UPDATE operation_schedules SET state='pending',terminal_at=NULL WHERE id=$1`
	)
	for _, test := range []struct {
		statement string
		allowed   bool
	}{{both, false}, {neither, false}, {swap, true}, {pending, false}} {
		if err := alone(t, h, test.statement, stored); (err == nil) != test.allowed {
			t.Errorf("%s: %v, want allowed %t", test.statement, err, test.allowed)
		}
	}
	const audit = `INSERT INTO audit_events(id,event_type,subject_id,data,occurred_at) VALUES(gen_random_uuid(),'operation.schedule.materialized',gen_random_uuid(),$1::jsonb,now())`
	for data, allowed := range map[string]bool{
		`{"operationId":"` + operation.String() + `"}`: true, `{"campaignId":"` + operation.String() + `"}`: true, `{}`: false,
		`{"operationId":"` + operation.String() + `","campaignId":"` + operation.String() + `"}`: false,
	} {
		if err := alone(t, h, audit, data); (err == nil) != allowed {
			t.Errorf("audit data %s: %v, want allowed %t", data, err, allowed)
		}
	}
}

// Every stored revision reads back as before, whatever joined, left, came back
// or was emptied, and also where revision numbers have a gap (#4804).
func TestFleetSizeMigrationKeepsEveryGroupRevision(t *testing.T) {
	const history = `SELECT jsonb_build_array(
		(SELECT jsonb_agg(jsonb_build_array(group_id,revision,endpoint_id) ORDER BY group_id,revision,endpoint_id) FROM device_group_memberships),
		(SELECT jsonb_agg(jsonb_build_array(group_id,revision,enrolment_id) ORDER BY group_id,revision,enrolment_id) FROM device_group_enrolment_memberships),
		(SELECT jsonb_agg(to_jsonb(movement)-'source_name' ORDER BY id) FROM mdm_cohort_source_movements AS movement WHERE source_name LIKE 'device\_group\_membership%'))::text`
	const reach = `SELECT string_agg(relation.relname||' '||grantee.rolname||' '||privilege.privilege_type,', ' ORDER BY relation.relname,grantee.rolname,privilege.privilege_type)
		FROM pg_class AS relation CROSS JOIN LATERAL aclexplode(relation.relacl) AS privilege JOIN pg_roles AS grantee ON grantee.oid=privilege.grantee
		WHERE relation.relname ~ '^device_group_(enrolment_)?membership(s|_spans)$' AND grantee.oid<>relation.relowner`
	read := func(h *testdb.Harness, query string) string {
		t.Helper()
		var value string
		if err := h.AdminPool().QueryRow(t.Context(), query).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	var before string
	h := upgradeToFleetSize(t, func(h *testdb.Harness) {
		seed := func(statement string, args ...any) {
			t.Helper()
			if err := alone(t, h, statement, args...); err != nil {
				t.Fatal(err)
			}
		}
		a, b, c := uuid.New(), uuid.New(), uuid.New()
		// One id stands for a Mac and for an enrolment alike.
		for _, id := range []uuid.UUID{a, b, c} {
			seed(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
				VALUES($1,$1::uuid::text,'test','active',gen_random_uuid(),now(),'macos','/opt/homebrew')`, id)
			seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
				VALUES($1,$1::uuid::text,$1::uuid::text,'device',true,'topic','magic','aa',1)`, id)
		}
		for _, revisions := range []map[int][]uuid.UUID{
			{1: {a, b}, 2: {a}, 3: {}, 4: {a, b, c}, 5: {b, c}},
			{1: {}, 2: {b}, 5: {a, b}, 9: {a}},
			{1: {c}},
		} {
			group := uuid.New()
			for revision, members := range revisions {
				seed(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
					VALUES($1,$2,'History',sha256('members'),gen_random_uuid(),now())`, group, revision)
				seed(`INSERT INTO device_group_memberships(group_id,revision,endpoint_id) SELECT $1,$2,unnest($3::uuid[])`, group, revision, members)
				seed(`INSERT INTO device_group_enrolment_memberships(group_id,revision,enrolment_id) SELECT $1,$2,unnest($3::uuid[])`, group, revision, members)
			}
		}
		seed(`INSERT INTO mdm_cohort_source_movements(source_name,operation) VALUES('device_group_memberships','INSERT')`)
		if got, want := read(h, reach), "device_group_enrolment_memberships brewmdm_app INSERT, device_group_enrolment_memberships brewmdm_app SELECT, "+
			"device_group_memberships brewmdm_app INSERT, device_group_memberships brewmdm_app SELECT"; got != want {
			t.Fatalf("reach before the step: %s", got)
		}
		before = read(h, history)
	})
	if after := read(h, history); after != before {
		t.Fatalf("group history changed\nbefore %s\nafter  %s", before, after)
	}
	// Runs: a 1-2, 4; b 1, 4-; c 4-, then b 2-5, a 5-, then c 1-.
	if spans := read(h, `SELECT count(*)::text FROM device_group_membership_spans`); spans != "8" {
		t.Errorf("%s spans, want 8", spans)
	}
	if got, want := read(h, reach), "device_group_enrolment_membership_spans brewmdm_app INSERT, device_group_enrolment_membership_spans brewmdm_app SELECT, "+
		"device_group_enrolment_memberships brewmdm_app SELECT, "+
		"device_group_membership_spans brewmdm_app INSERT, device_group_membership_spans brewmdm_app SELECT, "+
		"device_group_memberships brewmdm_app SELECT"; got != want {
		t.Errorf("reach after the step: %s", got)
	}
	// A view must not lend the rights of its owner.
	for _, view := range []string{"device_group_memberships", "device_group_enrolment_memberships"} {
		if err := pgx.BeginFunc(t.Context(), h.AdminPool(), func(tx pgx.Tx) error {
			for _, statement := range []string{`CREATE ROLE span_view_reader`, `GRANT USAGE ON SCHEMA public TO span_view_reader`, `GRANT SELECT ON ` + view + ` TO span_view_reader`, `SET LOCAL ROLE span_view_reader`} {
				if _, err := tx.Exec(t.Context(), statement); err != nil {
					t.Fatal(err)
				}
			}
			_, err := tx.Exec(t.Context(), `SELECT count(*) FROM `+view)
			return err
		}); err == nil || !strings.Contains(err.Error(), "permission denied for table device_group") {
			t.Errorf("a role with the view %s alone: %v, want no permission on its tables", view, err)
		}
	}
}

// The server may remove an ACME account, which it could not before the step.
func TestFleetSizeMigrationLetsTheServerRemoveAnACMEAccount(t *testing.T) {
	remove := func(h *testdb.Harness) (int64, error) {
		result, err := h.ApplicationPool().Exec(t.Context(), `DELETE FROM mdm_acme_accounts`)
		return result.RowsAffected(), err
	}
	h := upgradeToFleetSize(t, func(h *testdb.Harness) {
		if err := alone(t, h, `INSERT INTO mdm_acme_accounts(id,jwk_thumbprint,jwk_json) VALUES(gen_random_uuid(),sha256('key'),'{}')`); err != nil {
			t.Fatal(err)
		}
		if _, err := remove(h); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("removal before the step = %v, want no permission", err)
		}
	})
	if removed, err := remove(h); err != nil || removed != 1 {
		t.Fatalf("removal after the step = (%d, %v), want one account", removed, err)
	}
}
