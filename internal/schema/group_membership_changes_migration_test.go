package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The previous server sends whole rosters and ignores conflicts for members
// that stayed. It must still be able to publish a revision during the rollout.
func TestGroupMembershipChangesMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "311")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	app := h.ApplicationPool()
	exec := func(q string, args ...any) {
		t.Helper()
		mustExec(ctx, t, app, q, args...)
	}
	group, owner, a, b := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
	for _, id := range []uuid.UUID{a, b} {
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,$1::uuid::text,'test','active',$2,now(),'macos','/opt/homebrew')`, id, owner)
		exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1::uuid::text,gen_random_uuid())`, id)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
 VALUES($1,$1::uuid::text,$1::uuid::text,'device',true,'topic','magic','aa',1)`, id)
	}
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Test',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Test',sha256('first'),$2,now() FROM g`, group, owner)
	type roster struct{ endpoints, enrolments []uuid.UUID }
	both := []uuid.UUID{a, b}
	if bytes.Compare(a[:], b[:]) > 0 {
		both[0], both[1] = b, a
	}
	onlyA, onlyB := []uuid.UUID{a}, []uuid.UUID{b}
	rows := []roster{{both, both}, {onlyA, onlyB}, {both, onlyA}, {nil, nil}, {onlyB, both}}
	publish := func(rev int) {
		t.Helper()
		r := rows[rev-1]
		if rev > 1 {
			exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 VALUES($1,$2,'Test',sha256('members'),$3,now(),$2::bigint-1)`, group, rev, owner)
		}
		exec(`SELECT end_device_group_memberships($1,$2,$3,$4)`, group, rev, r.endpoints, r.enrolments)
		exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) SELECT $1,$2,unnest($3::uuid[])
 ON CONFLICT (group_id,endpoint_id) WHERE removed_revision=9223372036854775807 DO NOTHING`, group, rev, r.endpoints)
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) SELECT $1,$2,unnest($3::uuid[])
 ON CONFLICT (group_id,enrolment_id) WHERE removed_revision=9223372036854775807 DO NOTHING`, group, rev, r.enrolments)
		exec(`UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, rev)
	}
	check := func(through int) {
		t.Helper()
		for i, want := range rows[:through] {
			var got roster
			err := app.QueryRow(ctx, `SELECT
				ARRAY(SELECT endpoint_id FROM device_group_memberships WHERE group_id=$1 AND revision=$2 ORDER BY endpoint_id),
				ARRAY(SELECT enrolment_id FROM device_group_enrolment_memberships WHERE group_id=$1 AND revision=$2 ORDER BY enrolment_id)`, group, i+1).Scan(&got.endpoints, &got.enrolments)
			if err != nil || !slices.Equal(got.endpoints, want.endpoints) || !slices.Equal(got.enrolments, want.enrolments) {
				t.Fatalf("revision %d: got %v, want %v: %v", i+1, got, want, err)
			}
		}
	}
	publish(1)
	publish(2)
	check(2)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	check(2)
	for rev := 3; rev <= len(rows); rev++ {
		publish(rev)
		check(rev)
	}
	_, err := app.Exec(ctx, `SELECT end_device_group_memberships($1,3,NULL,NULL)`, group)
	wantCode(t, "ending a historical span", err, "22023")
	check(len(rows))
}
