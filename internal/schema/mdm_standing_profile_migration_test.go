package schema_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestStandingProfileMigration234PreservesLayerHistory(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	i := -1
	for n, step := range current.Steps {
		if step.ID == "234" {
			i = n
			break
		}
	}
	if i < 1 || current.Steps[i-1].ID != "233" {
		t.Fatal("234 requires the real 233 predecessor")
	}
	prior := fpSnapshotSource(t, current, i)
	immediate := current
	if i+1 < len(current.Steps) {
		immediate = fpSnapshotSource(t, current, i+1)
	}
	h := startEmptyParallel(t)
	ctx := t.Context()
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	actor, session, enrolment, group := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	deviceClaim, groupClaim, evaluation := uuid.New(), uuid.New(), uuid.New()
	const channel = "standing-schema-fixture"
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($1,$2,'general',sha256('fixture token'),sha256('fixture csrf'),now(),now(),'infinity','infinity')`, session, actor)
	exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
VALUES($1,$2,$2,'device',true,'topic','magic','aa',1)`, enrolment, channel)
	exec(`WITH seeded AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Fixture group',1,$2,now(),now()) RETURNING id,name
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,name,sha256('fixture members'),$2,now() FROM seeded`, group, actor)
	exec(`WITH authored AS (
 INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,group_id,display_name,current_revision,created_by_user_id,created_at)
 VALUES($1,'profile','device',$3,NULL,'Device claim',1,$5,now()),($2,'profile','group',NULL,$4,'Group claim',1,$5,now()) RETURNING id
 ) INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 SELECT id,1,'claim',ARRAY['opaque/profile/com.example.fixture'],$5,$6,sha256(uuid_send(id)),sha256('fixture claim'),now() FROM authored`, deviceClaim, groupClaim, enrolment, group, actor, session)
	exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,retained_generation,claim_inputs,causing_revisions,unit_rejections,trigger_kinds,evaluated_at)
VALUES($1,$2,1,'rejected-compile-invalid','live','fixture',0,'[]','[]','[{"compileUnit":"opaque:com.example.fixture","reason":"fixture-refusal"}]','{}',now())`, evaluation, enrolment)
	snapshot := func() string {
		t.Helper()
		var result string
		if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(a)-'selector_platform'-'live_group_id' ORDER BY a.id) FROM mdm_layer_assignments a WHERE a.id IN ($1,$2)),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.assignment_id,r.revision) FROM mdm_layer_assignment_revisions r WHERE r.assignment_id IN ($1,$2)),
 (SELECT to_jsonb(e)-'standing_identity_overlaps' FROM mdm_layer_evaluations e WHERE e.id=$3))::text`, deviceClaim, groupClaim, evaluation).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := snapshot()
	fpApply(ctx, t, h, immediate)
	if got := snapshot(); got != before {
		t.Fatal("234 changed a retained selector, revision or refusal evaluation")
	}
	var untouched bool
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*)=2 FROM mdm_layer_assignments WHERE id IN ($1,$2) AND selector_platform IS NULL)
AND (SELECT standing_identity_overlaps IS NULL FROM mdm_layer_evaluations WHERE id=$3)`, deviceClaim, groupClaim, evaluation).Scan(&untouched); err != nil || !untouched {
		t.Fatalf("234 backfilled standing material: %t, %v", untouched, err)
	}
	for _, tc := range []struct {
		kind, selector, platform string
		target, group            *uuid.UUID
	}{
		{kind: "profile", selector: "all-devices", platform: "*"},
		{kind: "native-declaration", selector: "all-devices", platform: "macos"},
		{kind: "profile", selector: "all-devices", platform: "ios", target: &enrolment, group: &group},
		{kind: "profile", selector: "device", platform: "macos", target: &enrolment},
		{kind: "profile", selector: "group", platform: "ios", group: &group},
	} {
		// Fail the selector CHECK before the deferred revision FK at commit.
		_, err := pool.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,group_id,display_name,current_revision,created_by_user_id,created_at,selector_platform)
VALUES ($1,$2,$3,$4,$5,'Invalid selector',1,$6,now(),$7)`, uuid.New(), tc.kind, tc.selector, tc.target, tc.group, actor, tc.platform)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "mdm_layer_assignments_standing_selector_check" {
			t.Fatalf("expected standing selector check for %s/%s: %v", tc.kind, tc.selector, err)
		}
	}
	fpApply(ctx, t, h, current)
	if got := snapshot(); got != before {
		t.Fatal("upgrade through the final schema changed retained layer history")
	}
	var bound bool
	if err := pool.QueryRow(ctx, `SELECT bool_and(live_group_id IS NOT DISTINCT FROM group_id) FROM mdm_layer_assignments WHERE id IN ($1,$2)`, deviceClaim, groupClaim).Scan(&bound); err != nil || !bound {
		t.Fatalf("upgrade did not bind retained assignments to their live groups: %t, %v", bound, err)
	}
}
