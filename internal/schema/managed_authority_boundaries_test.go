package schema_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Simulate the evaluator's locked publication and the command worker's later
// independent read. All writes, including the rule edit, use the runtime role.
func verifyRuleContinuity269(t *testing.T, app *pgxpool.Pool, actor, enrol, generation uuid.UUID) {
	ctx := t.Context()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	group := uuid.New()
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Exit fixture',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Exit fixture',sha256('member'::bytea),$2,now() FROM g`, group, actor)
	exec(`INSERT INTO device_group_enrolment_memberships(group_id,revision,enrolment_id) VALUES($1,1,$2)`, group, enrol)
	exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at)
 VALUES($1,'{"match":"A"}',$2,now()-interval '1 day',now()-interval '1 day')`, group, actor)
	replace := func() {
		t.Helper()
		// Both replacements deliberately have exactly the same timestamp.
		exec(`UPDATE device_group_rules SET rule='{"match":"B"}',updated_at=created_at WHERE group_id=$1`, group)
		exec(`UPDATE device_group_rules SET rule='{"match":"A"}',updated_at=created_at WHERE group_id=$1`, group)
	}
	publish := func(verdict string, age, remaining int) bool {
		t.Helper()
		var exit bool
		err := app.QueryRow(ctx, `INSERT INTO device_group_enrolment_verdicts(group_id,enrolment_id,authentication_generation,group_revision,rule_digest,verdict,evaluated_at,valid_until)
  SELECT g.id,$2,$3,g.current_revision,sha256(convert_to(r.rule::text,'UTF8')),$4,now()-make_interval(mins=>$5),now()+make_interval(mins=>$6)
  FROM device_groups g JOIN device_group_rules r ON r.group_id=g.id WHERE g.id=$1
  ON CONFLICT (group_id,enrolment_id) DO UPDATE SET group_revision=excluded.group_revision,rule_digest=excluded.rule_digest,
     verdict=excluded.verdict,evaluated_at=excluded.evaluated_at,valid_until=excluded.valid_until RETURNING exit_id IS NOT NULL`, group, enrol, generation, verdict, age, remaining).Scan(&exit)
		if err != nil {
			t.Fatal(err)
		}
		return exit
	}
	publish("true", 60, -30)
	if publish("false", 45, 60) {
		t.Error("elapsed true evidence minted an exit from a delayed evaluation")
	}
	publish("true", 20, 60)
	exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 VALUES($1,2,'Exit fixture',sha256('empty'::bytea),$2,now())`, group, actor)
	exec(`UPDATE device_groups SET current_revision=2,updated_at=now() WHERE id=$1`, group)
	if !publish("false", 19, 60) {
		t.Fatal("roster revision prevented a valid exit")
	}
	var queue uuid.UUID
	queueExit := func(position int) {
		t.Helper()
		queue = uuid.New()
		exec(`WITH c AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid()::text,'ManagedApplicationList','fixture',now()+interval '1 hour') RETURNING id)
 INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,id,$3,'queued' FROM c`, queue, enrol, position)
		exec(`INSERT INTO mdm_managed_app_removal_checks(queue_id,request_id,bundle_identifier,authentication_generation,dynamic_group_id,dynamic_exit_id)
 SELECT $1,gen_random_uuid(),'test.example.app',authentication_generation,group_id,exit_id FROM device_group_enrolment_verdicts WHERE group_id=$2 AND enrolment_id=$3`, queue, group, enrol)
	}
	queueExit(2)
	check := func(label string, want bool) {
		t.Helper()
		var got bool
		if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_current_dynamic_removal_checks WHERE queue_id=$1 AND group_revision=2)`, queue).Scan(&got); err != nil || got != want {
			t.Errorf("%s: queued exit current=%t, want %t: %v", label, got, want, err)
		}
	}
	check("confirmed", true)
	publish("false", 18, 60)
	check("continuous fresh false", true)
	replace()
	check("rule replaced", false)
	publish("false", 17, 60)
	check("A to B to A then false", false)
	publish("true", 16, 60)
	replace()
	if publish("false", 15, 60) {
		t.Error("pre-replacement true minted a new exit")
	}
	publish("true", 14, 60)
	if !publish("false", 13, 60) {
		t.Fatal("new occurrence did not establish its own exit")
	}
	check("different exit", false)
	queueExit(3)
	check("new check", true)
	publish("unknown", 12, 60)
	check("unknown", false)
	if publish("false", 11, 60) {
		t.Error("unknown preserved exit continuity")
	}
	check("false after unknown", false)
	publish("true", 10, 60)
	publish("false", 9, 60)
	queueExit(4)
	check("before expiry", true)
	publish("false", 8, -5)
	check("elapsed", false)
	if publish("false", 0, 60) {
		t.Error("expired false was used as a current exit")
	}
	check("false after expiry", false)
}
