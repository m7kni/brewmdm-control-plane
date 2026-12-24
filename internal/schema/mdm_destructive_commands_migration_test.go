package schema_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 071 starts at the exact 070 schema. It admits the value-free
// mdm.destructive-command.requested event (device.destructive, a capability a role can hold)
// without changing any earlier event's admission, and the secret-unavailable
// queue alarm.
func TestDestructiveCommandsMigration071ExtendsExact070(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "071" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "070" {
		t.Fatal("071 requires immutable 070 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("071 predecessor is not the exact 070 schema")
	}
	marker := []byte("audit_events_mdm_destructive_command_check")
	if bytes.Contains(prior.SQL, marker) || !bytes.Contains(target.SQL, marker) {
		t.Fatal("071 is not the destructive command step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	app, owner := h.ApplicationPool(), h.MigrationPool()
	user, enrolment := uuid.New(), uuid.New()
	if _, err = app.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'operator','active')`, user); err != nil {
		t.Fatal(err)
	}
	insert := func(data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.destructive-command.requested',$1,$2,'2031-06-01T12:00:00Z',$3::jsonb)`, user, enrolment, data)
		return err
	}
	valid := `{"schemaVersion":1,"commandUuid":"` + uuid.NewString() + `","command":"EraseDevice","platform":"macOS","messageIncluded":false,"phoneNumberIncluded":false,"pinIncluded":false,"preserveDataPlan":false,"disallowProximitySetup":false,"obliterationBehavior":"DoNotObliterate","returnToService":"not-applicable","unlockTokenSource":"not-applicable"}`
	if insert(valid) == nil {
		t.Fatal("070 admitted the destructive event before 071")
	}
	// A pre-071 Lost Mode row stays admitted across the step.
	if _, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.lost-mode.requested',$1,$2,'2031-06-01T12:00:00Z',$3::jsonb)`, user, enrolment, `{"schemaVersion":1,"commandUuid":"`+uuid.NewString()+`","command":"EnableLostMode"}`); err != nil {
		t.Fatalf("070 Lost Mode row: %v", err)
	}

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 071 catalog differs from a fresh install")
	}
	if err = insert(valid); err != nil {
		t.Fatalf("071 refused a valid destructive event: %v", err)
	}
	for name, data := range map[string]string{
		"PIN value":             strings.Replace(valid, `"pinIncluded":false`, `"pinIncluded":false,"pin":"482913"`, 1),
		"message value":         strings.Replace(valid, `"messageIncluded":false`, `"messageIncluded":false,"message":"x"`, 1),
		"missing key":           strings.Replace(valid, `,"unlockTokenSource":"not-applicable"`, ``, 1),
		"obliterate":            strings.Replace(valid, `DoNotObliterate`, `Always`, 1),
		"Mac ClearPasscode":     strings.Replace(strings.Replace(valid, `EraseDevice`, `ClearPasscode`, 1), `DoNotObliterate`, `not-applicable`, 1),
		"iOS PIN":               strings.Replace(strings.Replace(strings.Replace(valid, `"macOS"`, `"iOS"`, 1), `DoNotObliterate`, `not-applicable`, 1), `"pinIncluded":false`, `"pinIncluded":true`, 1),
		"return to service on":  strings.Replace(valid, `"returnToService":"not-applicable"`, `"returnToService":"enabled"`, 1),
		"unknown command":       strings.Replace(valid, `EraseDevice`, `RestartDevice`, 1),
		"string boolean":        strings.Replace(valid, `"preserveDataPlan":false`, `"preserveDataPlan":"false"`, 1),
		"unknown schemaVersion": strings.Replace(valid, `"schemaVersion":1`, `"schemaVersion":2`, 1),
	} {
		if err := insert(data); err == nil {
			t.Errorf("%s: destructive audit row admitted", name)
		}
	}
	if _, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.destructive-command.requested',$1,'2031-06-01T12:00:00Z',$2::jsonb)`, enrolment, valid); err == nil {
		t.Error("actorless destructive audit row admitted")
	}
	var alarmKinds string
	if err = owner.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='mdm_command_queue_alarms_alarm_kind_check'`).Scan(&alarmKinds); err != nil || !strings.Contains(alarmKinds, "secret-unavailable") || !strings.Contains(alarmKinds, "lost-mode") {
		t.Fatalf("alarm kinds=%s err=%v", alarmKinds, err)
	}
}
