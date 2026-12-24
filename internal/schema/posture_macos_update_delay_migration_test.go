package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The macOS update delay step starts at the exact preceding schema, adds the
// single-row delay setting and wraps the central audit_events constraints for
// the one value-free fact. The step is found by the constraint it adds, so the
// test survives the renumbering a composition does.
func TestPostureMacOSUpdateDelayMigrationAddsTheSettingAndWrapsTheAuditVocabulary(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_posture_macos_update_delay_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the macOS update delay step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the macOS update delay step predecessor is not the exact preceding schema")
	}
	if bytes.Contains(prior.SQL, []byte("posture_macos_update_settings")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE posture_macos_update_settings")) {
		t.Fatal("the step is not the macOS update delay step")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('foundation.started', clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	pool := h.MigrationPool()
	userID, subject := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatal(err)
	}
	insert := func(event, data string, actor, about any) error {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ($1, $2, $3, clock_timestamp(), $4::jsonb)`, event, actor, about, data)
		return err
	}
	setFact := `{"schemaVersion":1}`
	if insert("posture.macos-update-delay.set", setFact, userID, nil) == nil {
		t.Fatal("the predecessor already admits the macOS update delay fact")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	if err := insert("posture.macos-update-delay.set", setFact, userID, nil); err != nil {
		t.Errorf("the value-free fact was refused: %v", err)
	}
	for name, refused := range map[string]error{
		"a delay value":      insert("posture.macos-update-delay.set", `{"schemaVersion":1,"delayDays":7}`, userID, nil),
		"a previous value":   insert("posture.macos-update-delay.set", `{"schemaVersion":1,"previousDays":7}`, userID, nil),
		"no schema version":  insert("posture.macos-update-delay.set", `{}`, userID, nil),
		"a device":           insert("posture.macos-update-delay.set", setFact, userID, subject),
		"no actor":           insert("posture.macos-update-delay.set", setFact, nil, nil),
		"unlisted sibling":   insert("posture.macos-update-delay.cleared", setFact, userID, nil),
		"earlier fact moved": insert("posture.rule.switched-off", `{"schemaVersion":1,"policyId":"ios","ruleId":"os-current","reason":"x"}`, userID, nil),
	} {
		if refused == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The iOS delay fact keeps its own closed shape beside the new one.
	if err := insert("posture.ios-update-delay.set", setFact, userID, nil); err != nil {
		t.Errorf("the iOS update delay fact was refused: %v", err)
	}
	if insert("posture.ios-update-delay.set", `{"schemaVersion":1,"delayDays":7}`, userID, nil) == nil {
		t.Error("the iOS update delay fact accepted a value")
	}
	// The earlier posture facts keep their own closed shape.
	if err := insert("posture.rule.switched-off", `{"schemaVersion":1,"policyId":"ios","ruleId":"os-current"}`, userID, nil); err != nil {
		t.Errorf("the earlier switch fact was refused: %v", err)
	}
	// The setting starts with one unset row and the application role may move
	// only the delay, who moved it and when.
	var rows int
	var unset bool
	if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(delay_days IS NULL AND changed_by IS NULL AND changed_at IS NULL) FROM posture_macos_update_settings`).Scan(&rows, &unset); err != nil || rows != 1 || !unset {
		t.Fatalf("setting rows = %d unset = %v, %v", rows, unset, err)
	}
	app := h.ApplicationPool()
	if _, err := app.Exec(ctx, `UPDATE posture_macos_update_settings SET delay_days = -1`); err == nil {
		t.Error("a negative delay was accepted")
	}
	if _, err := app.Exec(ctx, `UPDATE posture_macos_update_settings SET delay_days = 7`); err == nil {
		t.Error("a delay without its actor and time was accepted")
	}
	if _, err := app.Exec(ctx, `UPDATE posture_macos_update_settings SET delay_days = 7, changed_by = $1, changed_at = clock_timestamp()`, userID); err != nil {
		t.Errorf("the application role cannot set the delay: %v", err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO posture_macos_update_settings (singleton) VALUES (false)`); err == nil {
		t.Error("a second setting row was accepted")
	}
	if _, err := app.Exec(ctx, `DELETE FROM posture_macos_update_settings`); err == nil {
		t.Error("the application role may delete the setting")
	}
	var kept int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'foundation.started'`).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("prior audit rows = %d, %v", kept, err)
	}
}
