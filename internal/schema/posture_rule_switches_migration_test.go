package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The posture rule switch step starts at the exact preceding schema, adds the
// switch and verdict-state tables, catalogues the posture notification and
// wraps the central audit_events constraints for the three posture facts. The
// step is found by the constraint it adds, so the test survives the
// renumbering a composition does.
func TestPostureRuleSwitchMigrationAddsTheTablesAndWrapsTheAuditVocabulary(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_posture_rule_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the posture rule switch step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the posture rule switch step predecessor is not the exact preceding schema")
	}
	if bytes.Contains(prior.SQL, []byte("posture_rule_switches")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE posture_rule_switches")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE posture_verdict_states")) {
		t.Fatal("the step is not the posture rule switch step")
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
	switched := `{"schemaVersion":1,"policyId":"macos","ruleId":"password-required"}`
	nonCompliant := `{"schemaVersion":1,"policyId":"ios"}`
	if insert("posture.rule.switched-off", switched, userID, nil) == nil || insert("posture.device.non-compliant", nonCompliant, nil, subject) == nil {
		t.Fatal("the predecessor already admits a posture rule or verdict fact")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	for name, accepted := range map[string]error{
		"switched off":  insert("posture.rule.switched-off", switched, userID, nil),
		"switched on":   insert("posture.rule.switched-on", switched, userID, nil),
		"non-compliant": insert("posture.device.non-compliant", nonCompliant, nil, subject),
	} {
		if accepted != nil {
			t.Errorf("%s refused: %v", name, accepted)
		}
	}
	for name, refused := range map[string]error{
		"switch with a device":      insert("posture.rule.switched-off", switched, userID, subject),
		"switch without an actor":   insert("posture.rule.switched-on", switched, nil, nil),
		"switch free text":          insert("posture.rule.switched-off", `{"schemaVersion":1,"policyId":"macos","ruleId":"password-required","reason":"x"}`, userID, nil),
		"switch bad rule":           insert("posture.rule.switched-off", `{"schemaVersion":1,"policyId":"macos","ruleId":"Password Required"}`, userID, nil),
		"switch no rule":            insert("posture.rule.switched-on", nonCompliant, userID, nil),
		"verdict with a user actor": insert("posture.device.non-compliant", nonCompliant, userID, subject),
		"verdict without a device":  insert("posture.device.non-compliant", nonCompliant, nil, nil),
		"verdict fact value":        insert("posture.device.non-compliant", `{"schemaVersion":1,"policyId":"ios","osVersion":"26.7.1"}`, nil, subject),
		"verdict rule":              insert("posture.device.non-compliant", switched, nil, subject),
		"unlisted":                  insert("posture.rule.deleted", switched, userID, nil),
	} {
		if refused == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var catalogued, kept int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_event_catalogue WHERE event_type = 'posture.device.non-compliant'`).Scan(&catalogued); err != nil || catalogued != 1 {
		t.Fatalf("catalogued posture notification = %d, %v", catalogued, err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'foundation.started'`).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("prior audit rows = %d, %v", kept, err)
	}
}
