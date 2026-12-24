package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The enforce-latest audit step starts at the exact preceding schema and only
// wraps the central audit_events constraints for the two mdm.update-latest.*
// facts. The step is found by the constraint it adds, so the test survives the
// renumbering a composition does.
func TestMDMUpdateLatestAuditMigrationWrapsTheAuditVocabulary(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_mdm_update_latest_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the enforce-latest audit step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the enforce-latest audit step predecessor is not the exact preceding schema")
	}
	if bytes.Contains(prior.SQL, []byte("audit_events_mdm_update_latest_check")) || !bytes.Contains(target.SQL, []byte("ADD CONSTRAINT audit_events_mdm_update_latest_check")) {
		t.Fatal("the step is not the enforce-latest audit step")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('foundation.started', clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	pool := h.MigrationPool()
	userID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatal(err)
	}
	insert := func(event, data string, actor any) error {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ($1, $2, clock_timestamp(), $3::jsonb)`, event, actor, data)
		return err
	}
	intent := `{"schemaVersion":1,"role":"laptop","delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","intentRevision":2}`
	if insert("mdm.update-latest.intent-set", intent, userID) == nil {
		t.Fatal("the predecessor already admits the enforce-latest fact")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	ack := `{"schemaVersion":1,"role":"server","version":"27.0.1","beforeDeadline":"2026-10-08T03:00:00","afterDeadline":"2026-10-18T03:00:00"}`
	for name, accepted := range map[string]error{
		"intent set":        insert("mdm.update-latest.intent-set", intent, userID),
		"hold acknowledged": insert("mdm.update-latest.hold-acknowledged", ack, userID),
	} {
		if accepted != nil {
			t.Errorf("%s refused: %v", name, accepted)
		}
	}
	for name, refused := range map[string]error{
		"extra key":        insert("mdm.update-latest.intent-set", `{"schemaVersion":1,"role":"laptop","delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","intentRevision":2,"reason":"x"}`, userID),
		"unknown role":     insert("mdm.update-latest.intent-set", `{"schemaVersion":1,"role":"kiosk","delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","intentRevision":2}`, userID),
		"bad time":         insert("mdm.update-latest.intent-set", `{"schemaVersion":1,"role":"laptop","delayDays":1,"deadlineTime":"25:00:00","majorUpgrades":"exclude","intentRevision":2}`, userID),
		"bad mode":         insert("mdm.update-latest.intent-set", `{"schemaVersion":1,"role":"laptop","delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"maybe","intentRevision":2}`, userID),
		"zero revision":    insert("mdm.update-latest.intent-set", `{"schemaVersion":1,"role":"laptop","delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","intentRevision":0}`, userID),
		"negative delay":   insert("mdm.update-latest.intent-set", `{"schemaVersion":1,"role":"laptop","delayDays":-1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","intentRevision":2}`, userID),
		"no actor":         insert("mdm.update-latest.intent-set", intent, nil),
		"ack text":         insert("mdm.update-latest.hold-acknowledged", `{"schemaVersion":1,"role":"server","version":"27.0.1","beforeDeadline":"2026-10-08T03:00:00","afterDeadline":"2026-10-18T03:00:00","reason":"x"}`, userID),
		"ack bad deadline": insert("mdm.update-latest.hold-acknowledged", `{"schemaVersion":1,"role":"server","version":"27.0.1","beforeDeadline":"soon","afterDeadline":"2026-10-18T03:00:00"}`, userID),
		"ack bad version":  insert("mdm.update-latest.hold-acknowledged", `{"schemaVersion":1,"role":"server","version":"latest","beforeDeadline":"2026-10-08T03:00:00","afterDeadline":"2026-10-18T03:00:00"}`, userID),
		"unlisted":         insert("mdm.update-latest.unlisted", `{"schemaVersion":1}`, userID),
	} {
		if refused == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var kept int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'foundation.started'`).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("prior audit rows = %d, %v", kept, err)
	}
}
