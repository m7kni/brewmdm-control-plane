package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The posture exception step starts at the exact preceding schema, adds the
// exception table and wraps the central audit_events constraints for the two
// posture.exception.* facts. The step is found by the constraint it adds, so
// the test survives the renumbering a composition does.
func TestPostureExceptionMigrationAddsTheTableAndWrapsTheAuditVocabulary(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_posture_exception_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the posture exception step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the posture exception step predecessor is not the exact preceding schema")
	}
	if bytes.Contains(prior.SQL, []byte("posture_exceptions")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE posture_exceptions")) {
		t.Fatal("the step is not the posture exception step")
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
	granted := `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"storage-encryption","expiresAt":"2026-12-01T00:00:00Z"}`
	revoked := `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"storage-encryption"}`
	if insert("posture.exception.granted", granted, userID, subject) == nil {
		t.Fatal("the predecessor already admits the posture exception fact")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	for name, accepted := range map[string]error{
		"granted": insert("posture.exception.granted", granted, userID, subject),
		"revoked": insert("posture.exception.revoked", revoked, userID, subject),
	} {
		if accepted != nil {
			t.Errorf("%s refused: %v", name, accepted)
		}
	}
	for name, refused := range map[string]error{
		"free text":      insert("posture.exception.granted", `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"storage-encryption","expiresAt":"2026-12-01T00:00:00Z","reason":"x"}`, userID, subject),
		"observed value": insert("posture.exception.revoked", `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"storage-encryption","observed":false}`, userID, subject),
		"no expiry":      insert("posture.exception.granted", revoked, userID, subject),
		"local expiry":   insert("posture.exception.granted", `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"storage-encryption","expiresAt":"2026-12-01T00:00:00"}`, userID, subject),
		"bad rule":       insert("posture.exception.revoked", `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"Storage Encryption"}`, userID, subject),
		"bad exception":  insert("posture.exception.revoked", `{"schemaVersion":1,"exceptionId":"x","policyId":"macos","ruleId":"storage-encryption"}`, userID, subject),
		"no actor":       insert("posture.exception.granted", granted, nil, subject),
		"no subject":     insert("posture.exception.granted", granted, userID, nil),
		"unlisted":       insert("posture.exception.extended", `{"schemaVersion":1}`, userID, subject),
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
