package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A database at the prior digest migrates forward to the SCIM audit step and
// lands on the same catalogue as a fresh build, and every audit row written
// before the step still satisfies the restated constraints.
func TestSCIMAuditMigrationPreservesAuditAndAdmitsClosedSCIMEvents(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_scim_provisioning_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("SCIM audit migration has no exact predecessor")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("SCIM audit migration chain is not contiguous")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	owner, subject, credential := uuid.New(), uuid.New(), uuid.New()
	pool := h.MigrationPool()
	for _, id := range []uuid.UUID{owner, subject} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'operator','active')`, id); err != nil {
			t.Fatal(err)
		}
	}
	// Pre-existing rows of several shapes, written under the predecessor.
	for _, row := range []struct {
		event, data    string
		actor, subject any
	}{
		{"foundation.started", `{}`, nil, nil},
		{"user.role.changed", `{}`, owner, subject},
		{"user.disabled", `{}`, owner, subject},
		{"user.reinstated", `{}`, owner, subject},
		{"credential.registered", `{"kind":"passkey"}`, owner, credential},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,data,occurred_at) VALUES ($1,$2,$3,$4::jsonb,clock_timestamp())`, row.event, row.actor, row.subject, row.data); err != nil {
			t.Fatalf("predecessor refused its own %s row: %v", row.event, err)
		}
	}
	insert := func(event string, actor, subjectID any, data string) error {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,data,occurred_at) VALUES ($1,$2,$3,$4::jsonb,clock_timestamp())`, event, actor, subjectID, data)
		return err
	}
	deactivated := `{"scimCredentialId":"` + credential.String() + `"}`
	// Red against the exact predecessor snapshot.
	if insert("scim.user.deactivated", nil, subject, deactivated) == nil {
		t.Fatal("predecessor admits scim.user.deactivated")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh: got %x want %x", got, fresh)
	}
	// The restated constraints are NOT VALID; validating them re-checks every
	// pre-existing row against the new expressions.
	for _, constraint := range []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check", "audit_events_scim_provisioning_check"} {
		if _, err := pool.Exec(ctx, `ALTER TABLE audit_events VALIDATE CONSTRAINT `+constraint); err != nil {
			t.Fatalf("pre-existing audit rows fail %s: %v", constraint, err)
		}
	}
	if err := insert("scim.user.deactivated", nil, subject, deactivated); err != nil {
		t.Fatalf("migrated database refuses scim.user.deactivated: %v", err)
	}
	// Predecessor behaviour for existing events is unchanged.
	if insert("user.role.changed", nil, subject, `{}`) == nil {
		t.Fatal("user.role.changed without an actor is admitted after the step")
	}
	if insert("credential.registered", owner, credential, `{"kind":"passkey","x":1}`) == nil {
		t.Fatal("credential.registered shape loosened by the step")
	}
	var kept int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&kept); err != nil || kept != 6 {
		t.Fatalf("audit rows=%d err=%v, want 6", kept, err)
	}
}
