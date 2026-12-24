package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCredentialRegistrationMigrationPreservesAuditAndClosesCredentialFields(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_credential_registration_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("registration audit migration has no exact predecessor")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("registration migration chain is not contiguous")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	actor, credential := uuid.New(), uuid.New()
	pool := h.MigrationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,occurred_at) VALUES ('foundation.started',clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	insert := func(data string, who, subject any) error {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,data,occurred_at) VALUES ('credential.registered',$1,$2,$3::jsonb,clock_timestamp())`, who, subject, data)
		return err
	}
	// Red against the exact released 116 snapshot, not a fabricated predecessor.
	if insert(`{"kind":"passkey"}`, actor, credential) == nil {
		t.Fatal("predecessor admits credential registration")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh: got %x want %x", got, fresh)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,data,occurred_at) VALUES ('credential.registered',$1,$2,'{"kind":"passkey"}',clock_timestamp())`, actor, credential); err != nil {
		t.Fatalf("a recorded registration is no longer a valid audit event: %v", err)
	}
	for _, data := range []string{`{}`, `null`, `{"kind":null}`, `{"kind":"development"}`, `{"kind":"passkey","credentialId":"sentinel"}`, `{"kind":"passkey","publicKey":"sentinel"}`, `{"kind":"passkey","attestation":"sentinel"}`, `{"kind":"passkey","assertion":"sentinel"}`, `{"kind":"passkey","challenge":"sentinel"}`, `{"kind":"passkey","response":"sentinel"}`, `{"kind":"passkey","label":"sentinel"}`} {
		if insert(data, actor, credential) == nil {
			t.Errorf("registration accepts unclosed metadata %s", data)
		}
	}
	if insert(`{"kind":"passkey"}`, nil, credential) == nil || insert(`{"kind":"passkey"}`, actor, nil) == nil {
		t.Fatal("registration accepts missing actor/subject")
	}
	var kept, registered int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='foundation.started'),count(*) FILTER (WHERE event_type='credential.registered') FROM audit_events`).Scan(&kept, &registered); err != nil || kept != 1 || registered != 1 {
		t.Fatalf("audit persistence kept=%d registration=%d err=%v", kept, registered, err)
	}
	// Unrelated existing auth events retain their exact old shape restrictions.
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,data,occurred_at) VALUES ('credential.disabled',$1,$2,'{"kind":"passkey"}',clock_timestamp())`, actor, credential); err == nil {
		t.Fatal("registration metadata leaked into old audit event")
	}
}
