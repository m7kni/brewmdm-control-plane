package policyassignmentstate

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestReadDistinguishesNoPolicyFromAssignedUnappliedAndApplied(t *testing.T) {
	ctx := context.Background()
	h := startSchema(t)
	session := seedSession(ctx, t, h)
	noPolicy := seedEndpoint(ctx, t, h, session.UserID, "no policy")
	unapplied := seedEndpoint(ctx, t, h, session.UserID, "unapplied")
	applied := seedEndpoint(ctx, t, h, session.UserID, "applied")
	seedBaseline(ctx, t, h, session.UserID, 1)
	seedBaseline(ctx, t, h, session.UserID, 2)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=1, active_signing_epoch=1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	// The no-policy endpoint is explicitly excluded from the active fleet baseline.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,endpoint_id,activated_at) VALUES(1,'device',$1,clock_timestamp()) ON CONFLICT DO NOTHING`, unapplied); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,clock_timestamp()),($2,1,2,clock_timestamp())`, unapplied, applied); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO policy_application_acknowledgements(acknowledgement_id,endpoint_id,effective_revision,outcome,reason,occurred_at_wire,occurred_at,received_at) VALUES($1,$2,1,'applied',NULL,'2026-08-28T00:00:00Z',clock_timestamp(),clock_timestamp())`, uuid.New(), applied); err != nil {
		t.Fatal(err)
	}
	// Reset fleet fallback after using it to create a real selected baseline.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=0 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,endpoint_id,activated_at) VALUES(2,'device',$1,clock_timestamp()) ON CONFLICT DO NOTHING`, applied); err != nil {
		t.Fatal(err)
	}

	got, err := NewService(h.ApplicationPool()).Read(ctx, session, []string{noPolicy, unapplied, applied})
	if err != nil {
		t.Fatal(err)
	}
	if got.NoPolicyAssignedCount != 1 {
		t.Fatalf("no-policy count=%d, want 1", got.NoPolicyAssignedCount)
	}
	want := map[string]State{noPolicy: NoPolicyAssigned, unapplied: PolicyAssignedNotApplied, applied: PolicyApplied}
	if len(got.Items) != len(want) {
		t.Fatalf("items=%#v", got.Items)
	}
	for _, item := range got.Items {
		if want[item.EndpointID] != item.State {
			t.Fatalf("item=%#v want=%q", item, want[item.EndpointID])
		}
	}
}

func startSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !fs.ValidPath(entry.Name()) || len(entry.Name()) < 5 || entry.Name()[len(entry.Name())-4:] != ".sql" {
			continue
		}
		data, err := os.ReadFile("../../db/schema/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedSession(ctx context.Context, t *testing.T, h *testdb.Harness) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	digest := sha256.Sum256([]byte(sessionID))
	csrf := sha256.Sum256([]byte("csrf-" + sessionID))
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sessionID, userID, digest[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedEndpoint(ctx context.Context, t *testing.T, h *testdb.Harness, owner, name string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, id, name, owner); err != nil {
		t.Fatal(err)
	}
	return id
}

func seedBaseline(ctx context.Context, t *testing.T, h *testdb.Harness, owner string, revision int) {
	t.Helper()
	var instance uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	if revision == 1 {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) VALUES(1,$1,decode(repeat('01',65),'hex'),decode(repeat('02',32),'hex'),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',clock_timestamp())`, instance); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,$2,$3,clock_timestamp(),1,'x',decode(repeat('06',32),'hex'))`, uuid.New(), revision, owner); err != nil {
		t.Fatal(err)
	}
}

var _ = time.Second
