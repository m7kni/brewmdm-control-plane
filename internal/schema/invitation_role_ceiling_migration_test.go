package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

const invitationInsertSQL = `INSERT INTO invitations (
    token_digest, invited_role, created_by_owner_user_id, email_identity_id,
    email_blind_index_version, email_blind_index, email_nonce, email_ciphertext, email_tag,
    created_at, expires_at
) VALUES (
    sha256(convert_to($1::text, 'UTF8')), $2, $3, gen_random_uuid(),
    1, sha256(convert_to($1::text || '-index', 'UTF8')), '\x000000000000000000000000'::bytea, '\x01'::bytea, '\x00000000000000000000000000000000'::bytea,
    clock_timestamp(), clock_timestamp() + interval '1 hour'
)`

// The invitation role ceiling step is located by content, not by its ledger
// id, so a compose-time renumbering keeps this proof. It starts at its exact
// predecessor, matches a fresh install, leaves an Admin-created Owner
// invitation written before it in place (acceptance refuses it, the trigger
// does not rewrite history), refuses a new one, and closes the refusal audit
// shapes.
func TestInvitationRoleCeilingMigrationExtendsExactPredecessor(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("CREATE FUNCTION enforce_invitation_creator_role_ceiling()")
	index := -1
	for i := range current.Steps {
		if i == 0 {
			continue
		}
		before, after := fpSnapshotSource(t, current, i), current
		if i+1 < len(current.Steps) {
			after = fpSnapshotSource(t, current, i+1)
		}
		if !bytes.Contains(before.SQL, []byte("enforce_invitation_creator_role_ceiling")) && bytes.Contains(after.SQL, marker) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable step introduces the invitation role ceiling")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if current.Steps[index-1].ToDigest != prior.HexDigest() || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("invitation role ceiling step does not chain from its exact predecessor")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	var admin uuid.UUID
	if err = h.MigrationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('admin', 'active') RETURNING id`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(ctx, invitationInsertSQL, "before-the-ceiling", "owner", admin); err != nil {
		t.Fatalf("the predecessor refused an Admin-created Owner invitation: %v", err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated invitation role ceiling catalog differs from a fresh install")
	}

	var kept int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM invitations WHERE invited_role = 'owner' AND created_by_owner_user_id = $1`, admin).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("pre-existing Admin-created Owner invitation survived the step = %d, %v", kept, err)
	}
	_, err = h.ApplicationPool().Exec(ctx, invitationInsertSQL, "after-the-ceiling", "owner", admin)
	if pgErr := new(pgconn.PgError); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("Admin-created Owner invitation after the step = %v, want check_violation", err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, invitationInsertSQL, "after-the-ceiling-operator", "operator", admin); err != nil {
		t.Fatalf("Admin-created Operator invitation after the step = %v", err)
	}

	var triggers int
	var executable bool
	if err = h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_trigger WHERE tgname = 'invitations_enforce_creator_role_ceiling' AND tgrelid = 'invitations'::regclass AND tgfoid = 'enforce_invitation_creator_role_ceiling()'::regprocedure AND tgenabled = 'O'),
 has_function_privilege('brewmdm_app', 'enforce_invitation_creator_role_ceiling()', 'EXECUTE')`).Scan(&triggers, &executable); err != nil || triggers != 1 || executable {
		t.Fatalf("ceiling trigger installed=%d application EXECUTE=%v: %v", triggers, executable, err)
	}
	var refusal string
	if err = h.MigrationPool().QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'audit_events_invitation_refusal_check' AND conrelid = 'audit_events'::regclass`).Scan(&refusal); err != nil {
		t.Fatal("invitation refusal audit constraint is absent", err)
	}
	if !bytes.Contains([]byte(refusal), []byte("invitation.create-refused")) || !bytes.Contains([]byte(refusal), []byte("invitation.acceptance-refused")) || !bytes.Contains([]byte(refusal), []byte("creator-inactive")) || !bytes.Contains([]byte(refusal), []byte("owner-step-up")) {
		t.Fatalf("invitation refusal audit constraint does not close both events and their reasons: %s", refusal)
	}
}
