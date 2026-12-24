package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Unlike executing extracted SQL, this proof enters the production runner at
// the exact immutable044 digest, checks the045 ledger, application-role trigger
// behavior and fresh/migrated catalogue equivalence, and retains custody rows.
func TestFleetConfigurationRevisionMigration045Composition(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "045" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "044" {
		t.Fatal("045 requires immutable044 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const from = "0c1c4fc3dbc3f30ebc830f1820313250189fda3f6c913ccea298dd342500b381"
	if prior.HexDigest() != from || current.Steps[index].FromDigest != from {
		t.Fatal("045 predecessor differs from exact044")
	}
	if target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("045 target mismatch")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	user, brewfile := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user)
	exec(`INSERT INTO brewfiles(id,name,source,source_digest,authoritative,created_by_user_id,created_at,updated_at) VALUES($1,'Retained',$2,$3,false,$4,now(),now())`, brewfile, []byte("brew \"git\"\n"), make([]byte, 32), user)
	var before string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(b)::text FROM brewfiles b WHERE id=$1`, brewfile).Scan(&before); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	fpAssertCustodyAndBindings(ctx, t, h, fixture)
	var after string
	var revision int64
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT (to_jsonb(b)-'configuration_revision')::text,configuration_revision FROM brewfiles b WHERE id=$1`, brewfile).Scan(&after, &revision); err != nil || before != after || revision != 1 {
		t.Fatalf("baseline/preserved author state revision=%d err=%v", revision, err)
	}
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migration045 catalogue differs from fresh exact045 target")
	}
	var ledger int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='045' AND from_digest=$1 AND to_digest=$2`, prior.HexDigest(), target.HexDigest()).Scan(&ledger); err != nil || ledger != 1 {
		t.Fatalf("exact045 ledger=%d err=%v", ledger, err)
	}
	// These writes use only the normal application role, not the migration owner.
	exec(`UPDATE brewfiles SET name='Updated author configuration' WHERE id=$1`, brewfile)
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT configuration_revision FROM brewfiles WHERE id=$1`, brewfile).Scan(&revision); err != nil || revision != 2 {
		t.Fatalf("application author update revision=%d err=%v", revision, err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE brewfiles SET configuration_revision=configuration_revision+1 WHERE id=$1`, brewfile); err == nil {
		t.Fatal("application caller changed database-maintained revision")
	}
	var role string
	var super, createRole bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT current_user,rolsuper,rolcreaterole FROM pg_roles WHERE rolname=current_user`).Scan(&role, &super, &createRole); err != nil || super || createRole {
		t.Fatalf("application role=%s super=%t createRole=%t err=%v", role, super, createRole, err)
	}
	t.Logf("exact044 ->045 ledger=%d; custody retained; application role=%s author revision=%d; fresh/migrated catalogue equal", ledger, role, revision)
}
