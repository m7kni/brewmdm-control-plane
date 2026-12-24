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

// The proof enters the production runner at the exact immutable045 digest,
// walks immutable046 forward, and checks its ledger, fresh/migrated catalogue
// equivalence, retained custody and declarations, and the new origin guard.
func TestAgentPackageMigration046Composition(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "046" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "045" {
		t.Fatal("046 requires immutable045 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const from = "07f8ad6ee2afe96e2f326250b631d69efe89aa36f04d122c786a3d733a5f7609"
	if prior.HexDigest() != from || current.Steps[index].FromDigest != from || current.Steps[index-1].ToDigest != from {
		t.Fatal("046 predecessor differs from exact045")
	}
	if target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("046 target mismatch")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	owner := h.MigrationPool()
	operator := uuid.New()
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier,origin) VALUES ($1,'configuration','com.apple.configuration.package',$2,'operator')`, operator, "com.example.package."+operator.String()); err != nil {
		t.Fatal(err)
	}
	declaration := func() string {
		t.Helper()
		var raw string
		if err := owner.QueryRow(ctx, `SELECT to_jsonb(d)::text FROM mdm_declarations d WHERE id=$1`, operator).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := declaration()
	fpApply(ctx, t, h, target)
	fpAssertCustodyAndBindings(ctx, t, h, fixture)
	if before != declaration() {
		t.Fatal("migration046 altered a retained operator declaration")
	}
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migration046 catalogue differs from fresh exact046 target")
	}
	var ledger int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='046' AND from_digest=$1 AND to_digest=$2`, prior.HexDigest(), target.HexDigest()).Scan(&ledger); err != nil || ledger != 1 {
		t.Fatalf("exact046 ledger=%d err=%v", ledger, err)
	}
	insert := func(identifier, origin, declarationType string) error {
		_, err := owner.Exec(ctx, `INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier,origin) VALUES ($1,'configuration',$2,$3,$4)`, uuid.New(), declarationType, identifier, origin)
		return err
	}
	refused := func(name string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("%s: want check violation, got %v", name, err)
		}
	}
	refused("agent origin outside agent namespace", insert("com.example.package."+uuid.NewString(), "agent_package", "com.apple.configuration.package"))
	refused("operator inside agent namespace", insert("app.brewmdm.agent-package."+uuid.NewString(), "operator", "com.apple.configuration.package"))
	refused("agent origin with foreign type", insert("app.brewmdm.agent-package."+uuid.NewString(), "agent_package", "com.apple.configuration.legacy"))
	if err = insert("app.brewmdm.agent-package."+uuid.NewString(), "agent_package", "com.apple.configuration.package"); err != nil {
		t.Fatalf("agent package declaration refused after 046: %v", err)
	}
	t.Logf("exact045 ->046 ledger=%d; custody and operator declaration retained; fresh/migrated catalogue equal", ledger)
}
