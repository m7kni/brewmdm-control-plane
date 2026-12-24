package schema_test

import (
	"bytes"
	"slices"
	"testing"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	appsBooksUsersStep        = "293"
	appsBooksUsersPredecessor = "13715552ce75ee74531f568134ad58656c39abf68617456cf347bd1ea806f323"
)

// The registered Apps and Books users (#4395) start empty: an upgrade registers
// nobody until the management app is assigned.
func TestAppsBooksUsersMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == appsBooksUsersStep })
	if index < 1 || current.Steps[index].FromDigest != appsBooksUsersPredecessor {
		t.Fatalf("missing Apps and Books users transition %s", appsBooksUsersStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var rows int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_apps_books_users`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("registered users after the upgrade = %d, err=%v", rows, err)
	}
}
