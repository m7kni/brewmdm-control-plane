package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A new Mac installs the widest release an Owner is rolling out, and never a
// halted one or one whose bytes are not stored.
func TestInstallPackageOffersTheWidestLiveRelease(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	rollouts := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	packages := newTestPackageService(t, harness)
	if _, err := packages.InstallPackage(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no release = %v, want not found", err)
	}
	release := func(version string, contents []byte) string {
		t.Helper()
		manifests := packageManifests(t, version, contents)
		created, err := rollouts.CreateRelease(ctx, owner, VariantTest, manifests)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []SignedManifest{manifests.Canary, manifests.Early, manifests.Broad} {
			if err := packages.StorePackage(ctx, owner, packageManifest(t, raw).ManifestID, bytes.NewReader(contents)); err != nil {
				t.Fatal(err)
			}
		}
		return created.ID
	}
	set := func(id, ring, state string) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, "UPDATE endpoint_update_rollout_rings SET state=$3 WHERE release_id=$1 AND ring=$2", id, ring, state); err != nil {
			t.Fatal(err)
		}
	}
	wide := release("7.0.0", []byte("wide release"))
	if _, err := rollouts.Halt(ctx, owner, wide); err != nil {
		t.Fatal(err)
	}
	narrow := release("8.0.0", []byte("narrow release"))
	// Only one release rolls out at a time; reopening the first in place leaves
	// two to choose between.
	if _, err := harness.MigrationPool().Exec(ctx, "UPDATE endpoint_update_releases SET halted_at=NULL WHERE id=$1", wide); err != nil {
		t.Fatal(err)
	}
	for _, ring := range []string{"canary", "early", "broad"} {
		set(wide, ring, "active")
		set(narrow, ring, "pending")
	}
	set(narrow, "canary", "active")
	value, err := packages.InstallPackage(ctx)
	if err != nil || value.Version != "7.0.0" || value.Variant != "test" || value.SHA256 != sha256.Sum256([]byte("wide release")) {
		t.Fatalf("install package = %+v, %v", value, err)
	}
	download, err := packages.OpenInstallPackage(ctx, value)
	if err != nil {
		t.Fatal(err)
	}
	assertPackageDownload(t, download, []byte("wide release"))
	if _, err := harness.MigrationPool().Exec(ctx, "UPDATE endpoint_update_releases SET halted_at=clock_timestamp() WHERE id=$1", wide); err != nil {
		t.Fatal(err)
	}
	if value, err := packages.InstallPackage(ctx); err != nil || value.Version != "8.0.0" {
		t.Fatalf("after a halt = %+v, %v", value, err)
	}
	set(narrow, "canary", "halted")
	if _, err := packages.InstallPackage(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no live release = %v, want not found", err)
	}
}
