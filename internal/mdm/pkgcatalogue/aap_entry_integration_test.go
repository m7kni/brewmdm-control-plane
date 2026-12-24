package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// The rollout knows App Auto-Patch by its build. An entry that compared the
// short version would be approved and never sent, however it was added.
func TestAppAutoPatchEntryComparesTheBuild(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	pin := aaprelease.Pinned()
	publisher, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: pin.PublisherTeam})
	if err != nil {
		t.Fatal(err)
	}
	store, err := pkgcatalogue.NewStore(f.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := f.service.EnableAdmission(store, publisher.Policy()); err != nil {
		t.Fatal(err)
	}
	// The fixture's signers are shared, so this publisher signs for itself.
	p := flatpkgtest.Default()
	p.Identifier, p.BundleID = pin.InstallerIdentifier, pin.BundleIdentifier
	p.Version, p.ShortVersion, p.BundleVersion = pin.Version+"."+pin.Build, pin.Version, pin.Build
	raw, _, err := publisher.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	input := pkgcatalogue.PackageIntake{DisplayName: "App Auto-Patch", SHA256: sha256.Sum256(raw),
		Target: flatpkg.Target{BundleIdentifier: pin.BundleIdentifier, VersionField: flatpkg.ShortVersionField}}
	item, created, err := f.service.CreateItemFromPackage(f.ctx, f.owner, input, bytes.NewReader(raw))
	if err != nil || !created {
		t.Fatalf("create from package = created=%t, %v", created, err)
	}
	if item.TargetVersionField != flatpkg.BundleVersionField {
		t.Fatalf("version field = %q, want the build", item.TargetVersionField)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE item_id=$1 AND target_version=$2`, uuid.MustParse(item.ID), pin.Build); n != 1 {
		t.Fatalf("revisions that record the build = %d, want 1", n)
	}
	// The same request without a package, replayed with either field, is the
	// same entry.
	again, created, err := f.service.CreateItem(f.ctx, f.owner, pkgcatalogue.ItemInput{DisplayName: "App Auto-Patch",
		InstallerIdentifier: pin.InstallerIdentifier, PublisherTeamID: pin.PublisherTeam,
		TargetBundleIdentifier: pin.BundleIdentifier, TargetVersionField: flatpkg.ShortVersionField})
	if err != nil || created || again.ID != item.ID {
		t.Fatalf("replay = %q created=%t, %v; want %q", again.ID, created, err, item.ID)
	}
}

// A retired entry holds neither the installer nor the app, so it can be added
// again. A live one still holds both.
func TestARetiredAppCanBeAddedAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	first := f.item(t)
	if _, err := f.service.RetireItem(f.ctx, f.owner, first); err != nil {
		t.Fatal(err)
	}
	second := f.item(t)
	if second == first {
		t.Fatal("the retired entry was returned")
	}
	if again := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_items WHERE installer_identifier=$1`, toolItem.InstallerIdentifier); again != 2 {
		t.Fatalf("entries = %d, want the retired one and the new one", again)
	}
}

func TestARetiredInstallerIdentifierCanBecomeDefinitions(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	_, entries := reviewDefinitions(f)
	if _, err := f.service.RetireItem(f.ctx, f.owner, f.item(t)); err != nil {
		t.Fatal(err)
	}
	raw := f.build(t, "trusted", func(p *flatpkgtest.Package) {
		p.Identifier, p.OmitBundle, p.Payload = toolItem.InstallerIdentifier, true, flatpkgtest.FilesPayload(entries...)
	})
	if _, created, err := f.service.AdmitDefinitions(f.ctx, f.owner, bytes.NewReader(raw), int64(len(raw)), nil); err != nil || !created {
		t.Fatalf("admit = created=%t, %v", created, err)
	}
}
