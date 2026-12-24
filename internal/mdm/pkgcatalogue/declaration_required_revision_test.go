package pkgcatalogue_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// This models the required declaration shape without selecting it as the
// catalogue's required route. Nothing saves, serves or fetches these fixtures.
func TestCatalogueRequiredDeclarationUpdateNeedsCurrentRevisionEvidence(t *testing.T) {
	t.Parallel()
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)
	enrolment, generation := uuid.New(), uuid.New()
	required := "Required"
	bind := func(revision uuid.UUID, configurationID, activationID, installerVersion, appVersion string, published time.Time) pkgcatalogue.DeclaredPackageRevision {
		t.Helper()
		configuration := schema.DeclarationComAppleConfigurationPackage{
			ManifestURL:     "https://example.invalid/manifest.plist",
			InstallBehavior: &schema.DeclarationComAppleConfigurationPackageInstallBehavior{Install: &required},
		}
		activation := schema.DeclarationComAppleActivationSimple{StandardConfigurations: []string{configurationID}}
		if configuration.UninstallBehavior != nil || *configuration.InstallBehavior.Install != "Required" || len(activation.StandardConfigurations) != 1 {
			t.Fatal("fixture must activate one required configuration without requesting removal")
		}
		return pkgcatalogue.DeclaredPackageRevision{
			Revision: revision, Enrolment: enrolment, Generation: generation,
			Configuration: activation.StandardConfigurations[0], Activation: activationID,
			InstallerVersion: installerVersion, AppVersion: appVersion, PublishedAt: published,
		}
	}
	a := bind(uuid.New(), "example.catalogue.required-a", "example.catalogue.required-a.activation", "17", "1.2.3", start)
	// A new immutable package can retain the installer's version while updating
	// the app version. A version match cannot stand in for declaration identity.
	b := bind(uuid.New(), "example.catalogue.required-b", "example.catalogue.required-b.activation", "17", "1.2.4", start.Add(3*time.Second))
	if b.Revision == a.Revision || b.Configuration == a.Configuration || b.Activation == a.Activation {
		t.Fatal("a new revision must not reuse the previous declaration or activation identity")
	}

	installed := func(publication pkgcatalogue.DeclaredPackageRevision, at time.Time) statusfacts.Item {
		t.Helper()
		wire, err := json.Marshal([]map[string]string{{
			"identifier": "com.example.tool.pkg", "declaration-identifier": publication.Configuration,
			"state": "installed", "version": publication.InstallerVersion,
		}})
		if err != nil {
			t.Fatal(err)
		}
		facts, err := statusfacts.Apply(statusfacts.Unreported(), []statusfacts.ItemValue{{Name: "package.list", Value: wire}}, true, uuid.New(), at, []string{"package.list"})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range facts.Items {
			if item.StatusItem == "package.list" && item.State == "reported" {
				return item
			}
		}
		t.Fatal("fixture did not produce a reported package list")
		return statusfacts.Item{}
	}
	inventory := func(version string, at time.Time) pkgcatalogue.Observation {
		return pkgcatalogue.Observation{State: "reported", Version: &version, ObservedAt: &at}
	}
	aInventoryAt := start.Add(2 * time.Second)
	aInventory := inventory(a.AppVersion, aInventoryAt)
	if got := a.Observe(enrolment, generation, installed(a, start.Add(time.Second)), aInventory, aInventoryAt, limits); got.Revision != a.Revision || got.PackageState != "installed" || !got.AppVersionObserved {
		t.Fatalf("revision A did not associate its own package status and later app version: %+v", got)
	}

	bPackageAt, bInventoryAt := start.Add(5*time.Second), start.Add(6*time.Second)
	bInventory := inventory(b.AppVersion, bInventoryAt)
	// This report for A arrives after B was published. Even with B's fresh app
	// version, only the declaration identity separates that report from B.
	lateA := installed(a, start.Add(4*time.Second))
	if got := b.Observe(enrolment, generation, lateA, bInventory, bInventoryAt, limits); got.Revision != b.Revision || got.PackageState != "" || got.AppVersionObserved {
		t.Fatalf("revision B accepted revision A's late status: %+v", got)
	}
	currentB := installed(b, bPackageAt)
	earlierMatch := inventory(b.AppVersion, start.Add(4*time.Second))
	if got := b.Observe(enrolment, generation, currentB, earlierMatch, bInventoryAt, limits); got.Revision != b.Revision || got.PackageState != "installed" || got.AppVersionObserved {
		t.Fatalf("revision B's package status verified an app version observed before that status: %+v", got)
	}
	if got := b.Observe(enrolment, generation, currentB, bInventory, bInventoryAt, limits); got.Revision != b.Revision || got.PackageState != "installed" || !got.AppVersionObserved {
		t.Fatalf("revision B did not associate its own package status and later app version: %+v", got)
	}
}

// Apple documents changing both the manifest's bundle-version and the
// configuration's ServerToken to trigger a declarative package update. Renewing
// a signed manifest URL changes only the token, not the approved revision.
func TestCatalogueRequiredDeclarationUpdateAdvancesInstallerVersionAndToken(t *testing.T) {
	t.Parallel()
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)
	enrolment, generation := uuid.New(), uuid.New()
	required := "Required"
	tokenFor := func(manifestURL string) string {
		t.Helper()
		payload := schema.DeclarationComAppleConfigurationPackage{
			ManifestURL:     manifestURL,
			InstallBehavior: &schema.DeclarationComAppleConfigurationPackageInstallBehavior{Install: &required},
		}
		if payload.UninstallBehavior != nil || *payload.InstallBehavior.Install != "Required" {
			t.Fatal("fixture must set Required install behaviour without requesting removal")
		}
		wire, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(wire)
		return hex.EncodeToString(sum[:])
	}
	tokenA := tokenFor("https://example.invalid/rev-a/manifest.plist?grant=1")
	renewedTokenA := tokenFor("https://example.invalid/rev-a/manifest.plist?grant=2")
	tokenB := tokenFor("https://example.invalid/rev-b/manifest.plist?grant=1")
	if tokenA == renewedTokenA || tokenA == tokenB || renewedTokenA == tokenB {
		t.Fatal("distinct manifest URLs must yield distinct configuration server tokens")
	}
	revA := pkgcatalogue.DeclaredPackageRevision{
		Revision: uuid.New(), Enrolment: enrolment, Generation: generation,
		Configuration: "example.catalogue.required-update-a", Activation: "example.catalogue.required-update-a.activation",
		InstallerVersion: "17", AppVersion: "1.2.3", PublishedAt: start,
	}
	revB := pkgcatalogue.DeclaredPackageRevision{
		Revision: uuid.New(), Enrolment: enrolment, Generation: generation,
		Configuration: "example.catalogue.required-update-b", Activation: "example.catalogue.required-update-b.activation",
		InstallerVersion: "18", AppVersion: "1.2.4", PublishedAt: start.Add(4 * time.Second),
	}
	if revB.InstallerVersion == revA.InstallerVersion || revB.Configuration == revA.Configuration || revB.Activation == revA.Activation {
		t.Fatal("required revision update must advance installer version and bind a fresh declaration pair")
	}
	report := func(declaration, state, version string, at time.Time) statusfacts.Item {
		t.Helper()
		wire, err := json.Marshal([]map[string]string{{
			"identifier": "com.example.tool.pkg", "declaration-identifier": declaration,
			"state": state, "version": version,
		}})
		if err != nil {
			t.Fatal(err)
		}
		facts, err := statusfacts.Apply(statusfacts.Unreported(), []statusfacts.ItemValue{{Name: "package.list", Value: wire}}, true, uuid.New(), at, []string{"package.list"})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range facts.Items {
			if item.StatusItem == "package.list" && item.State == "reported" {
				return item
			}
		}
		t.Fatal("fixture did not produce a reported package list")
		return statusfacts.Item{}
	}
	inventory := func(version string, at time.Time) pkgcatalogue.Observation {
		return pkgcatalogue.Observation{State: "reported", Version: &version, ObservedAt: &at}
	}
	aAt, aInvAt := start.Add(time.Second), start.Add(2*time.Second)
	if got := revA.Observe(enrolment, generation, report(revA.Configuration, "installed", revA.InstallerVersion, aAt), inventory(revA.AppVersion, aInvAt), aInvAt, limits); got.PackageState != "installed" || !got.AppVersionObserved {
		t.Fatalf("revision A did not confirm installer 17 and app 1.2.3: %+v", got)
	}
	// While revision B is installing or failed, matching inventory still does
	// not confirm the revision.
	bProgressAt, bInvAt := start.Add(5*time.Second), start.Add(7*time.Second)
	for _, state := range []string{"installing", "failed"} {
		if got := revB.Observe(enrolment, generation, report(revB.Configuration, state, revB.InstallerVersion, bProgressAt), inventory(revB.AppVersion, bInvAt), bInvAt, limits); got.PackageState != state || got.PackageObservedAt == nil || got.AppVersionObserved {
			t.Fatalf("revision B %s state unexpectedly confirmed app version: %+v", state, got)
		}
	}
	// An installed receipt still naming revision A's installer version ("17")
	// cannot confirm revision B ("18"), even under revision B's identifier.
	bDoneAt := start.Add(6 * time.Second)
	if got := revB.Observe(enrolment, generation, report(revB.Configuration, "installed", revA.InstallerVersion, bDoneAt), inventory(revB.AppVersion, bInvAt), bInvAt, limits); got.PackageState != "installed" || got.AppVersionObserved {
		t.Fatalf("revision B accepted prior installer version %q: %+v", revA.InstallerVersion, got)
	}
	if got := revB.Observe(enrolment, generation, report(revB.Configuration, "installed", revB.InstallerVersion, bDoneAt), inventory(revB.AppVersion, bInvAt), bInvAt, limits); got.Revision != revB.Revision || got.PackageState != "installed" || !got.AppVersionObserved {
		t.Fatalf("revision B did not confirm installer 18 and later app 1.2.4: %+v", got)
	}
}
