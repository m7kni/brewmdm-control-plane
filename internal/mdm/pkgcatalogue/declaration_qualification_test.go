package pkgcatalogue_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func TestCatalogueRequiredUpdateUsesPrivateSignedDelivery(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	revision := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	f.promote(t, revision)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFollowApproved, "")
	f.reconcile(t)
	f.answerInventory(t, e, apps(tool(f.first.TargetVersion)))
	if got := f.reconcile(t); got.Queued != 1 {
		t.Fatalf("want one required revision update: %+v", got)
	}
	got := f.target(t, e).LatestAttempt
	if got == nil || got.RevisionID != revision.ID || got.Reason != "update" {
		t.Fatalf("command did not bind the required revision update: %+v", got)
	}
	install, manifest := f.sent(t, e)
	f.fetched(t, manifest, revision)
	f.answer(t, e, install, nil)
	if got := f.target(t, e); got.State != pkgcatalogue.StateAcknowledged {
		t.Fatalf("install acknowledgement is not a version observation: %+v", got)
	}
	verify, _ := f.next(t, e)
	f.answer(t, e, verify, apps(tool(revision.TargetVersion)))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified || got.Observation.Version == nil || *got.Observation.Version != revision.TargetVersion {
		t.Fatalf("required update was not verified by fresh inventory: %+v", got)
	}
}

func TestCataloguePackageRoutePrerequisites(t *testing.T) {
	t.Parallel()
	eligible := pkgcatalogue.OptionalPackagePrerequisites{
		Target:       schema.Target{Platform: "macos", ModelFamily: "Mac", OS: "macOS", OSVersion: "26.4", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true},
		Capabilities: declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.package"],"activations":["com.apple.activation.simple"]}}}`)),
		DDMEnabled:   true, PinnedApprovalFreeOffer: true, ManagementAppAvailable: true, PrivateDeliveryReady: true,
	}
	for _, check := range []struct {
		name, route, reason string
		change              func(*pkgcatalogue.OptionalPackagePrerequisites)
	}{
		{"eligible", "system-view", "", func(*pkgcatalogue.OptionalPackagePrerequisites) {}},
		{"unsupported", "companion", "unsupported-target", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.Target.OSVersion = "15.0" }},
		{"declaration supported without package view", "companion", "management-app-unavailable", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.Target.OSVersion = "26.3" }},
		{"unsupervised", "companion", "supervision-unconfirmed", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.Target.Supervised = false }},
		{"unknown supervision", "companion", "supervision-unconfirmed", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.Target.SupervisionKnown = false }},
		{"user channel", "companion", "unsupported-target", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.Target.Channel = "user" }},
		{"non-macos platform", "companion", "unsupported-target", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.Target.OS = "iOS" }},
		{"ddm disabled", "companion", "declaration-unavailable", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.DDMEnabled = false }},
		{"package configuration not advertised", "companion", "declaration-unavailable", func(in *pkgcatalogue.OptionalPackagePrerequisites) {
			in.Capabilities = declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":[],"activations":["com.apple.activation.simple"]}}}`))
		}},
		{"simple activation not advertised", "companion", "declaration-unavailable", func(in *pkgcatalogue.OptionalPackagePrerequisites) {
			in.Capabilities = declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.package"],"activations":[]}}}`))
		}},
		{"approval required", "companion", "offer-not-eligible", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.PinnedApprovalFreeOffer = false }},
		{"management app unavailable", "companion", "management-app-unavailable", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.ManagementAppAvailable = false }},
		{"no private publication", "companion", "private-delivery-unavailable", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.PrivateDeliveryReady = false }},
		{"standing assignment", "required-command", "", func(in *pkgcatalogue.OptionalPackagePrerequisites) { in.RequiredAssignment = true }},
		{"standing assignment without simple activation", "required-command", "", func(in *pkgcatalogue.OptionalPackagePrerequisites) {
			in.RequiredAssignment = true
			in.Capabilities = declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.package"],"activations":[]}}}`))
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			in := eligible
			check.change(&in)
			if route, reason := pkgcatalogue.QualifyPackageRoute(in); route != check.route || reason != check.reason {
				t.Fatalf("route = %q (%q), want %q (%q)", route, reason, check.route, check.reason)
			}
		})
	}
}

func TestCatalogueOptionalPackageProgressNeedsExactRevisionAndFreshApp(t *testing.T) {
	t.Parallel()
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// An inert declaration pair. The manifest is not fetched; the command
	// fixture above is the one that exercises private signed delivery.
	var configuration struct {
		Identifier string
		Payload    schema.DeclarationComAppleConfigurationPackage
	}
	if err := json.Unmarshal([]byte(`{"Identifier":"example.catalogue.revision-a","Payload":{"ManifestURL":"https://example.invalid/manifest.plist","InstallBehavior":{"Install":"Optional"}}}`), &configuration); err != nil {
		t.Fatal(err)
	}
	var activation struct {
		Identifier string
		Payload    schema.DeclarationComAppleActivationSimple
	}
	if err := json.Unmarshal([]byte(`{"Identifier":"example.catalogue.revision-a.activation","Payload":{"StandardConfigurations":["example.catalogue.revision-a"]}}`), &activation); err != nil {
		t.Fatal(err)
	}
	if len(activation.Payload.StandardConfigurations) != 1 || activation.Payload.StandardConfigurations[0] != configuration.Identifier ||
		configuration.Payload.InstallBehavior == nil || configuration.Payload.InstallBehavior.Install == nil ||
		*configuration.Payload.InstallBehavior.Install != "Optional" || configuration.Payload.UninstallBehavior != nil {
		t.Fatal("fixture must offer the selected package without automatic install or uninstall")
	}
	wire, err := json.Marshal(configuration.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(wire, &payload); err != nil {
		t.Fatal(err)
	}
	behaviour, _ := payload["InstallBehavior"].(map[string]any)
	if got := behaviour["Install"]; got != "Optional" {
		t.Fatalf("encoded InstallBehavior.Install = %v, want explicit Optional", got)
	}
	published := time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)
	packageAt, inventoryAt := published.Add(time.Second), published.Add(2*time.Second)
	intent := pkgcatalogue.DeclaredPackageRevision{
		Revision: uuid.New(), Enrolment: uuid.New(), Generation: uuid.New(), Configuration: configuration.Identifier, Activation: activation.Identifier,
		InstallerVersion: "17", AppVersion: "1.2.4", PublishedAt: published,
	}
	app := pkgcatalogue.Observation{State: "reported", Version: &intent.AppVersion, ObservedAt: &inventoryAt}
	project := func(body string, at time.Time, full bool) statusfacts.Item {
		t.Helper()
		facts, err := statusfacts.Apply(statusfacts.Unreported(), []statusfacts.ItemValue{{Name: "package.list", Value: json.RawMessage(body)}}, full, uuid.New(), at, []string{"package.list"})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range facts.Items {
			if item.StatusItem == "package.list" {
				return item
			}
		}
		t.Fatal("fixture contains no package status item")
		return statusfacts.Item{}
	}
	status := func(body string, at time.Time) statusfacts.Item { return project(body, at, true) }
	const offered = `[{"identifier":"com.example.tool.pkg","declaration-identifier":"example.catalogue.revision-a","state":"optional"}]`
	const installing = `[{"identifier":"com.example.tool.pkg","declaration-identifier":"example.catalogue.revision-a","state":"installing","version":"17"}]`
	const failed = `[{"identifier":"com.example.tool.pkg","declaration-identifier":"example.catalogue.revision-a","state":"failed","version":"17"}]`
	const installed = `[{"identifier":"com.example.tool.pkg","declaration-identifier":"example.catalogue.revision-a","state":"installed","version":"17"}]`
	if got := intent.Observe(intent.Enrolment, intent.Generation, status(offered, packageAt), app, inventoryAt, limits); got.Revision != intent.Revision || got.PackageState != "optional" || got.AppVersionObserved {
		t.Fatalf("optional status is not installed evidence: %+v", got)
	}
	for _, nonInstalled := range []struct {
		state, body string
	}{
		{"installing", installing},
		{"failed", failed},
	} {
		if got := intent.Observe(intent.Enrolment, intent.Generation, status(nonInstalled.body, packageAt), app, inventoryAt, limits); got.Revision != intent.Revision || got.PackageState != nonInstalled.state || got.PackageObservedAt == nil || !got.PackageObservedAt.Equal(packageAt) || got.AppVersionObserved {
			t.Fatalf("%s status must report package progress without confirming app version: %+v", nonInstalled.state, got)
		}
	}
	if got := intent.Observe(intent.Enrolment, intent.Generation, status(installed, packageAt), app, inventoryAt, limits); got.Revision != intent.Revision || got.PackageState != "installed" || !got.AppVersionObserved {
		t.Fatalf("same-revision status plus later inventory should confirm the app version: %+v", got)
	}
	increment := installed[:len(installed)-1] + `,{"identifier":"","_removed":true}]`
	if got := intent.Observe(intent.Enrolment, intent.Generation, project(increment, packageAt, false), app, inventoryAt, limits); got.PackageState != "installed" || !got.AppVersionObserved {
		t.Fatalf("empty removal hid the installed catalogue revision: %+v", got)
	}
	// An installed receipt and fresh inventory must each match their own
	// version. Matching either one alone does not confirm this publication.
	const otherReceipt = `[{"identifier":"com.example.tool.pkg","declaration-identifier":"example.catalogue.revision-a","state":"installed","version":"16"}]`
	if got := intent.Observe(intent.Enrolment, intent.Generation, status(otherReceipt, packageAt), app, inventoryAt, limits); got.Revision != intent.Revision || got.PackageState != "installed" || got.AppVersionObserved {
		t.Fatalf("the expected app version hid a different installer version: %+v", got)
	}
	otherVersion := "1.2.3"
	otherApp := pkgcatalogue.Observation{State: "reported", Version: &otherVersion, ObservedAt: &inventoryAt}
	if got := intent.Observe(intent.Enrolment, intent.Generation, status(installed, packageAt), otherApp, inventoryAt, limits); got.Revision != intent.Revision || got.PackageState != "installed" || got.AppVersionObserved {
		t.Fatalf("the expected installer version hid a different observed app version: %+v", got)
	}
	stale := app
	stale.ObservedAt = &published
	if got := intent.Observe(intent.Enrolment, intent.Generation, status(installed, packageAt), stale, inventoryAt, limits); got.AppVersionObserved {
		t.Fatal("pre-publication app inventory was treated as fresh")
	}
	aged := inventoryAt.Add(limits.InventoryFreshness + time.Second)
	if got := intent.Observe(intent.Enrolment, intent.Generation, status(installed, packageAt), app, aged, limits); got.AppVersionObserved {
		t.Fatal("aged app inventory was treated as fresh")
	}
	replacement := intent
	replacement.Revision, replacement.Configuration = uuid.New(), "example.catalogue.revision-b"
	if got := replacement.Observe(intent.Enrolment, intent.Generation, status(installed, packageAt), app, inventoryAt, limits); got.PackageState != "" || got.AppVersionObserved {
		t.Fatal("prior declaration was presented as evidence for another immutable revision")
	}
	if got := intent.Observe(intent.Enrolment, uuid.New(), status(installed, packageAt), app, inventoryAt, limits); got.PackageState != "" || got.AppVersionObserved {
		t.Fatal("previous-generation status was presented as current evidence")
	}
	if got := intent.Observe(uuid.New(), intent.Generation, status(installed, packageAt), app, inventoryAt, limits); got.PackageState != "" || got.AppVersionObserved {
		t.Fatal("another enrolment's package status was presented as current evidence")
	}
}
