package pkgcatalogue_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/micromdm/plist"
)

func TestOptionalOfferWaitsForEnrolmentBeforeGroupLease(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	e := f.mac(t, 8191)
	f.optionalDevice(t, declarative.NewPostgresEngine(f.h.ApplicationPool(), false), e)
	input := pkgcatalogue.OfferInput{GroupID: f.groupOf(t, e).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: e.String()}

	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	edit, err := f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = edit.Rollback(f.ctx) }()
	if _, err := mdm.LockTargetMutationScope(ctx, edit, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{e}}); err != nil {
		t.Fatal(err)
	}
	published := make(chan error, 1)
	go func() {
		_, _, err := f.service.SetSelfServiceOffer(ctx, f.owner, f.item, input)
		published <- err
	}()
	for {
		var waiting bool
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, edit.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-published:
			t.Fatalf("offer finished before the enrolment was released: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	// The native edit must still be able to read the group rules.
	if err := secrettarget.LockGroupDelivery(ctx, edit); err != nil {
		t.Fatal(err)
	}
	if err := edit.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-published; err != nil {
		t.Fatalf("publish offer after edit: %v", err)
	}
}

func TestOptionalOfferRejectsMacBelowSystemViewFloor(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	selected := f.mac(t, 8191)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false)
	f.optionalDevice(t, engine, selected)
	// The declaration is supported on this Mac, but Apple's package view is not.
	f.setOptionalMacVersion(t, selected, "26.3")
	input := pkgcatalogue.OfferInput{GroupID: f.groupOf(t, selected).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: selected.String()}
	if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); created || !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Errorf("native offer below the system view floor: created=%v, err=%v, want conflict", created, err)
	}
	if offers, err := f.service.ReadSelfServiceOffers(f.ctx, f.owner, f.item, uuid.Nil); err != nil || len(offers.Items) != 0 {
		t.Fatalf("refused publication left an offer: count=%d, err=%v", len(offers.Items), err)
	}
}

func TestOptionalOfferRejectsUnsupervisedAndUnsupportedTargets(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) uuid.UUID
	}{
		{
			name: "unsupervised macOS 26.4",
			setup: func(t *testing.T) uuid.UUID {
				e := f.mac(t, 8191)
				f.optionalDevice(t, engine, e)
				f.exec(t, `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, e)
				return e
			},
		},
		{
			name: "supervision unknown macOS 26.4",
			setup: func(t *testing.T) uuid.UUID {
				e := f.mac(t, 8191)
				f.optionalDevice(t, engine, e)
				f.exec(t, `UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, e)
				return e
			},
		},
		{
			name: "unsupported macOS 15.7",
			setup: func(t *testing.T) uuid.UUID {
				e := f.mac(t, 8191)
				f.optionalDevice(t, engine, e)
				f.setOptionalMacVersion(t, e, "15.7")
				return e
			},
		},
		{
			name: "DDM disabled macOS 26.4",
			setup: func(t *testing.T) uuid.UUID {
				e := f.mac(t, 8191)
				f.setOptionalMacVersion(t, e, "26.4")
				return e
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.setup(t)
			input := pkgcatalogue.OfferInput{
				GroupID:               f.groupOf(t, target).String(),
				Approval:              pkgcatalogue.ApprovalNotRequired,
				RevisionID:            f.first.ID,
				VersionPolicy:         pkgcatalogue.PolicyFixed,
				SystemViewEnrolmentID: target.String(),
			}
			if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); created || !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
				t.Errorf("native offer for %s: created=%v, err=%v, want conflict", tc.name, created, err)
			}
		})
	}
	if offers, err := f.service.ReadSelfServiceOffers(f.ctx, f.owner, f.item, uuid.Nil); err != nil || len(offers.Items) != 0 {
		t.Fatalf("refused publications left offers: count=%d, err=%v", len(offers.Items), err)
	}
}

func TestOptionalOfferPublishesOnlyToAuthenticatedSelectedMac(t *testing.T) {
	t.Parallel()
	f, clock := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	selected, other := f.mac(t, 8191), f.mac(t, 8191)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).
		WithStatusSubscriptionsEnabled(true).WithOptionalPackageMaterialiser(f.service)
	selectedRequest := f.optionalDevice(t, engine, selected)
	otherRequest := f.optionalDevice(t, engine, other)
	outOfGroup := f.groupOf(t, other)
	input := pkgcatalogue.OfferInput{GroupID: outOfGroup.String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: selected.String()}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("out-of-group publication = %v, want conflict", err)
	}
	// Both Macs are eligible and group members, but only one is the publication target.
	group := f.groupOf(t, selected, other)
	input.GroupID = group.String()
	competing := f.queueOptionalCompetitor(t, selected)
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("publication beside a queued enterprise install = %v, want conflict", err)
	}
	f.finishOptionalCompetitor(t, selected, competing)
	offer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input)
	if err != nil || !created {
		t.Fatalf("publish native offer: created=%v, err=%v", created, err)
	}
	identifier := declarative.OptionalPackagePrefix + offer.ID
	items := selectedRequest
	items.Endpoint = "declaration-items"
	response, err := engine.Serve(f.ctx, items)
	var manifest declarative.Manifest
	if err != nil || json.Unmarshal(response.Body, &manifest) != nil {
		t.Fatalf("read selected declaration items: %v", err)
	}
	var configurationToken string
	var activationFound bool
	for _, item := range manifest.Declarations.Configurations {
		if item.Identifier == identifier {
			configurationToken = item.ServerToken
		}
	}
	for _, item := range manifest.Declarations.Activations {
		activationFound = activationFound || item.Identifier == identifier+".activation"
	}
	if configurationToken == "" || !activationFound {
		t.Fatal("selected Mac did not receive the optional declaration pair")
	}
	selectedRequest.Endpoint = "declaration/configuration/" + identifier
	otherRequest.Endpoint = selectedRequest.Endpoint
	wrongSigner := selectedRequest
	wrongSigner.SignerCertificateDER = otherRequest.SignerCertificateDER
	for _, request := range []declarative.Request{otherRequest, wrongSigner} {
		response, err := engine.Serve(f.ctx, request)
		if !errors.Is(err, declarative.ErrDeclarationNotFound) || len(response.Body) != 0 {
			t.Fatal("declaration was served outside its authenticated target")
		}
	}
	fetchURL := func(expectedToken string) string {
		t.Helper()
		response, err := engine.Serve(f.ctx, selectedRequest)
		var envelope struct {
			ServerToken string
			Payload     struct {
				ManifestURL     string
				InstallBehavior struct{ Install string }
			}
		}
		if err != nil || json.Unmarshal(response.Body, &envelope) != nil || envelope.Payload.InstallBehavior.Install != "Optional" {
			t.Fatalf("selected Mac did not receive an optional package: %v", err)
		}
		if envelope.ServerToken != expectedToken {
			t.Fatal("declaration response token disagrees with declaration-items")
		}
		return envelope.Payload.ManifestURL
	}
	router, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	get := func(signedURL string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, signedURL, nil))
		return response
	}
	fetchPackage := func(manifestURL string) string {
		t.Helper()
		response := get(manifestURL)
		var document struct {
			Items []struct {
				Assets []struct {
					URL string `plist:"url"`
				} `plist:"assets"`
				Metadata struct {
					Title   string `plist:"title"`
					ID      string `plist:"bundle-identifier"`
					Version string `plist:"bundle-version"`
				} `plist:"metadata"`
			} `plist:"items"`
		}
		if response.Code != http.StatusOK || plist.Unmarshal(response.Body.Bytes(), &document) != nil || len(document.Items) != 1 || len(document.Items[0].Assets) != 1 {
			t.Fatalf("private manifest response = %d, want exactly one asset", response.Code)
		}
		metadata := document.Items[0].Metadata
		if metadata.Title != toolItem.DisplayName {
			t.Fatalf("optional package manifest title = %q, want catalogue display name %q", metadata.Title, toolItem.DisplayName)
		}
		if metadata.ID != toolItem.InstallerIdentifier || metadata.Version != f.first.InstallerVersion {
			t.Fatalf("optional package manifest identity/version = %q/%q, want the pinned installer", metadata.ID, metadata.Version)
		}
		asset := document.Items[0].Assets[0].URL
		pkg := get(asset)
		digest := sha256.Sum256(pkg.Body.Bytes())
		if pkg.Code != http.StatusOK || hex.EncodeToString(digest[:]) != f.first.PackageSHA256 {
			t.Fatalf("private package response = %d, want the pinned package bytes", pkg.Code)
		}
		return asset
	}
	url := fetchURL(configurationToken)
	cachedPackage := fetchPackage(url)
	f.setOptionalMacVersion(t, selected, "26.3")
	for resource, signed := range map[string]string{"manifest": url, "package": cachedPackage} {
		if status := get(signed).Code; status != http.StatusNotFound {
			t.Errorf("cached %s below the system view floor: status=%d, want 404", resource, status)
		}
	}
	if response, err := engine.Serve(f.ctx, selectedRequest); !errors.Is(err, declarative.ErrDeclarationNotFound) || len(response.Body) != 0 {
		t.Errorf("optional configuration below the system view floor: err=%v, want not found and no declaration", err)
	}
	f.setOptionalMacVersion(t, selected, "26.4")
	// A promoted revision must never change the package selected by this offer.
	f.promote(t, f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	}))
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		if err := engine.ReconcileStatusSubscriptions(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	readItems := func() declarative.Manifest {
		t.Helper()
		response, err := engine.Serve(f.ctx, items)
		var listed declarative.Manifest
		if err != nil || json.Unmarshal(response.Body, &listed) != nil {
			t.Fatalf("read declaration items: %v", err)
		}
		return listed
	}
	ageConfiguration := func() {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_declarations SET updated_at=clock_timestamp()-make_interval(secs => $2) WHERE identifier=$1`, identifier, limits.HostedURLLifetime.Seconds()/2); err != nil {
			t.Fatal(err)
		}
	}
	tick()
	if readItems().DeclarationsToken != manifest.DeclarationsToken {
		t.Fatal("sweep rotated a freshly published configuration")
	}
	clock.ahead = limits.HostedURLLifetime / 2
	ageConfiguration()
	if get(url).Code != http.StatusOK || get(cachedPackage).Code != http.StatusOK {
		t.Fatal("cached links expired before the pre-expiry maintenance tick")
	}
	tick()
	var rawCommand []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeclarativeManagement' ORDER BY q.queue_position DESC LIMIT 1`, selected).Scan(&rawCommand); err != nil {
		t.Fatal(err)
	}
	var command struct {
		Command struct{ Data []byte }
	}
	var sync struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if plist.Unmarshal(rawCommand, &command) != nil || json.Unmarshal(command.Command.Data, &sync) != nil ||
		sync.SyncTokens.DeclarationsToken == "" || sync.SyncTokens.DeclarationsToken == manifest.DeclarationsToken {
		t.Fatal("refresh did not queue a sync with a changed declarations token")
	}
	// Follow Apple's token comparison: only re-read the configuration if its
	// identifier is listed with a changed ServerToken.
	refreshedManifest := readItems()
	if refreshedManifest.DeclarationsToken != sync.SyncTokens.DeclarationsToken {
		t.Fatal("refreshed declaration-items does not match the queued sync token")
	}
	if !slices.Equal(refreshedManifest.Declarations.Activations, manifest.Declarations.Activations) {
		t.Fatal("refresh changed activation rather than revising the existing configuration")
	}
	changedURL := func(listed declarative.Manifest, oldToken string) (string, string) {
		t.Helper()
		for _, item := range listed.Declarations.Configurations {
			if item.Identifier == identifier && item.ServerToken != oldToken {
				return fetchURL(item.ServerToken), item.ServerToken
			}
		}
		t.Fatal("client token comparison did not find a new configuration revision")
		return "", ""
	}
	renewed, renewedToken := changedURL(refreshedManifest, configurationToken)
	if renewed == "" || renewed == url {
		t.Fatal("client token comparison did not lead to a fresh manifest URL")
	}
	renewedPackage := fetchPackage(renewed)
	var leaked bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declaration_revisions WHERE payload->>'ManifestURL' IN ($1,$2,$3,$4))`, url, cachedPackage, renewed, renewedPackage).Scan(&leaked); err != nil || leaked {
		t.Fatal("a bearer URL entered declaration storage")
	}
	assertURLsRefused := func(reason string, urls ...string) {
		t.Helper()
		for _, asset := range urls {
			if revoked := get(asset); revoked.Code != http.StatusNotFound {
				t.Fatalf("%s: resource status = %d, want not found", reason, revoked.Code)
			}
		}
	}
	assertURLsRefused("superseded revision", url, cachedPackage)
	tick()
	if readItems().DeclarationsToken != refreshedManifest.DeclarationsToken {
		t.Fatal("repeated maintenance rotated an already renewed declaration")
	}
	if id, kind := f.next(t, selected); kind != "DeclarativeManagement" {
		t.Fatalf("next command = %s, want ordinary DDM sync", kind)
	} else {
		f.answered(t, selected, id, "Acknowledged")
	}
	competing = f.queueOptionalCompetitor(t, selected)
	assertURLsRefused("competing delivery before expiry", renewed, renewedPackage)
	if response, err := engine.Serve(f.ctx, selectedRequest); !errors.Is(err, declarative.ErrDeclarationNotFound) || len(response.Body) != 0 {
		t.Fatal("competing delivery did not block issuance")
	}
	ageConfiguration()
	tick()
	if readItems().DeclarationsToken != refreshedManifest.DeclarationsToken {
		t.Fatal("maintenance rotated a declaration while a competing delivery owned the title")
	}
	clock.ahead += limits.HostedURLLifetime + time.Second
	f.finishOptionalCompetitor(t, selected, competing)
	assertURLsRefused("expired under the same revision", renewed, renewedPackage)
	tick()
	recovered, recoveredToken := changedURL(readItems(), renewedToken)
	fetchPackage(recovered)

	// The manual control can still force a refresh without waiting for age.
	input.RefreshSystemView = true
	if refreshed, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); err != nil || created || refreshed.ID != offer.ID {
		t.Fatalf("refresh existing offer: created=%v, err=%v", created, err)
	}
	manual, _ := changedURL(readItems(), recoveredToken)
	manualPackage := fetchPackage(manual)
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	withdrawn := readItems()
	ageConfiguration()
	tick()
	if readItems().DeclarationsToken != withdrawn.DeclarationsToken {
		t.Fatal("maintenance changed the withdrawn manifest")
	}
	assertURLsRefused("withdrawn publication", manual, manualPackage)
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatal("refresh recreated a withdrawn offer")
	}
	if _, err := engine.Serve(f.ctx, selectedRequest); !errors.Is(err, declarative.ErrDeclarationNotFound) {
		t.Fatal("withdrawn optional offer still served its declaration")
	}
	if f.deliveries(t, selected) != 2 || f.deliveries(t, other) != 0 {
		t.Fatal("optional renewal queued an installer in addition to the two synthetic competing deliveries")
	}
}

func TestOptionalOfferWithholdsDeclarationPairWhenTargetLosesSupport(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	selected := f.mac(t, 8191)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithOptionalPackageMaterialiser(f.service)
	request := f.optionalDevice(t, engine, selected)
	offer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: f.groupOf(t, selected).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: selected.String(),
	})
	if err != nil || !created {
		t.Fatalf("publish native offer: created=%v, err=%v", created, err)
	}
	identifier := declarative.OptionalPackagePrefix + offer.ID
	read := func(endpoint string) (declarative.Response, error) {
		probe := request
		probe.Endpoint, probe.Data = endpoint, nil
		return engine.Serve(f.ctx, probe)
	}
	assertServed := func(t *testing.T, want bool) {
		t.Helper()
		response, err := read("declaration-items")
		var manifest declarative.Manifest
		if err != nil || json.Unmarshal(response.Body, &manifest) != nil {
			t.Fatalf("read declaration-items: %v", err)
		}
		for _, part := range []struct {
			class, identifier string
			items             []declarative.Item
		}{
			{"configuration", identifier, manifest.Declarations.Configurations},
			{"activation", identifier + ".activation", manifest.Declarations.Activations},
		} {
			listed := slices.ContainsFunc(part.items, func(item declarative.Item) bool { return item.Identifier == part.identifier })
			if listed != want {
				t.Errorf("optional %s listed = %v, want %v", part.class, listed, want)
			}
			response, err := read("declaration/" + part.class + "/" + part.identifier)
			if want && (err != nil || len(response.Body) == 0) {
				t.Errorf("read optional %s: expected a declaration, got %v", part.class, err)
			} else if !want && (!errors.Is(err, declarative.ErrDeclarationNotFound) || len(response.Body) != 0) {
				t.Errorf("read optional %s: expected not found and no declaration, got %v", part.class, err)
			}
		}
	}
	assertServed(t, true)
	if t.Failed() {
		return
	}
	t.Run("view unavailable", func(t *testing.T) {
		// The OS still supports the declaration type, but no longer the system view.
		f.setOptionalMacVersion(t, selected, "26.3")
		assertServed(t, false)
	})
	f.setOptionalMacVersion(t, selected, "26.4")
	assertServed(t, true)
	t.Run("package capability lost", func(t *testing.T) {
		request.Data = []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":[]}}}},"Errors":[]}`)
		if _, err := engine.Serve(f.ctx, request); err != nil {
			t.Fatalf("report changed capabilities: %v", err)
		}
		assertServed(t, false)
	})
}

func TestNativeOptionalOfferDoesNotAuthoriseCompanion(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	left := 100
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	selected, other := f.mac(t, 8191), f.mac(t, 8191)
	selectedToken, _ := f.silentMac(t, selected)
	otherToken, _ := f.agentMac(t, other)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithOptionalPackageMaterialiser(f.service)
	f.optionalDevice(t, engine, selected)
	nativeOffer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: f.groupOf(t, selected, other).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: selected.String(),
	})
	if err != nil || !created {
		t.Fatalf("publish optional offer: created=%v, err=%v", created, err)
	}
	if items := f.offered(t, selectedToken); len(items) != 0 {
		t.Fatal("selected Mac could see its native offer in the companion")
	}
	t.Run("catalogue", func(t *testing.T) {
		if items := f.offered(t, otherToken); len(items) != 0 {
			t.Fatal("native-only offer leaked into the other group member's companion catalogue")
		}
	})
	t.Run("submission", func(t *testing.T) {
		_, created, err := f.service.SubmitSelfServiceRequest(f.ctx, otherToken, submission("native-only", "install", nativeOffer))
		if created || !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Fatalf("native-only offer authorised a companion request: created=%v, err=%v", created, err)
		}
		if n := f.deliveries(t, other); n != 0 {
			t.Fatalf("the other Mac got %d enterprise deliveries without a companion offer", n)
		}
	})
	if t.Failed() {
		return
	}

	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(nativeOffer.ID)); err != nil {
		t.Fatal(err)
	}
	// The other Mac never held the declaration. Once the title moves back to
	// the command route it can submit a request under a separate companion
	// offer, with that offer's own approval policy.
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: f.groupOf(t, other).String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired}); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("companion offer under the declaration route = %v, want delivery-route", err)
	}
	f.route(t, pkgcatalogue.RouteCommand)
	companionOffer := f.offer(t, f.groupOf(t, other), pkgcatalogue.ApprovalRequired)
	items := f.offered(t, otherToken)
	if len(items) != 1 || items[0].OfferID != companionOffer.ID || items[0].RevisionID != f.first.ID || items[0].Approval != pkgcatalogue.ApprovalRequired {
		t.Fatal("the other Mac did not get the explicitly approved companion route")
	}
	request, created := f.submit(t, otherToken, companionOffer, "companion-only")
	if !created || request.State != pkgcatalogue.RequestAwaitingApproval || f.deliveries(t, other) != 0 {
		t.Fatal("the explicit companion request did not wait for approval without a delivery")
	}
}

func TestOptionalRenewalFailureDoesNotStarveStatusSubscriptionReconciliation(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	selected := f.mac(t, 8191)
	pool := f.h.MigrationPool()
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).
		WithStatusSubscriptionsEnabled(true).WithOptionalPackageMaterialiser(f.service)
	f.optionalDevice(t, engine, selected)
	offer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: f.groupOf(t, selected).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: selected.String(),
	})
	if err != nil || !created {
		t.Fatalf("publish optional offer: created=%v, err=%v", created, err)
	}
	identifier := declarative.OptionalPackagePrefix + offer.ID
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_declarations SET updated_at=clock_timestamp()-make_interval(secs => $2) WHERE identifier=$1`, identifier, limits.HostedURLLifetime.Seconds()/2)
	type publicationState struct {
		revision uuid.UUID
		token    string
		updated  time.Time
		versions int
	}
	readPublication := func() publicationState {
		t.Helper()
		var state publicationState
		if err := pool.QueryRow(f.ctx, `SELECT r.id,r.server_token,d.updated_at,
 (SELECT count(*) FROM mdm_declaration_revisions WHERE declaration_id=d.id)
 FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.identifier=$1`, identifier).
			Scan(&state.revision, &state.token, &state.updated, &state.versions); err != nil {
			t.Fatal(err)
		}
		return state
	}
	original := readPublication()
	// Simulate a current capability observation whose ordinary manifest evaluation was missed.
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id=$1`, selected, `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.package","com.apple.configuration.management.status-subscriptions"]},"status-items":["device.operating-system.version"]}}`)
	exec(`UPDATE mdm_declaration_status_ingest SET manifest_recompute_failed_at=clock_timestamp() WHERE enrolment_id=$1`, selected)
	// Fail the sync dependency only after renewal has written a new configuration,
	// manifest and queue row. The ordinary sync still uses the original revision.
	// The sequence increment survives rollback, so a skipped renewal cannot pass.
	exec(fmt.Sprintf(`CREATE SEQUENCE test_optional_renewal_sync_attempt;
 GRANT USAGE ON SEQUENCE test_optional_renewal_sync_attempt TO brewmdm_app;
 CREATE FUNCTION test_optional_renewal_sync_failure() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
   IF EXISTS (SELECT 1 FROM mdm_declarations WHERE identifier=TG_ARGV[0] AND current_revision_id<>TG_ARGV[1]::uuid) THEN
     PERFORM nextval('test_optional_renewal_sync_attempt');
     RAISE EXCEPTION 'injected optional renewal sync failure';
   END IF;
   RETURN NEW;
 END $$;
 CREATE TRIGGER test_optional_renewal_sync_failure BEFORE INSERT ON mdm_automatic_declarative_syncs
 FOR EACH ROW EXECUTE FUNCTION test_optional_renewal_sync_failure('%s','%s')`, identifier, original.revision))
	tick := func() {
		t.Helper()
		if count, err := engine.ReconcileStatusSubscriptionsCount(f.ctx); err != nil || count != 1 {
			t.Fatalf("status sweep: enrolments=%d, err=%v", count, err)
		}
	}
	tick()
	var raw []byte
	var missed bool
	if err := pool.QueryRow(f.ctx, `SELECT m.manifest,i.manifest_recompute_failed_at IS NOT NULL
 FROM mdm_enrolment_declaration_manifests m JOIN mdm_declaration_status_ingest i USING (enrolment_id)
 WHERE m.enrolment_id=$1`, selected).Scan(&raw, &missed); err != nil {
		t.Fatal(err)
	}
	var manifest declarative.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	subscription := "com.brewmdm.status-subscriptions." + selected.String()
	findItem := func(items []declarative.Item, id string) string {
		for _, item := range items {
			if item.Identifier == id {
				return item.ServerToken
			}
		}
		return ""
	}
	if n := f.count(t, `SELECT count(*) FROM test_optional_renewal_sync_attempt WHERE is_called`); n != 1 {
		t.Fatal("renewal did not reach the injected sync failure after writing the revision")
	}
	if missed || findItem(manifest.Declarations.Configurations, subscription) == "" || findItem(manifest.Declarations.Activations, subscription+".activation") == "" {
		t.Fatal("optional renewal failure prevented ordinary status-subscription reconciliation")
	}
	if state := readPublication(); state != original || findItem(manifest.Declarations.Configurations, identifier) != original.token {
		t.Fatal("failed renewal changed the optional configuration or kept a partial revision")
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeclarativeManagement'`, selected); n != 1 {
		t.Fatalf("queued DDM syncs = %d, want only the ordinary sync", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_automatic_declarative_sync_coverage c ON c.queue_id=q.id
 WHERE q.enrolment_id=$1 AND q.state='queued' AND c.declarations_token=$2`, selected, manifest.DeclarationsToken); n != 1 {
		t.Fatal("ordinary manifest was not covered by the queued sync")
	}
	// Take the fault away: the same overdue publication is still eligible to renew.
	exec(`DROP TRIGGER test_optional_renewal_sync_failure ON mdm_automatic_declarative_syncs`)
	tick()
	if state := readPublication(); state.revision == original.revision || state.token == original.token || state.versions != original.versions+1 {
		t.Fatal("optional publication did not renew after the dependency recovered")
	}
}

func TestOptionalOfferWaitsForSentStandingInstallAfterWithdrawal(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	selected, assignment := f.queuedInstall(t)
	install, manifest := f.sent(t, selected)
	f.fetched(t, manifest, f.first)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithOptionalPackageMaterialiser(f.service)
	f.optionalDevice(t, engine, selected)
	update := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	input := pkgcatalogue.OfferInput{GroupID: f.groupOf(t, selected).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: update.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: selected.String()}
	// Handover (#1710): the live assignment holds the title for the command
	// route; once withdrawn the declaration route may take it, but the install
	// already sent to this Mac still owns the title there until it settles.
	if _, err := f.service.SetDeliveryRoute(f.ctx, f.owner, f.item, pkgcatalogue.RouteDeclaration); !errors.Is(err, pkgcatalogue.ErrDeliveryRouteHeld) {
		t.Fatalf("route change beside a live assignment = %v, want held", err)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	f.route(t, pkgcatalogue.RouteDeclaration)
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("optional publication beside a sent standing install = %v, want conflict", err)
	}
	f.answered(t, selected, install, "Error")
	if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); err != nil || !created {
		t.Fatalf("publish after the device refused the install: created=%v, err=%v", created, err)
	}
}

func (f deliveryFixture) setOptionalMacVersion(t *testing.T, enrolment uuid.UUID, version string) {
	t.Helper()
	f.exec(t, `UPDATE mdm_devices SET os_version=$2
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment, version)
}

func (f deliveryFixture) optionalDevice(t *testing.T, engine *declarative.PostgresEngine, enrolment uuid.UUID) declarative.Request {
	t.Helper()
	f.setOptionalMacVersion(t, enrolment, "26.4")
	pool := f.h.MigrationPool()
	var channel string
	if err := pool.QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	lineage := sha256.Sum256([]byte(enrolment.String()))
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,$2,clock_timestamp())`, lineage[:], certificate.NotAfter)
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, lineage[:])
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,$4)`, digest[:], der, channel, certificate.NotAfter)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], lineage[:])
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:])
	if err := engine.Enable(f.ctx, enrolment, "synthetic fixture"); err != nil {
		t.Fatal(err)
	}
	request := declarative.Request{EnrolmentID: enrolment, SignerCertificateDER: der, RequireIssuedIdentity: true,
		Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status",
		Data: []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.package"]}}}},"Errors":[]}`)}
	if _, err := engine.Serve(f.ctx, request); err != nil {
		t.Fatalf("seed authenticated declaration capabilities: %v", err)
	}
	return request
}
