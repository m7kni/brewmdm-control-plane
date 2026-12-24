package pkgcatalogue_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/micromdm/plist"
)

// vendorFixture is the production delivery shape (#1606): delivery through
// the enterprise application producer with no hosted package origin, and a
// synthetic vendor HTTPS server.
type vendorFixture struct {
	deliveryFixture
	vendor *httptest.Server
	apps   *appinstall.Service

	mu       sync.Mutex
	files    map[string][]byte
	override http.Handler
	requests int
}

// serve replaces the vendor's handler.
func (f *vendorFixture) serve(handler http.Handler) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.override = handler
}

func (f *vendorFixture) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func newVendorFixture(t *testing.T) *vendorFixture {
	t.Helper()
	f := &vendorFixture{deliveryFixture: deliveryFixture{fixture: newFixture(t, 0)}, files: map[string][]byte{}}
	apps, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	f.apps = apps
	if err := f.service.EnableVendorDelivery(apps, inventory.NewService(f.h.ApplicationPool())); err != nil {
		t.Fatal(err)
	}
	f.queue = command.NewPostgresQueue(f.h.ApplicationPool())
	f.item = f.fixture.item(t)
	f.vendor = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		f.mu.Lock()
		f.requests++
		override := f.override
		body, ok := f.files[request.URL.Path]
		f.mu.Unlock()
		if override != nil {
			override.ServeHTTP(writer, request)
			return
		}
		if target, found := strings.CutPrefix(request.URL.Path, "/go/"); found {
			http.Redirect(writer, request, "/"+target, http.StatusFound) // #nosec G710 -- the synthetic vendor redirects within itself.
			return
		}
		if !ok {
			http.NotFound(writer, request)
			return
		}
		_, _ = writer.Write(body)
	}))
	t.Cleanup(f.vendor.Close)
	f.service.WithSourceClient(f.vendor.Client())
	return f
}

// publish serves the default package, at version, under path.
func (f *vendorFixture) publish(t *testing.T, path, version string) ([]byte, string) {
	t.Helper()
	raw := f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = version, version })
	decoded, err := url.PathUnescape(path)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.files[decoded] = raw
	f.mu.Unlock()
	return raw, f.vendor.URL + path
}

func (f *vendorFixture) approve(t *testing.T, revision pkgcatalogue.Revision) pkgcatalogue.Revision {
	t.Helper()
	var digest [32]byte
	copy(digest[:], mustHex(t, revision.PackageSHA256))
	approved, err := f.service.ApproveRevision(f.ctx, f.owner, f.item, uuid.MustParse(revision.ID), digest)
	if err != nil {
		t.Fatal(err)
	}
	return approved
}

// AC3: a revision imported from a versioned vendor HTTPS URL records that
// URL, and reconcile queues the enterprise application delivery from it with
// the verified SHA-256 and size; the Mac is sent the install.
func TestVendorURLRevisionIsDeliveredFromThatURLWithTheVerifiedDigest(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	raw, source := f.publish(t, "/downloads/1.2.3/Example%20Tool%201.2.3.pkg", "1.2.3")
	digest := sha256.Sum256(raw)
	revision, created, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, &digest)
	if err != nil || !created {
		t.Fatalf("import = %v created=%t", err, created)
	}
	if revision.SourceURL == nil || *revision.SourceURL != source || revision.PackageSHA256 != hex.EncodeToString(digest[:]) || revision.PackageSize != int64(len(raw)) {
		t.Fatalf("revision = %+v; want the vendor URL, verified digest and size", revision)
	}
	// The same URL again is the same revision.
	if replay, created, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, nil); err != nil || created || replay.ID != revision.ID {
		t.Fatalf("replay = %+v created=%t %v", replay, created, err)
	}
	// The bytes are stored too, byte for byte.
	if got := f.readBack(t, f.item, revision.ID); !bytes.Equal(got, raw) {
		t.Fatal("stored bytes differ from the vendor's")
	}
	revision = f.approve(t, revision)
	e := f.mac(t, 8191)
	assignment := assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, revision.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("reconcile = %+v; want one delivery", result)
	}
	var packageURL string
	var packageDigest []byte
	var packageSize int64
	var manifest []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT package_url, package_sha256, package_size, manifest FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1`, e).Scan(&packageURL, &packageDigest, &packageSize, &manifest); err != nil {
		t.Fatal(err)
	}
	if packageURL != source || !bytes.Equal(packageDigest, digest[:]) || packageSize != int64(len(raw)) {
		t.Fatalf("delivery = %s %x %d; want the vendor URL with the verified digest and size", packageURL, packageDigest, packageSize)
	}
	if !bytes.Contains(manifest, []byte(source)) || !bytes.Contains(manifest, []byte(hex.EncodeToString(digest[:]))) {
		t.Fatalf("manifest does not send the Mac to the vendor URL with the verified digest:\n%s", manifest)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	requests := f.requestCount()
	if got, err := f.apps.Manifest(f.ctx, f.vendorManifestID(t, e)); err != nil || !bytes.Equal(got, manifest) {
		t.Fatalf("manually queued vendor delivery lost its manifest: %v", err)
	}
	if _, requestType := f.next(t, e); requestType != "InstallEnterpriseApplication" {
		t.Fatalf("the Mac was sent %s, want the install", requestType)
	}
	if f.requestCount() != requests {
		t.Fatal("manual delivery contacted the vendor")
	}
}

func (f *vendorFixture) vendorManifestID(t *testing.T, enrolment uuid.UUID) string {
	t.Helper()
	var locator string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT manifest_url FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1`, enrolment).Scan(&locator); err != nil {
		t.Fatal(err)
	}
	id, ok := strings.CutPrefix(locator, "https://console.example.test/mdm/v1/applications/")
	if !ok || !strings.HasSuffix(id, "/manifest") {
		t.Fatal("delivery did not use the vendor manifest service")
	}
	return strings.TrimSuffix(id, "/manifest")
}

func TestStandingVendorDeliveryHonoursAssignmentWithdrawal(t *testing.T) {
	t.Parallel()
	checkStandingVendorDelivery(t, func(t *testing.T, f *vendorFixture, _ uuid.UUID, assignment pkgcatalogue.Assignment) {
		t.Helper()
		if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestStandingVendorDeliveryRequiresFreshCitedInventory(t *testing.T) {
	t.Parallel()
	checkStandingVendorDelivery(t, func(t *testing.T, f *vendorFixture, enrolment uuid.UUID, _ pkgcatalogue.Assignment) {
		t.Helper()
		limits, err := pkgcatalogue.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		f.ageStandingInventory(t, enrolment, limits.InventoryFreshness+time.Minute)
	})
}

func checkStandingVendorDelivery(t *testing.T, endAuthority func(*testing.T, *vendorFixture, uuid.UUID, pkgcatalogue.Assignment)) {
	t.Helper()
	for _, boundary := range []string{"send", "manifest"} {
		t.Run(boundary, func(t *testing.T) {
			f := newVendorFixture(t)
			raw, source := f.publish(t, "/downloads/Example-1.2.3.pkg", "1.2.3")
			digest := sha256.Sum256(raw)
			revision, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, &digest)
			if err != nil {
				t.Fatal(err)
			}
			revision = f.approve(t, revision)
			e := f.mac(t, 8191)
			group := f.group(t, e)
			assignment := assign(t, f.deliveryFixture, "group", group, pkgcatalogue.PolicyFixed, revision.ID)
			if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
				t.Fatal(err)
			}
			f.answerStandingInventory(t, e, apps())
			worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
			if err != nil {
				t.Fatal(err)
			}
			requests := f.requestCount()
			if err := worker.Tick(f.ctx); err != nil {
				t.Fatal(err)
			}
			id := f.vendorManifestID(t, e)
			if boundary == "manifest" {
				reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
				if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallEnterpriseApplication" {
					t.Fatalf("active assignment did not send the install: %v", err)
				}
				var commandBody struct{ Command struct{ ManifestURL string } }
				if err := plist.Unmarshal(reply.Body, &commandBody); err != nil || !strings.HasSuffix(commandBody.Command.ManifestURL, "/"+id+"/manifest") {
					t.Fatal("the install did not name the retained manifest")
				}
				manifest, err := f.apps.Manifest(f.ctx, id)
				if err != nil || !bytes.Contains(manifest, []byte(source)) || !bytes.Contains(manifest, []byte(hex.EncodeToString(digest[:]))) {
					t.Fatalf("active assignment did not serve the approved vendor manifest: %v", err)
				}
			}
			endAuthority(t, f, e, assignment)
			if boundary == "send" {
				f.notSent(t, e, "standing vendor authority ended")
			} else if manifest, err := f.apps.Manifest(f.ctx, id); !errors.Is(err, appinstall.ErrNotFound) || len(manifest) != 0 {
				t.Fatalf("standing delivery without current authority still served a manifest: %v", err)
			}
			if f.requestCount() != requests {
				t.Fatal("standing delivery contacted the vendor after import")
			}
		})
	}
}

// AC3: the URL recorded is the one the bytes came from after redirects, and
// only when it names the verified version.
func TestImportRecordsTheFinalVersionedURLOnly(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	_, final := f.publish(t, "/releases/Example-1.2.3.pkg", "1.2.3")
	revision, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/go/releases/Example-1.2.3.pkg", nil)
	if err != nil {
		t.Fatal(err)
	}
	if revision.SourceURL == nil || *revision.SourceURL != final {
		t.Fatalf("source = %v; want the final URL %s", revision.SourceURL, final)
	}
	// An unversioned URL, or one naming another version, records no source.
	for _, path := range []string{"/latest/Example.pkg", "/downloads/1.2.34/Example.pkg", "/downloads/v11.2.3/Example.pkg"} {
		g := newVendorFixture(t)
		_, source := g.publish(t, path, "1.2.3")
		revision, created, err := g.service.ImportRevision(g.ctx, g.owner, g.item, source, nil)
		if err != nil || !created || revision.SourceURL != nil {
			t.Fatalf("%s: import = %+v created=%t %v; want a revision with no source", path, revision, created, err)
		}
	}
}

// AC4: a revision with no stable vendor URL is never queued; its targets say
// they wait for hosted delivery.
func TestRevisionWithNoVendorURLWaitsForHostedDelivery(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	raw := f.build(t, "trusted", nil)
	uploaded, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(raw), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if uploaded.SourceURL != nil {
		t.Fatalf("an upload has a source: %+v", uploaded)
	}
	uploaded = f.approve(t, uploaded)
	e := f.mac(t, 8191)
	assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, uploaded.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	result := f.reconcile(t)
	if result.Queued != 0 || f.deliveries(t, e) != 0 || result.Delivery != "available" {
		t.Fatalf("reconcile = %+v deliveries %d; want nothing queued", result, f.deliveries(t, e))
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateAwaitingHostedDelivery || got.Desired == nil || got.Desired.RevisionID != uploaded.ID {
		t.Fatalf("target = %+v; want awaiting-hosted-delivery for the uploaded revision", got)
	}
	// A verified install is still reported as verified, whatever the source.
	f.answer(t, e, f.inventoryNow(t, e), apps(tool("1.2.3")))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified {
		t.Fatalf("after the app is observed = %+v; want verified", got)
	}
}

// inventoryNow queues an InstalledApplicationList query and returns its UUID.
func (f *vendorFixture) inventoryNow(t *testing.T, e uuid.UUID) string {
	t.Helper()
	delivery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList")
	if err != nil {
		t.Fatal(err)
	}
	return delivery.CommandUUID
}

// AC5: bytes from a vendor URL that do not match the declared SHA-256 are
// refused and audited, and nothing is stored or recorded.
func TestImportRefusesADigestMismatch(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	_, source := f.publish(t, "/downloads/1.2.3/Example-1.2.3.pkg", "1.2.3")
	other := sha256.Sum256([]byte("not the published package"))
	_, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, &other)
	var refused pkgcatalogue.RefusedError
	if !errors.As(err, &refused) || refused.Reason != "declared-digest" {
		t.Fatalf("import = %v; want a declared-digest refusal", err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE item_id=$1`, f.item); n != 0 {
		t.Fatalf("revisions = %d, want 0", n)
	}
	if objects := f.objects(t); len(objects) != 0 {
		t.Fatalf("stored objects = %v, want none", objects)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND data->>'reason'='declared-digest'`); n != 1 {
		t.Fatalf("refusal audits = %d, want 1", n)
	}
}

// A vendor URL is HTTPS with no credentials, query or fragment; a source that
// does not answer 200, or redirects off HTTPS, stores nothing; and the
// production client never connects to a loopback or private address.
func TestImportRefusesUnusableSources(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	for _, raw := range []string{"http://vendor.example.test/1.2.3/Example.pkg", "https://user:secret@vendor.example.test/1.2.3/Example.pkg",
		"https://vendor.example.test/1.2.3/Example.pkg?token=1", "https://vendor.example.test/1.2.3/Example.pkg#frag", "https://vendor.example.test/", ""} {
		if _, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, raw, nil); !errors.Is(err, pkgcatalogue.ErrInvalid) {
			t.Errorf("%q: import = %v; want ErrInvalid", raw, err)
		}
	}
	if _, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/missing/1.2.3/Example.pkg", nil); !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) {
		t.Fatalf("missing package: %v; want ErrSourceUnavailable", err)
	}
	insecure := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(insecure.Close)
	f.serve(http.RedirectHandler(insecure.URL+"/downloads/1.2.3/Example.pkg", http.StatusFound))
	if _, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/downloads/1.2.3/Example.pkg", nil); !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) {
		t.Fatalf("redirect off HTTPS: %v; want ErrSourceUnavailable", err)
	}
	// The production client stores nothing from the loopback test server.
	// TestSourceClientRefusesNonPublicAddressesAtConnect isolates its address
	// check from TLS trust.
	g := newVendorFixture(t)
	_, source := g.publish(t, "/downloads/1.2.3/Example.pkg", "1.2.3")
	g.service.WithSourceClient(pkgcatalogue.NewSourceClient())
	if _, _, err := g.service.ImportRevision(g.ctx, g.owner, g.item, source, nil); !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) {
		t.Fatalf("loopback source with the production client: %v; want ErrSourceUnavailable", err)
	}
	if n := g.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions`); n != 0 {
		t.Fatalf("revisions = %d, want 0", n)
	}
	// A session without fresh operations authority fetches nothing.
	g.service.WithSourceClient(g.vendor.Client())
	before := g.requestCount()
	if _, _, err := g.service.ImportRevision(g.ctx, g.auditor, g.item, source, nil); !errors.Is(err, pkgcatalogue.ErrForbidden) || g.requestCount() != before {
		t.Fatalf("auditor import = %v after %d requests; want forbidden before any fetch", err, g.requestCount()-before)
	}
}

// AC2: the Owner's approved publishers are read at each use and added to the
// enabled teams; a failed read adds nothing.
func TestOwnerApprovedPublishersAreReadAtEachUse(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	owner := []string{}
	var failure error
	f.service.SetOwnerPublisherTeams(func(context.Context) ([]string, error) { return owner, failure })
	third := pkgcatalogue.ItemInput{DisplayName: "Third", InstallerIdentifier: "com.example.third.pkg", PublisherTeamID: "EXAMPLE003",
		TargetBundleIdentifier: "com.example.third", TargetVersionField: "CFBundleShortVersionString"}
	if _, _, err := f.service.CreateItem(f.ctx, f.owner, third); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("unapproved team: %v; want ErrInvalid", err)
	}
	owner = []string{"EXAMPLE003", "not-a-team"}
	catalogue, err := f.service.ReadCatalogue(f.ctx, f.auditor)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(catalogue.Admission.PublisherTeams, ","); got != "EXAMPLE001,EXAMPLE002,EXAMPLE003" {
		t.Fatalf("publisher teams = %s", got)
	}
	if _, created, err := f.service.CreateItem(f.ctx, f.owner, third); err != nil || !created {
		t.Fatalf("approved by the Owner: %v created=%t", err, created)
	}
	failure = errors.New("settings unavailable")
	if catalogue, err = f.service.ReadCatalogue(f.ctx, f.auditor); err != nil || strings.Join(catalogue.Admission.PublisherTeams, ",") != "EXAMPLE001,EXAMPLE002" {
		t.Fatalf("with the setting unreadable: %v %v; want the enabled teams only", catalogue.Admission.PublisherTeams, err)
	}
}

// refusals counts the audited import refusals with reason.
func (f *vendorFixture) refusals(t *testing.T, reason string) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND data->>'reason'=$1`, reason)
}

// A fetch that delivers no package is audited like a refused upload, with a
// reason that names a non-public address apart, and stores nothing; a
// redirect to a URL the source column cannot hold (an IPv6 literal) is
// refused cleanly rather than failing when the revision is recorded.
func TestImportRefusalsAreAuditedAndStoreNothing(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	if _, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/missing/1.2.3/Example.pkg", nil); !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) {
		t.Fatalf("missing package: %v", err)
	}
	if n := f.refusals(t, "source-unavailable"); n != 1 {
		t.Fatalf("source-unavailable refusals after a 404 = %d, want 1", n)
	}
	_, ipv6 := f.publish(t, "/downloads/1.2.3/Example.pkg", "1.2.3")
	f.serve(http.RedirectHandler(strings.Replace(ipv6, "127.0.0.1", "[::1]", 1), http.StatusFound))
	if _, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/go/downloads/1.2.3/Example.pkg", nil); !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) {
		t.Fatalf("redirect to an IPv6 literal: %v; want ErrSourceUnavailable", err)
	}
	if n := f.refusals(t, "source-unavailable"); n != 2 {
		t.Fatalf("source-unavailable refusals after the IPv6 redirect = %d, want 2", n)
	}
	f.serve(nil)
	f.service.WithSourceClient(pkgcatalogue.NewSourceClient())
	if _, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, ipv6, nil); !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) {
		t.Fatalf("loopback with the production client: %v", err)
	}
	if n := f.refusals(t, "source-address"); n != 1 {
		t.Fatalf("source-address refusals = %d, want 1: the production client must refuse the loopback address itself", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE item_id=$1`, f.item); n != 0 {
		t.Fatalf("revisions = %d, want 0", n)
	}
	if objects := f.objects(t); len(objects) != 0 {
		t.Fatalf("stored objects = %v, want none", objects)
	}
}

// A vendor that stalls after the first bytes is cut off at the rate floor,
// audited, and leaves nothing stored.
func TestSlowVendorTransferIsCancelledAndAudited(t *testing.T) {
	t.Cleanup(pkgcatalogue.SetSourceTransferFloorForTest(200*time.Millisecond, 1<<20))
	f := newVendorFixture(t)
	f.serve(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Length", "1048576")
		_, _ = writer.Write([]byte("xar!"))
		writer.(http.Flusher).Flush()
		select {
		case <-request.Context().Done():
		case <-time.After(20 * time.Second):
		}
	}))
	started := time.Now()
	_, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/downloads/1.2.3/Example.pkg", nil)
	if !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) || time.Since(started) > 10*time.Second {
		t.Fatalf("stalled vendor = %v after %s; want ErrSourceUnavailable within the floor", err, time.Since(started))
	}
	if n := f.refusals(t, "source-unavailable"); n != 1 {
		t.Fatalf("refusals = %d, want 1", n)
	}
	if objects := f.objects(t); len(objects) != 0 {
		t.Fatalf("stored objects = %v, want none", objects)
	}
}

// At most two imports fetch at once; a third is refused before it fetches.
func TestConcurrentImportsAreCapped(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	release, arrived := make(chan struct{}), make(chan struct{}, 4)
	f.serve(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-request.Context().Done():
		}
		http.NotFound(writer, request)
	}))
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/downloads/1.2.3/Example.pkg", nil)
		}()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(30 * time.Second):
			t.Fatal("the first two imports did not reach the vendor")
		}
	}
	before := f.requestCount()
	if _, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, f.vendor.URL+"/downloads/1.2.3/Example.pkg", nil); !errors.Is(err, pkgcatalogue.ErrImportBusy) {
		t.Fatalf("third concurrent import = %v; want ErrImportBusy", err)
	}
	if f.requestCount() != before {
		t.Fatal("the refused import fetched")
	}
	close(release)
	wg.Wait()
}

// #1573: a self-service request for a revision admitted from a vendor URL is
// delivered from that URL with the verified digest, with and without approval.
func TestSelfServiceDeliversAVendorURLRevisionFromThatURL(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	left := 10
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	raw, source := f.publish(t, "/downloads/1.2.3/Example%20Tool%201.2.3.pkg", "1.2.3")
	revision, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.first = f.approve(t, revision)
	digest := sha256.Sum256(raw)
	for _, approval := range []string{pkgcatalogue.ApprovalNotRequired, pkgcatalogue.ApprovalRequired} {
		e := f.mac(t, 8191)
		token, _ := f.agentMac(t, e)
		offer := f.offer(t, f.groupOf(t, e), approval)
		if items := f.offered(t, token); len(items) != 1 || items[0].RevisionID != f.first.ID {
			t.Fatalf("%s: the Mac lists %+v; want the vendor revision", approval, items)
		}
		request, _ := f.submit(t, token, offer, approval)
		if approval == pkgcatalogue.ApprovalRequired {
			if request, err = f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); err != nil {
				t.Fatal(err)
			}
		}
		if request.State != pkgcatalogue.RequestQueued {
			t.Fatalf("%s: request = %+v; want queued", approval, request)
		}
		var packageURL string
		var packageDigest []byte
		var packageSize int64
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT package_url, package_sha256, package_size FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1`, e).Scan(&packageURL, &packageDigest, &packageSize); err != nil {
			t.Fatal(err)
		}
		if packageURL != source || !bytes.Equal(packageDigest, digest[:]) || packageSize != int64(len(raw)) {
			t.Fatalf("%s: delivery = %s %x %d; want the vendor URL with the verified digest and size", approval, packageURL, packageDigest, packageSize)
		}
	}
}

// #1573: a revision with no vendor URL and no hosted origin cannot reach a Mac,
// so it is not listed, a request for it is refused, and a request recorded while
// an origin was there is neither approved nor lost from its requester's list.
// Another group's offer that can be delivered is listed instead.
func TestSelfServiceNeverOffersOrQueuesARevisionItCannotDeliver(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	left := 10
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	uploaded, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(f.build(t, "trusted", nil)), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.first = f.approve(t, uploaded)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	group := f.groupOf(t, e)
	var offer pkgcatalogue.Offer
	for _, approval := range []string{pkgcatalogue.ApprovalNotRequired, pkgcatalogue.ApprovalRequired} {
		offer = f.offer(t, group, approval)
		if items := f.offered(t, token); len(items) != 0 {
			t.Fatalf("%s: the Mac lists %+v; nothing can deliver it", approval, items)
		}
		if _, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission(approval, "install", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) || created || f.deliveries(t, e) != 0 {
			t.Fatalf("%s: request = created %v: %v (deliveries %d); want ErrConflict", approval, created, err, f.deliveries(t, e))
		}
		if approval == pkgcatalogue.ApprovalNotRequired {
			if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
				t.Fatal(err)
			}
		}
	}

	hosted, err := pkgcatalogue.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	producer, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := hosted.EnableDelivery(producer, packageOrigin, inventory.NewService(f.h.ApplicationPool())); err != nil {
		t.Fatal(err)
	}
	if err := hosted.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	recorded, created, err := hosted.SubmitSelfServiceRequest(f.ctx, token, submission("hosted", "install", offer))
	if err != nil || !created {
		t.Fatalf("request with a hosted origin = created %v: %v", created, err)
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(recorded.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("approval with no source = %v (deliveries %d); want ErrConflict", err, f.deliveries(t, e))
	}
	if items := f.offered(t, token); len(items) != 1 || items[0].Request == nil || items[0].Request.ID != recorded.ID {
		t.Fatalf("the requester lost sight of the request: %+v", items)
	}

	_, source := f.publish(t, "/downloads/1.2.4/Example-1.2.4.pkg", "1.2.4")
	imported, _, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := f.mac(t, 8191)
	otherToken, _ := f.agentMac(t, other)
	// The undeliverable offer is the one the Mac would otherwise be given: it
	// needs no approval and is the newest.
	uploadedOnly := f.first
	f.first = f.approve(t, imported)
	f.offer(t, f.groupOf(t, other), pkgcatalogue.ApprovalRequired)
	f.first = uploadedOnly
	f.offer(t, f.groupOf(t, other), pkgcatalogue.ApprovalNotRequired)
	if items := f.offered(t, otherToken); len(items) != 1 || items[0].RevisionID != imported.ID {
		t.Fatalf("the Mac lists %+v; want the offer that can be delivered", items)
	}
}
