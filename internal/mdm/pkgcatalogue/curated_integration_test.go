package pkgcatalogue_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

type curatedFixtureTransport func(*http.Request) (*http.Response, error)

func (f curatedFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCuratedImportStagesSignedAdvancesWithoutChangingTheActiveOrFixedRevision(t *testing.T) {
	t.Parallel()
	testCuratedImport(t, "google-chrome", true, func(token, version, _, _ string) string {
		return fmt.Sprintf(`{"token":%q,"version":%q}`, token, version)
	})
}

func TestMozillaCuratedImportStagesSignedAdvancesWithoutChangingTheActiveOrFixedRevision(t *testing.T) {
	t.Parallel()
	testCuratedImport(t, "mozilla-firefox", false, func(_, version, _, _ string) string {
		return fmt.Sprintf(`{"LATEST_FIREFOX_VERSION":%q,"FIREFOX_ESR":"9.0.0esr"}`, version)
	})
}

func TestEdgeCuratedImportStagesSignedAdvancesWithoutChangingTheActiveOrFixedRevision(t *testing.T) {
	t.Parallel()
	testCuratedImport(t, "microsoft-edge", false, func(_, version, installer, digest string) string {
		return fmt.Sprintf(`[{"Product":"Stable","Releases":[{"Platform":"MacOS","Architecture":"universal","ProductVersion":%q,"Artifacts":[{"ArtifactName":"pkg","Location":%q,"HashAlgorithm":"SHA256","Hash":%q}]}]}]`, version, installer, digest)
	})
}

func TestOnePasswordCuratedImportStagesSignedAdvancesWithoutChangingTheActiveOrFixedRevision(t *testing.T) {
	t.Parallel()
	testCuratedImport(t, "1password", true, func(token, version, _, _ string) string {
		// The cask points to a self-updating app archive. Only the version
		// is useful for staging the separately reviewed enterprise PKG.
		return fmt.Sprintf(`{"token":%q,"version":%q,"url":"https://cask.example.test/Example-arm64.zip","auto_updates":true}`, token, version)
	})
}

func TestMountedCuratedStageDistinguishesKnownTitlesWithoutAReleaseSource(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	pool := f.h.ApplicationPool()
	catalogue, err := f.service.ReadCatalogue(f.ctx, f.auditor)
	if err != nil {
		t.Fatal(err)
	}
	f.service.WithSourceClient(&http.Client{Transport: curatedFixtureTransport(func(req *http.Request) (*http.Response, error) {
		t.Errorf("ineligible title fetched %s", req.URL)
		return nil, pkgcatalogue.ErrSourceUnavailable
	})})

	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), credentials.CSRFToken...))
	if _, err := pool.Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, f.owner.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	const origin = "https://console.example.test"
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}
	stage := func(t *testing.T, item uuid.UUID, titleID string, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		path := "/api/v1/mdm/package-catalogue/items/" + item.String() + "/revisions"
		body := fmt.Sprintf(`{"curatedTitleId":%q}`, titleID)
		req := httptest.NewRequestWithContext(f.ctx, http.MethodPost, path, strings.NewReader(body))
		encode := base64.RawURLEncoding.EncodeToString
		csrfCookie := encode(credentials.CSRFToken)
		req.Header.Set("Cookie", "__Host-brewmdm-session="+encode(credentials.SessionToken)+"; __Host-brewmdm-csrf="+csrfCookie)
		req.Header.Set("X-CSRF-Token", csrfCookie)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != wantStatus {
			t.Errorf("curated stage returned %d; want %d", response.Code, wantStatus)
		}
		return response
	}

	ownItem := f.item(t)
	stage(t, ownItem, "not-a-shipped-title", http.StatusBadRequest)
	for _, id := range []string{"amazon-workspaces", "zoom"} {
		t.Run(id, func(t *testing.T) {
			index := slices.IndexFunc(catalogue.CuratedTitles, func(title titles.Title) bool { return title.ID == id })
			if index < 0 || catalogue.CuratedTitles[index].ReleaseSource != nil {
				t.Fatalf("expected a shipped title without a reviewed release feed: %s", id)
			}
			title := catalogue.CuratedTitles[index]
			item := uuid.New()
			if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_package_catalogue_items
 (id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,clock_timestamp())`, item, "Renamed fixture item", title.InstallerIdentifier,
				title.PublisherTeamID, title.TargetBundleIdentifier, title.TargetVersionField, f.owner.UserID); err != nil {
				t.Fatal(err)
			}
			response := stage(t, item, id, http.StatusUnprocessableEntity)
			var refusal struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil || refusal.Error != "source-unavailable" || response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("want an explicit, non-cached source-unavailable refusal; got %s", response.Body)
			}
			stage(t, ownItem, id, http.StatusConflict)
			detail, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
			if err != nil || len(detail.Revisions) != 0 || detail.Item.ActiveRevision != nil {
				t.Fatalf("unsupported source changed the catalogue: %+v, %v", detail, err)
			}
		})
	}
}

func testCuratedImport(t *testing.T, titleID string, redirect bool, feed func(token, version, installer, digest string) string) {
	t.Helper()
	definitions, err := titles.Shipped()
	if err != nil {
		t.Fatal(err)
	}
	var title titles.Title
	for _, definition := range definitions {
		if definition.ID == titleID {
			title = definition
			break
		}
	}
	if title.ReleaseSource == nil {
		t.Fatalf("%s has no reviewed release source", titleID)
	}
	f := newFixture(t, 0)
	signer, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: title.PublisherTeamID})
	if err != nil {
		t.Fatal(err)
	}
	other := f.signers["second"]
	policy := signer.Policy(title.PublisherTeamID, "EXAMPLE002")
	policy.Roots.AddCert(other.Root)
	dir := t.TempDir()
	// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := pkgcatalogue.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := f.service.EnableAdmission(store, policy); err != nil {
		t.Fatal(err)
	}
	item, _, err := f.service.CreateItem(f.ctx, f.owner, pkgcatalogue.ItemInput{
		DisplayName: title.DisplayName, InstallerIdentifier: title.InstallerIdentifier, PublisherTeamID: title.PublisherTeamID,
		TargetBundleIdentifier: title.TargetBundleIdentifier, TargetVersionField: title.TargetVersionField,
	})
	if err != nil {
		t.Fatal(err)
	}
	itemID := uuid.MustParse(item.ID)

	build := func(authority *flatpkgtest.Authority, version string, breakSignature bool) []byte {
		t.Helper()
		p := flatpkgtest.Default()
		p.Identifier, p.BundleID, p.ShortVersion = title.InstallerIdentifier, title.TargetBundleIdentifier, version
		raw, layout, err := authority.Build(p)
		if err != nil {
			t.Fatal(err)
		}
		if breakSignature {
			raw[layout.HeapStart+layout.SignatureOffset+10] ^= 1
		}
		return raw
	}
	const mutable = "https://vendor.example.test/releases/latest.pkg"
	version := "10.2.3"
	raw := build(signer, version, false)
	discoveryStatus := http.StatusOK
	var digestOverride string
	var duringFetch func()
	installerURL := func() string {
		return strings.NewReplacer("{release}", "11111111-2222-4333-8444-555555555555", "{version}", version).Replace(title.ReleaseSource.InstallerURL)
	}
	var requests []string
	f.service.WithSourceClient(&http.Client{Transport: curatedFixtureTransport(func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.URL.String())
		response := &http.Response{Request: req, StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		switch req.URL.String() {
		case title.ReleaseSource.DiscoveryURL:
			response.StatusCode = discoveryStatus
			digest := digestOverride
			if digest == "" {
				digest = fmt.Sprintf("%x", sha256.Sum256(raw))
			}
			response.Body = io.NopCloser(strings.NewReader(feed(title.ReleaseSource.Token, version, installerURL(), digest)))
		case installerURL():
			if duringFetch != nil {
				duringFetch()
			}
			if redirect {
				response.StatusCode = http.StatusFound
				response.Header.Set("Location", mutable)
			} else {
				response.Body = io.NopCloser(bytes.NewReader(raw))
			}
		case mutable:
			response.Body = io.NopCloser(bytes.NewReader(raw))
		default:
			t.Errorf("unexpected fixture request: %s", req.URL)
			response.StatusCode = http.StatusNotFound
		}
		return response, nil
	})})

	importRelease := func(t *testing.T) pkgcatalogue.Revision {
		t.Helper()
		revision, created, err := f.service.ImportCuratedRevision(f.ctx, f.owner, itemID, title.ID)
		if err != nil || !created {
			t.Fatalf("import: created=%t, %v", created, err)
		}
		if revision.TargetVersion != version || revision.PackageSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || revision.Approval != nil || revision.Active {
			t.Fatalf("candidate = %+v; want verified, unapproved revision", revision)
		}
		if redirect {
			if revision.SourceURL != nil {
				t.Fatalf("revision saved the mutable URL %q", *revision.SourceURL)
			}
		} else if revision.SourceURL == nil || *revision.SourceURL != installerURL() {
			t.Fatalf("revision did not save the verified versioned URL %q", installerURL())
		}
		return revision
	}
	first := importRelease(t)
	digest := sha256.Sum256(raw)
	if _, err := f.service.ApproveRevision(f.ctx, f.owner, itemID, uuid.MustParse(first.ID), digest); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.PromoteRevision(f.ctx, f.owner, itemID, uuid.MustParse(first.ID), digest); err != nil {
		t.Fatal(err)
	}
	delivery := deliveryFixture{fixture: f, item: itemID, queue: command.NewPostgresQueue(f.h.ApplicationPool())}
	fixedMac := delivery.mac(t, 8191)
	pinned := assign(t, delivery, "enrolment", fixedMac, pkgcatalogue.PolicyFixed, first.ID)
	assertFixedAssignment := func(t *testing.T, count int) {
		t.Helper()
		assignments, err := f.service.ReadAssignments(f.ctx, f.owner, itemID)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(assignments.Items, func(a pkgcatalogue.Assignment) bool { return a.ID == pinned.ID })
		if len(assignments.Items) != count || i < 0 {
			t.Fatalf("assignments = %+v; want %d including the original assignment", assignments, count)
		}
		a := assignments.Items[i]
		if a.ID != pinned.ID || a.TargetKind != pinned.TargetKind || a.TargetID != pinned.TargetID || a.VersionPolicy != pkgcatalogue.PolicyFixed || a.RevisionID == nil || *a.RevisionID != first.ID || a.WithdrawnAt != nil {
			t.Fatalf("assignment = %+v; want the original live fixed assignment to %s", a, first.ID)
		}
	}
	assertOriginalRevision := func(t *testing.T) {
		t.Helper()
		detail, err := f.service.ReadItem(f.ctx, f.owner, itemID, nil)
		if err != nil {
			t.Fatal(err)
		}
		if active := detail.Item.ActiveRevision; active == nil || active.ID != first.ID || len(detail.Revisions) != 1 || detail.Revisions[0].ID != first.ID || detail.Revisions[0].Approval == nil {
			t.Fatalf("catalogue after refusal = %+v; want only the original active, approved revision", detail)
		}
		assertFixedAssignment(t, 1)
	}
	version = "10.2.4"
	for _, tt := range []struct {
		reason  string
		payload []byte
	}{
		{"target", raw},
		{"signature", build(signer, version, true)},
		{"publisher", build(other, version, false)},
	} {
		raw = tt.payload
		_, _, err := f.service.ImportCuratedRevision(f.ctx, f.owner, itemID, title.ID)
		var refused pkgcatalogue.RefusedError
		if !errors.As(err, &refused) || refused.Reason != tt.reason {
			t.Fatalf("import failure = %v, want %q", err, tt.reason)
		}
		assertOriginalRevision(t)
	}
	raw = build(signer, version, false)
	if titleID == "microsoft-edge" {
		t.Run("requires-staging-authority", func(t *testing.T) {
			requests = nil
			revision, created, err := f.service.ImportCuratedRevision(f.ctx, f.auditor, itemID, title.ID)
			if !errors.Is(err, pkgcatalogue.ErrForbidden) || created || revision.ID != "" || len(requests) != 0 {
				t.Fatalf("auditor import = %+v, created=%t, %v, %d requests; want forbidden before fetching", revision, created, err, len(requests))
			}
			assertOriginalRevision(t)
		})
		t.Run("refuses-wrong-platform-before-fetching-installer", func(t *testing.T) {
			stable := feed
			feed = func(token, version, installer, digest string) string {
				return strings.Replace(stable(token, version, installer, digest), `"Platform":"MacOS"`, `"Platform":"Windows"`, 1)
			}
			defer func() { feed = stable }()
			requests = nil
			revision, created, err := f.service.ImportCuratedRevision(f.ctx, f.owner, itemID, title.ID)
			if !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) || created || revision.ID != "" || !slices.Equal(requests, []string{title.ReleaseSource.DiscoveryURL}) {
				t.Fatalf("non-Mac release = %+v, created=%t, %v, requests=%v; want a refusal with no installer fetch", revision, created, err, requests)
			}
			assertOriginalRevision(t)
		})
		t.Run("refuses-wrong-digest-of-valid-package", func(t *testing.T) {
			digestOverride = fmt.Sprintf("%x", sha256.Sum256([]byte("different synthetic package")))
			defer func() { digestOverride = "" }()
			revision, created, err := f.service.ImportCuratedRevision(f.ctx, f.owner, itemID, title.ID)
			var refused pkgcatalogue.RefusedError
			if !errors.As(err, &refused) || refused.Reason != "declared-digest" || created || revision.ID != "" {
				t.Fatalf("import = %+v, created=%t, %v; want declared-digest refusal", revision, created, err)
			}
			assertOriginalRevision(t)
		})
		t.Run("refuses-installer-redirect", func(t *testing.T) {
			redirect = true
			defer func() { redirect = false }()
			requests = nil
			revision, created, err := f.service.ImportCuratedRevision(f.ctx, f.owner, itemID, title.ID)
			if !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) || created || revision.ID != "" || len(requests) != 2 ||
				requests[0] != title.ReleaseSource.DiscoveryURL || requests[1] != installerURL() {
				t.Fatalf("import = %+v, created=%t, %v, requests=%v; want refusal without following redirect", revision, created, err, requests)
			}
			assertOriginalRevision(t)
		})
	}
	t.Run("refuses-wrapped-installer", func(t *testing.T) {
		// Present the same correctly signed advance as the successful import
		// below, but inside a ZIP. For the digest-backed feed, advertise the
		// correct digest of the inner package, not the wrapper.
		inner := raw
		digestOverride = fmt.Sprintf("%x", sha256.Sum256(inner))
		raw = packageZIP(t, zipMember{name: "fixture.pkg", body: inner})
		defer func() { raw, digestOverride = inner, "" }()
		const refusals = `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND subject_id=$1 AND data->>'reason'='source-unavailable'`
		before := f.count(t, refusals, itemID)
		requests = nil
		revision, created, err := f.service.ImportCuratedRevision(f.ctx, f.owner, itemID, title.ID)
		if !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) || created || revision.ID != "" {
			t.Fatalf("import = %+v, created=%t, %v; want refusal without staging ZIP member", revision, created, err)
		}
		wantRequests := []string{title.ReleaseSource.DiscoveryURL, installerURL()}
		if redirect {
			wantRequests = append(wantRequests, mutable)
		}
		if !slices.Equal(requests, wantRequests) {
			t.Fatalf("requests = %v; want the installer response reached via %v", requests, wantRequests)
		}
		if n := f.count(t, refusals, itemID); n != before+1 {
			t.Fatalf("audited refusals = %d; want one new source refusal after %d", n, before)
		}
		assertOriginalRevision(t)
	})
	t.Run("failed-discovery", func(t *testing.T) {
		// Keep the valid advance in both arms; change only discovery's HTTP status.
		discoveryStatus = http.StatusServiceUnavailable
		defer func() { discoveryStatus = http.StatusOK }()
		requests = nil
		revision, created, err := f.service.ImportCuratedRevision(f.ctx, f.owner, itemID, title.ID)
		if len(requests) != 1 || requests[0] != title.ReleaseSource.DiscoveryURL {
			t.Errorf("requests = %v; want only the discovery request", requests)
		}
		if !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) || created || revision.ID != "" {
			t.Errorf("import = %+v, created=%t, %v; want no revision and source unavailable", revision, created, err)
		}
		assertOriginalRevision(t)

		t.Run("mounted-title-only-import", func(t *testing.T) {
			// Bind browser credentials to the existing synthetic session so the
			// route exercises the real session store and double-submit CSRF check.
			credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
			csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), credentials.CSRFToken...))
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, f.owner.ID, token[:], csrf[:]); err != nil {
				t.Fatal(err)
			}
			const origin = "https://console.example.test"
			router := chi.NewRouter()
			if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
				Sessions: auth.NewStore(f.h.ApplicationPool()), Service: f.service, ExpectedOrigin: origin,
			}); err != nil {
				t.Fatal(err)
			}
			path := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/revisions"
			body := fmt.Sprintf(`{"curatedTitleId":%q}`, title.ID)
			request := httptest.NewRequestWithContext(f.ctx, http.MethodPost, path, strings.NewReader(body))
			encode := base64.RawURLEncoding.EncodeToString
			csrfCookie := encode(credentials.CSRFToken)
			request.Header.Set("Cookie", "__Host-brewmdm-session="+encode(credentials.SessionToken)+"; __Host-brewmdm-csrf="+csrfCookie)
			request.Header.Set("X-CSRF-Token", csrfCookie)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")

			requests = nil
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var failure struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil || response.Code != http.StatusUnprocessableEntity || failure.Error != "source-unavailable" {
				t.Errorf("import response = %d %s; want 422 source-unavailable", response.Code, response.Body)
			}
			if len(requests) != 1 || requests[0] != title.ReleaseSource.DiscoveryURL {
				t.Errorf("unexpected transport requests (%d total); want one discovery request and no installer request", len(requests))
			}
			detail, err := f.service.ReadItem(f.ctx, f.owner, itemID, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(detail.Revisions) != 1 || detail.Revisions[0].ID != first.ID {
				t.Fatalf("revisions after refused import = %+v; want only %s", detail.Revisions, first.ID)
			}
		})
	})
	stageAdvance := func(t *testing.T) pkgcatalogue.Revision {
		t.Helper()
		next := importRelease(t)
		detail, err := f.service.ReadItem(f.ctx, f.owner, itemID, nil)
		if err != nil {
			t.Fatal(err)
		}
		if active := detail.Item.ActiveRevision; active == nil || active.ID != first.ID || len(detail.Revisions) != 2 || detail.Revisions[0].ID != next.ID {
			t.Fatalf("catalogue after checks = %+v; want first active and only the verified advance staged", detail)
		}
		return next
	}
	if titleID == "microsoft-edge" {
		t.Run("reconciles-the-promoted-advance", func(t *testing.T) {
			testCuratedPromotion(t, delivery, fixedMac, title.TargetBundleIdentifier, first, version, sha256.Sum256(raw), stageAdvance)
			assertFixedAssignment(t, 2)
		})
		return
	}
	next := stageAdvance(t)
	assertFixedAssignment(t, 1)
	if titleID == "google-chrome" {
		t.Run("curated-policy", func(t *testing.T) {
			testCuratedPolicy(t, delivery, first, next, func(v string, hook func()) {
				version, raw, duringFetch = v, build(signer, v, false), hook
			})
			// Keep other feeds outside this fixture's due window.
			for _, other := range definitions {
				if other.ID != title.ID && other.ReleaseSource != nil {
					delivery.exec(t, `INSERT INTO mdm_package_catalogue_title_releases(title_id,source_url,attempted_at,status)
 VALUES ($1,$2,clock_timestamp(),'pending')`, other.ID, other.ReleaseSource.DiscoveryURL)
				}
			}
			testScheduledStage(t, delivery, func(v string, broken bool, hook func()) {
				version, raw, duringFetch = v, build(signer, v, broken), hook
			})
			assertFixedAssignment(t, 1)
		})
	}
}

func testCuratedPromotion(t *testing.T, f deliveryFixture, fixedMac uuid.UUID, bundle string, first pkgcatalogue.Revision, version string, digest [32]byte, stage func(*testing.T) pkgcatalogue.Revision) {
	t.Helper()
	pool := f.h.ApplicationPool()
	appsService, err := appinstall.NewService(pool, policyConsoleOrigin)
	if err != nil {
		t.Fatal(err)
	}
	inventoryService := inventory.NewService(pool)
	if err := f.service.EnableVendorDelivery(appsService, inventoryService); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: policyConsoleOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	assignPolicy, reconcile, target := f.cataloguePolicyCalls(t, router)
	followingMac := f.mac(t, 8191)
	assignPolicy(pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: followingMac.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved})
	for _, mac := range []uuid.UUID{fixedMac, followingMac} {
		query, err := inventoryService.Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList")
		if err != nil {
			t.Fatal(err)
		}
		f.answer(t, mac, query.CommandUUID, apps(map[string]any{"Identifier": bundle, "ShortVersion": first.TargetVersion, "Version": "42"}))
	}
	assertTarget := func(phase string, mac uuid.UUID, revision pkgcatalogue.Revision, state string) *pkgcatalogue.Attempt {
		t.Helper()
		got := target(mac)
		if got.Desired == nil || got.Desired.RevisionID != revision.ID || got.Desired.TargetVersion != revision.TargetVersion || got.State != state ||
			got.Observation.Version == nil || *got.Observation.Version != first.TargetVersion {
			t.Fatalf("%s: target = %+v; want %s for revision %s with inventory still at %s", phase, got, state, revision.ID, first.TargetVersion)
		}
		return got.LatestAttempt
	}
	assertNoUpdate := func(phase string) {
		t.Helper()
		if got := reconcile(); got.Queued != 0 || got.InventoryRequested != 0 || len(got.Failures) != 0 {
			t.Fatalf("%s: reconcile = %+v; want no action before promotion", phase, got)
		}
		for _, mac := range []uuid.UUID{fixedMac, followingMac} {
			if attempt := assertTarget(phase, mac, first, pkgcatalogue.StateVerified); attempt != nil {
				t.Fatalf("%s: unexpected delivery before promotion: %+v", phase, attempt)
			}
		}
	}
	assertHistory := func(revisionID *string) {
		t.Helper()
		history, err := f.service.ReadReleaseSource(f.ctx, f.auditor, f.item)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(history.Checks, func(row pkgcatalogue.ReleaseHistory) bool {
			if row.Status != "observed" || row.Version == nil || *row.Version != version {
				return false
			}
			if revisionID == nil {
				return row.RevisionID == nil
			}
			return row.RevisionID != nil && *row.RevisionID == *revisionID
		}) {
			t.Fatalf("history does not distinguish observation from admission: %+v", history)
		}
	}

	check, err := f.service.CheckCuratedRelease(f.ctx, f.owner, f.item)
	if err != nil || check.Status != "observed" || check.Version == nil || *check.Version != version {
		t.Fatalf("release check = %+v, %v; want upstream version %s", check, err, version)
	}
	assertHistory(nil)
	assertNoUpdate("observed only")

	next := stage(t)
	assertHistory(&next.ID)
	assertNoUpdate("staged but not approved")
	if _, err := f.service.ApproveRevision(f.ctx, f.owner, f.item, uuid.MustParse(next.ID), digest); err != nil {
		t.Fatal(err)
	}
	assertNoUpdate("approved but not promoted")
	if _, err := f.service.PromoteRevision(f.ctx, f.owner, f.item, uuid.MustParse(next.ID), digest); err != nil {
		t.Fatal(err)
	}
	if got := reconcile(); got.Queued != 1 || got.InventoryRequested != 0 || len(got.Failures) != 0 {
		t.Fatalf("after promotion: reconcile = %+v; want one update for the follow-approved assignment", got)
	}
	if attempt := assertTarget("after promotion", fixedMac, first, pkgcatalogue.StateVerified); attempt != nil {
		t.Fatalf("promotion queued an update for the fixed assignment: %+v", attempt)
	}
	attempt := assertTarget("after promotion", followingMac, next, pkgcatalogue.StateQueued)
	if attempt == nil || attempt.Reason != "update" || attempt.RevisionID != next.ID || attempt.Delivery.PackageSHA256 != next.PackageSHA256 ||
		attempt.Delivery.ExpectedVersion != version || attempt.Delivery.Queued.Command != "queued" {
		t.Fatalf("follow-approved delivery = %+v; want the promoted revision %s at %s", attempt, next.ID, version)
	}
	detail, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.Promotions) != 2 || detail.Promotions[0].RevisionID != next.ID || detail.Promotions[0].PreviousRevisionID == nil ||
		*detail.Promotions[0].PreviousRevisionID != first.ID || detail.Promotions[0].PromotedByUserID != f.owner.UserID {
		t.Fatalf("promotion history = %+v; want the owner-attributed change from %s to %s", detail.Promotions, first.ID, next.ID)
	}
}
