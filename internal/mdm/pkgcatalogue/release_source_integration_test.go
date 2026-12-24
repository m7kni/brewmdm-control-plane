package pkgcatalogue_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestMountedSavedCatalogueSourceStagesOnlyAnUnapprovedRevision(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	item := f.item(t)
	firstBytes := f.build(t, "trusted", nil)
	first, _, err := f.service.AdmitRevision(f.ctx, f.owner, item, bytes.NewReader(firstBytes), int64(len(firstBytes)), nil)
	if err != nil {
		t.Fatal(err)
	}
	firstID, firstDigest := uuid.MustParse(first.ID), sha256.Sum256(firstBytes)
	if _, err := f.service.ApproveRevision(f.ctx, f.owner, item, firstID, firstDigest); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.PromoteRevision(f.ctx, f.owner, item, firstID, firstDigest); err != nil {
		t.Fatal(err)
	}

	const source = "https://vendor.example.test/download/latest.pkg"
	next := f.build(t, "trusted", func(p *flatpkgtest.Package) {
		p.ShortVersion = "9.8.7"
		withDistributionCheck(p, `<volume-check script="true"><allowed-os-versions><os-version min="14.2"/></allowed-os-versions></volume-check>`)
	})
	requests, upstream := 0, http.StatusOK
	f.service.WithSourceClient(&http.Client{Transport: curatedFixtureTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.String() != source {
			t.Fatalf("unexpected installer request: %s", req.URL)
		}
		return &http.Response{Request: req, StatusCode: upstream, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(next))}, nil
	})})

	const origin = "https://console.example.test"
	router := chi.NewRouter()
	pool := f.h.ApplicationPool()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}
	tokens := func(session auth.Session) (string, string) {
		t.Helper()
		credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
		csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), credentials.CSRFToken...))
		if _, err := pool.Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, session.ID, token[:], csrf[:]); err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(credentials.SessionToken), base64.RawURLEncoding.EncodeToString(credentials.CSRFToken)
	}
	owner, ownerCSRF := tokens(f.owner)
	auditor, auditorCSRF := tokens(f.auditor)
	call := func(method, endpoint, body, token, csrf string, want int) []byte {
		t.Helper()
		path := "/api/v1/mdm/package-catalogue/items/" + item.String() + endpoint
		req := httptest.NewRequestWithContext(f.ctx, method, path, strings.NewReader(body))
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
		}
		req.Header.Set("Cookie", "__Host-brewmdm-session="+token+"; __Host-brewmdm-csrf="+csrf)
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		if resp.Code != want || resp.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s = %d %s; want non-cached %d", method, endpoint, resp.Code, resp.Body, want)
		}
		return resp.Body.Bytes()
	}

	const configure = "/release-source"
	const stage = "/revisions"
	const fromSaved = `{"savedSource":true}`
	digest := fmt.Sprintf("%x", sha256.Sum256(next))
	config := fmt.Sprintf(`{"sourceUrl":%q,"packageSha256":%q}`, source, digest)
	call(http.MethodPost, configure, config, auditor, auditorCSRF, http.StatusForbidden)
	call(http.MethodPost, configure, `{"sourceUrl":"https://vendor.example.test/latest.pkg?token=synthetic"}`, owner, ownerCSRF, http.StatusBadRequest)
	call(http.MethodPost, configure, config, owner, ownerCSRF, http.StatusOK)
	call(http.MethodPost, configure, config, owner, ownerCSRF, http.StatusOK)
	call(http.MethodPost, stage, fromSaved, auditor, auditorCSRF, http.StatusForbidden)
	call(http.MethodPost, stage, `{"savedSource":true,"sourceUrl":"https://another.example.test/latest.pkg"}`, owner, ownerCSRF, http.StatusBadRequest)
	if requests != 0 {
		t.Fatalf("setup or refusal fetched %d installers", requests)
	}
	var staged struct {
		ID, TargetVersion, PackageSHA256 string
		MinimumMacOS, MinimumMacOSSource string
		Approval                         *pkgcatalogue.Approval
		Active                           bool
	}
	if err := json.Unmarshal(call(http.MethodPost, stage, fromSaved, owner, ownerCSRF, http.StatusCreated), &staged); err != nil {
		t.Fatal(err)
	}
	if staged.ID == "" || staged.TargetVersion != "9.8.7" || staged.PackageSHA256 != digest || staged.Approval != nil || staged.Active {
		t.Fatalf("staged revision = %+v; want signed advance, without approval or promotion", staged)
	}
	if staged.MinimumMacOS != "14.2" || staged.MinimumMacOSSource != "signed-distribution" {
		t.Fatal("saved source revision lacks its signed Distribution minimum")
	}
	upstream = http.StatusServiceUnavailable
	call(http.MethodPost, stage, fromSaved, owner, ownerCSRF, http.StatusUnprocessableEntity)

	var history struct {
		CustomHost string
		Checks     []struct {
			Trigger, Status, SourceHost string
			RevisionID, Version, Reason *string
		}
	}
	raw := call(http.MethodGet, configure, "", auditor, auditorCSRF, http.StatusOK)
	if err := json.Unmarshal(raw, &history); err != nil {
		t.Fatal(err)
	}
	if history.CustomHost != "vendor.example.test" || len(history.Checks) != 2 || bytes.Contains(raw, []byte(source)) {
		t.Fatalf("release source status = %s; want the host and two outcomes without the URL", raw)
	}
	failed, observed := history.Checks[0], history.Checks[1]
	if failed.Status != "failed" || failed.Reason == nil || *failed.Reason != "source-unavailable" || failed.RevisionID != nil ||
		observed.Status != "observed" || observed.Trigger != "manual" || observed.Version == nil || *observed.Version != "9.8.7" ||
		observed.RevisionID == nil || *observed.RevisionID != staged.ID {
		t.Fatalf("release history = %s; want the failed fetch and the earlier verified revision", raw)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.release-source-changed'
 AND subject_id=$1 AND actor_user_id=$2 AND data->>'configured'='true' AND data->>'sessionId'=$3`, item, f.owner.UserID, f.owner.ID); n != 1 {
		t.Fatalf("attributed source configuration events = %d; want one despite the replay", n)
	}
	call(http.MethodPost, configure, `{"sourceUrl":""}`, owner, ownerCSRF, http.StatusOK)
	call(http.MethodPost, stage, fromSaved, owner, ownerCSRF, http.StatusConflict)
	detail, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
	if err != nil || detail.Item.ActiveRevision == nil || detail.Item.ActiveRevision.ID != first.ID || len(detail.Revisions) != 2 || requests != 2 {
		t.Fatalf("after failed fetch and clear: detail=%+v requests=%d err=%v; want original active revision and only the valid advance staged", detail, requests, err)
	}
}
