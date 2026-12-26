package pkgcatalogue_test

import (
	"context"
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
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

func TestReviewedReleaseCheckReadsMetadataWithoutFetchingOrStaging(t *testing.T) {
	t.Parallel()
	h := startSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	// Compose without an asset store or admission policy. Checking a release
	// should not need either, or any package bytes.
	service, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	owner := session(ctx, t, h, "owner")
	auditor := session(ctx, t, h, "auditor")
	definitions, err := service.ReadCatalogue(ctx, auditor)
	if err != nil {
		t.Fatal(err)
	}
	var title, manual, wrongFieldTitle titles.Title
	for _, definition := range definitions.CuratedTitles {
		switch definition.ID {
		case "google-chrome":
			title = definition
		case "zoom":
			manual = definition
		case "mozilla-firefox":
			wrongFieldTitle = definition
		}
	}
	if title.ReleaseSource == nil || manual.ID == "" || manual.ReleaseSource != nil || wrongFieldTitle.ReleaseSource == nil || wrongFieldTitle.TargetVersionField != titles.ShortVersionField {
		t.Fatal("catalogue read must expose the reviewed feed and the upload-only title separately")
	}
	seedItem := func(definition titles.Title, versionField string) string {
		t.Helper()
		id := uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_package_catalogue_items
 (id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,clock_timestamp())`, id, "Renamed fixture item", definition.InstallerIdentifier,
			definition.PublisherTeamID, definition.TargetBundleIdentifier, versionField, owner.UserID); err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := seedItem(title, title.TargetVersionField)
	manualID := seedItem(manual, manual.TargetVersionField)
	unmatchedID := seedItem(wrongFieldTitle, titles.BundleVersionField)

	version, status, requests := "100.1.2", http.StatusOK, 0
	service.WithSourceClient(&http.Client{Transport: curatedFixtureTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.Method != http.MethodGet || req.URL.String() != title.ReleaseSource.DiscoveryURL {
			t.Errorf("unexpected network request: %s %s", req.Method, req.URL)
		}
		return &http.Response{Request: req, StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(fmt.Sprintf(
			`{"token":%q,"version":%q,"url":"https://ignored.example.test/latest.pkg"}`, title.ReleaseSource.Token, version)))}, nil
	})})

	const origin = "https://console.example.test"
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}
	credentialsFor := func(t *testing.T, session auth.Session) (string, string) {
		t.Helper()
		credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
		csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), credentials.CSRFToken...))
		if _, err := pool.Exec(t.Context(), `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, session.ID, token[:], csrf[:]); err != nil {
			t.Fatal(err)
		}
		encode := base64.RawURLEncoding.EncodeToString
		return encode(credentials.SessionToken), encode(credentials.CSRFToken)
	}
	ownerToken, ownerCSRF := credentialsFor(t, owner)
	auditorToken, auditorCSRF := credentialsFor(t, auditor)
	call := func(ctx context.Context, method, item, path, token, csrf, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, method, "/api/v1/mdm/package-catalogue/items/"+item+path, strings.NewReader(body))
		request.Header.Set("Cookie", "__Host-brewmdm-session="+token+"; __Host-brewmdm-csrf="+csrf)
		request.Header.Set("X-CSRF-Token", csrf)
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
		}
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	check := func(ctx context.Context, item, token, csrf, body string) *httptest.ResponseRecorder {
		return call(ctx, http.MethodPost, item, "/release-check", token, csrf, body)
	}
	history := func(item string) pkgcatalogue.ReleaseSourceStatus {
		t.Helper()
		response := call(ctx, http.MethodGet, item, "/release-source", auditorToken, auditorCSRF, "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("history status = %d, body = %s; want a non-cached 200 response", response.Code, response.Body)
		}
		if strings.Contains(response.Body.String(), title.ReleaseSource.DiscoveryURL) {
			t.Fatalf("history exposes the full discovery URL: %s", response.Body)
		}
		var result pkgcatalogue.ReleaseSourceStatus
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	assertResult := func(item, result, wantVersion, reason string, checked bool) {
		t.Helper()
		response := check(ctx, item, ownerToken, ownerCSRF, `{}`)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("release check status = %d, body = %s; want a non-cached 200 result", response.Code, response.Body)
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got) != 4 || string(got["status"]) != fmt.Sprintf("%q", result) {
			t.Fatalf("unexpected check state: %s", response.Body)
		}
		for key, expected := range map[string]string{"version": wantVersion, "reason": reason} {
			value := "null"
			if expected != "" {
				value = fmt.Sprintf("%q", expected)
			}
			if string(got[key]) != value {
				t.Errorf("%s = %s, want %s", key, got[key], value)
			}
		}
		if checked {
			var at time.Time
			if err := json.Unmarshal(got["checkedAt"], &at); err != nil || at.IsZero() {
				t.Errorf("checkedAt = %s; want an observation time", got["checkedAt"])
			}
		} else if string(got["checkedAt"]) != "null" {
			t.Errorf("checkedAt = %s; no request was made", got["checkedAt"])
		}
	}
	if got := history(id); got.CustomHost != nil || got.Checks == nil || len(got.Checks) != 0 {
		t.Fatalf("unchecked history = %+v; want an empty array, not an unavailable source", got)
	}
	assertResult(id, "observed", version, "", true)
	version = "100.1.3"
	assertResult(id, "observed", version, "", true)
	assertResult(id, "observed", version, "", true)
	status = http.StatusServiceUnavailable
	assertResult(id, "failed", "", "source-unavailable", true)
	assertResult(manualID, "unsupported", "", "", false)
	assertResult(unmatchedID, "unsupported", "", "", false)
	if response := check(ctx, id, auditorToken, auditorCSRF, `{}`); response.Code != http.StatusForbidden {
		t.Errorf("auditor check = %d; want 403", response.Code)
	}
	if response := check(ctx, id, ownerToken, ownerCSRF, `{"sourceUrl":"https://ignored.example.test/releases.json"}`); response.Code != http.StatusBadRequest {
		t.Errorf("arbitrary source check = %d; want 400", response.Code)
	}
	got := history(id)
	wantVersions := []string{"", "100.1.3", "100.1.3", "100.1.2"}
	if len(got.Checks) != len(wantVersions) || got.CustomHost != nil {
		t.Fatalf("manual history = %+v; want newest-first results including the failure and the unchanged version", got)
	}
	for i, row := range got.Checks {
		if row.Trigger != "manual" || row.SourceHost == "" || row.RevisionID != nil || row.CheckedAt.IsZero() ||
			(i > 0 && (row.ID == got.Checks[i-1].ID || row.CheckedAt.After(got.Checks[i-1].CheckedAt))) {
			t.Fatalf("history row %d = %+v; want a distinct metadata-only check", i, row)
		}
		if i == 0 {
			if row.Status != "failed" || row.Version != nil || row.Reason == nil || *row.Reason != "source-unavailable" {
				t.Fatalf("latest check = %+v; want safe failure without a version", row)
			}
		} else if row.Status != "observed" || row.Version == nil || *row.Version != wantVersions[i] || row.Reason != nil {
			t.Fatalf("history row %d = %+v; want observed version %s", i, row, wantVersions[i])
		}
	}
	if manual := history(manualID); len(manual.Checks) != 0 {
		t.Fatalf("unsupported item inherited a reviewed check: %+v", manual)
	}
	if requests != 4 {
		t.Errorf("requests = %d; want one metadata request per eligible check and no installer requests", requests)
	}
	for _, feed := range []struct {
		name   string
		status int
	}{
		{"demoted_during_successful_metadata_read", http.StatusOK},
		{"demoted_during_failed_metadata_read", http.StatusServiceUnavailable},
	} {
		t.Run(feed.name, func(t *testing.T) {
			operator := session(t.Context(), t, h, "operator")
			token, csrf := credentialsFor(t, operator)
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			service.WithSourceClient(&http.Client{Transport: curatedFixtureTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.String() != title.ReleaseSource.DiscoveryURL {
					return nil, fmt.Errorf("unexpected request: %s %s", req.Method, req.URL)
				}
				close(entered)
				select {
				case <-release:
				case <-req.Context().Done():
					return nil, req.Context().Err()
				}
				return &http.Response{Request: req, StatusCode: feed.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(fmt.Sprintf(
					`{"token":%q,"version":"100.2.3"}`, title.ReleaseSource.Token)))}, nil
			})})
			var response *httptest.ResponseRecorder
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			go func() {
				defer close(done)
				response = check(ctx, id, token, csrf, `{}`)
			}()
			defer func() {
				cancel()
				<-done
			}()
			select {
			case <-entered:
			case <-done:
				t.Fatalf("response before the metadata read: %d, %s", response.Code, response.Body)
			case <-ctx.Done():
				t.Fatalf("metadata read did not start: %v", ctx.Err())
			}
			// Commit a current demotion while the metadata response is still held.
			// A lock held across that read would prevent this update from finishing.
			changed, err := pool.Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE) AND role='operator'`, operator.UserID)
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatalf("demote operator while metadata is held: changed=%d err=%v", changed.RowsAffected(), err)
			}
			close(release)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatalf("release check did not return: %v", ctx.Err())
			}
			if response.Code != http.StatusForbidden || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("release check after demotion = %d, body = %s; want a non-cached 403 without a check result", response.Code, response.Body)
			}
			var got map[string]json.RawMessage
			if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if string(got["error"]) != `"forbidden"` {
				t.Fatalf("release check after demotion did not report an authority refusal: %s", response.Body)
			}
			for _, key := range []string{"status", "version", "checkedAt", "reason"} {
				if _, present := got[key]; present {
					t.Errorf("refused release check still returned %s", key)
				}
			}
		})
	}
	detail, err := service.ReadItem(ctx, auditor, uuid.MustParse(id), nil)
	if err != nil || detail.Item.ActiveRevision != nil || len(detail.Revisions) != 0 || len(detail.Promotions) != 0 {
		t.Fatalf("item after checks = %+v, %v; want no revision, approval or promotion", detail, err)
	}
}
