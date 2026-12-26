package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

func TestSCIMConsoleRoutes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startSCIMRouteHarness(t)
	owner, member, _, identity := seedSCIMRouteIdentities(ctx, t, h)
	pool := h.ApplicationPool()
	operator := seedSCIMRouteSession(ctx, t, h, member)
	service, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://console.example.test"
	const statusPath = "/api/v1/scim/status"
	const previewPath = "/api/v1/scim/group-mappings/preview"
	const groupID = "fixture/group"
	const groupPath = "/api/v1/scim/group-mappings/fixture%2Fgroup"
	const previewBody = `{"externalGroupId":"` + groupID + `","role":"auditor","scope":{"kind":"fleet"}}`
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}, SCIM: &SCIMRoutesConfig{Service: service, Sessions: sessions, ExpectedOrigin: origin}})
	if err != nil {
		t.Fatal(err)
	}
	browser := func(method, path, body string, actor *scimRouteSessions, alter func(*http.Request)) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if method != http.MethodGet {
			request.Header.Set("Origin", origin)
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if actor != nil {
			addBrowserSessionCredentials(request, actor.token[:], actor.csrf[:])
		}
		if alter != nil {
			alter(request)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	status := func(response *httptest.ResponseRecorder, want int) {
		t.Helper()
		if response.Code != want {
			t.Fatalf("SCIM console returned HTTP %d, want %d", response.Code, want)
		}
	}

	initial := browser(http.MethodGet, statusPath, "", &owner, nil)
	status(initial, http.StatusOK)
	if !strings.Contains(initial.Body.String(), `"baseUrl":"`+origin+`/scim/v2"`) || !strings.Contains(initial.Body.String(), `"bearerCreatedAt":null`) || !strings.Contains(initial.Body.String(), `"lastRequestAt":null`) {
		t.Fatal("empty SCIM setup must expose the configured endpoint but no bearer or request time")
	}
	for _, read := range []struct{ method, path, body string }{
		{http.MethodGet, statusPath, ""}, {http.MethodPost, previewPath, previewBody},
	} {
		status(browser(read.method, read.path, read.body, &operator, nil), http.StatusUnauthorized)
		status(browser(read.method, read.path, read.body, &owner, func(r *http.Request) {
			r.Header.Del("X-CSRF-Token")
		}), http.StatusUnauthorized)
		status(browser(read.method, read.path, read.body, &owner, func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}), http.StatusBadRequest)
	}

	rotated := browser(http.MethodPost, "/api/v1/scim/credentials/rotate", "", &owner, nil)
	status(rotated, http.StatusCreated)
	var issued struct{ Token string }
	if err := json.Unmarshal(rotated.Body.Bytes(), &issued); err != nil || issued.Token == "" || rotated.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("rotation must return a one-time bearer in a no-store response")
	}
	status(browser(http.MethodGet, statusPath, "", nil, func(r *http.Request) {
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Del("Sec-Fetch-Mode")
		r.Header.Set("Authorization", "Bearer "+issued.Token)
	}), http.StatusUnauthorized)
	status(browser(http.MethodGet, statusPath, "", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+issued.Token)
	}), http.StatusBadRequest)
	for _, bad := range []string{
		`{"externalGroupId":"fixture-group","role":"owner","scope":{"kind":"fleet"}}`,
		`{"externalGroupId":"fixture-group","role":"admin","scope":{"kind":"groups","deviceGroupIds":[]}}`,
		`{"externalGroupId":"fixture-group","role":"operator","role":"admin","scope":{"kind":"fleet"}}`,
		`{"externalGroupId":"fixture-group","role":"auditor","scope":{"kind":"groups","deviceGroupIds":null}}`,
		`{"externalGroupId":"fixture-group","role":"auditor"}`,
	} {
		status(browser(http.MethodPost, previewPath, bad, &owner, nil), http.StatusBadRequest)
	}
	status(browser(http.MethodPut, groupPath, `{"role":"operator","scope":{"kind":"fleet"}}`, &owner, nil), http.StatusBadRequest)
	for _, change := range []struct{ path, role string }{{groupPath, "admin"}, {"/api/v1/scim/group-mappings/overlap", "operator"}, {"/api/v1/scim/group-mappings/awaiting-push", "auditor"}} {
		id := strings.TrimPrefix(change.path, "/api/v1/scim/group-mappings/")
		if change.path == groupPath {
			id = groupID
		}
		scope := `{"kind":"fleet"}`
		if id == "overlap" {
			scope = `{"kind":"groups","deviceGroupIds":[]}`
		}
		preview := browser(http.MethodPost, previewPath, `{"externalGroupId":"`+id+`","role":"`+change.role+`","scope":`+scope+`}`, &owner, nil)
		status(preview, http.StatusOK)
		var projected struct{ Version string }
		if err := json.Unmarshal(preview.Body.Bytes(), &projected); err != nil || len(projected.Version) != 64 {
			t.Fatalf("mapping version: %v", err)
		}
		save := `{"role":"` + change.role + `","scope":` + scope + `,"expectedVersion":"` + projected.Version + `"}`
		status(browser(http.MethodPut, change.path, save, &owner, nil), http.StatusNoContent)
		status(browser(http.MethodPut, change.path, save, &owner, nil), http.StatusConflict)
	}
	for _, id := range []string{groupID, "overlap"} {
		typeName := "urn:ietf:params:scim:schemas:core:2.0:Group"
		document := fmt.Sprintf(`{"schemas":[%q],"externalId":%q,"displayName":"Fixture group","members":[{"value":%q}]}`, typeName, id, identity.String())
		status(performSCIMRoute(router, http.MethodPost, "/scim/v2/Groups", document, "Bearer "+issued.Token), http.StatusCreated)
	}
	status(performSCIMRoute(router, http.MethodGet, "/scim/v2/Users?filter=private-fixture-filter", "", "Bearer "+issued.Token), http.StatusBadRequest)
	status(performSCIMRoute(router, http.MethodGet, "/scim/v2/Groups", "", "Bearer invalid-fixture-bearer"), http.StatusUnauthorized)

	read := browser(http.MethodGet, statusPath, "", &owner, nil)
	status(read, http.StatusOK)
	if read.Header().Get("Cache-Control") != "no-store" || strings.Contains(read.Body.String(), issued.Token) || strings.Contains(read.Body.String(), "private-fixture-filter") || strings.Contains(read.Body.String(), "invalid-fixture-bearer") {
		t.Fatal("SCIM status exposes sensitive data or is cacheable")
	}
	var state struct {
		BearerCreatedAt  *time.Time
		LastRequestAt    *time.Time
		LastUnverifiedAt *time.Time
		Groups           []struct {
			ExternalGroupID string
			DisplayName     *string
			Role            string
			MemberCount     int
		}
		Requests []struct {
			Method, Resource string
			Status           int
			At               time.Time
		}
	}
	if err := json.Unmarshal(read.Body.Bytes(), &state); err != nil {
		t.Fatalf("SCIM status is not readable: %v", err)
	}
	if state.BearerCreatedAt == nil || state.LastRequestAt == nil || state.LastUnverifiedAt == nil || state.LastUnverifiedAt.Before(*state.LastRequestAt) || len(state.Requests) != 3 || !state.LastRequestAt.Equal(state.Requests[0].At) || state.Requests[0].Status != http.StatusBadRequest || state.Requests[0].Method != http.MethodGet || state.Requests[0].Resource != "/Users" || state.Requests[1].Status != http.StatusCreated {
		t.Fatal("SCIM status did not show the latest provider request and refusal")
	}
	if len(state.Groups) != 3 || state.Groups[0].ExternalGroupID != groupID || state.Groups[0].DisplayName == nil || *state.Groups[0].DisplayName != "Fixture group" || state.Groups[0].MemberCount != 1 || state.Groups[0].Role != "admin" || state.Groups[2].ExternalGroupID != "awaiting-push" || state.Groups[2].DisplayName != nil {
		t.Fatal("SCIM status did not distinguish pushed groups and pending mappings")
	}

	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '2 hours' WHERE id=$1`, owner.session.ID); err != nil {
		t.Fatal(err)
	}
	preview := browser(http.MethodPost, previewPath, previewBody, &owner, nil)
	status(preview, http.StatusOK)
	var impact struct {
		Version string
		Changes []struct{ UserName, CurrentRole, NextRole string }
	}
	if err := json.Unmarshal(preview.Body.Bytes(), &impact); err != nil || len(impact.Changes) != 1 || impact.Changes[0].UserName != "subject-b" || impact.Changes[0].CurrentRole != "admin" || impact.Changes[0].NextRole != "operator" {
		t.Fatal("mapping preview did not show the lower effective role from overlapping membership")
	}
	save := `{"role":"auditor","scope":{"kind":"fleet"},"expectedVersion":"` + impact.Version + `"}`
	refused := browser(http.MethodPut, groupPath, save, &owner, nil)
	status(refused, http.StatusForbidden)
	if !strings.Contains(refused.Body.String(), `"error":"step-up-required"`) {
		t.Fatal("stale mapping write did not ask for in-place step-up")
	}
	refused = browser(http.MethodPost, "/api/v1/scim/credentials/rotate", "", &owner, nil)
	status(refused, http.StatusForbidden)
	if !strings.Contains(refused.Body.String(), `"error":"step-up-required"`) {
		t.Fatal("stale rotation did not ask for in-place step-up")
	}
	var role string
	if err := pool.QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1)`, member).Scan(&role); err != nil || role != "admin" {
		t.Fatal("preview or refused save modified the effective role")
	}
	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, owner.session.ID); err != nil {
		t.Fatal(err)
	}
	status(browser(http.MethodPut, groupPath, save, &owner, nil), http.StatusNoContent)
	var emptyLimit bool
	if err := pool.QueryRow(ctx, `SELECT role,limited AND NOT EXISTS(SELECT FROM access_assignment_groups WHERE assignment_id=a.id) FROM access_assignments a WHERE user_id=$1`, member).Scan(&role, &emptyLimit); err != nil || role != "operator" || !emptyLimit {
		t.Fatal("saved mapping did not match the previewed effective role")
	}
}
