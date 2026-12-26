package main

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

func TestServingOIDCCustomRoleProjectsOnlyCurrentCapabilities(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	limits, err := adminapi.LimitsV1()
	must(err)
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		appender := audit.NewPostgresAppender()
		sessions := routes.BrowserSessions
		routes.AccessLifecycle = &httpapi.AccessLifecycleRoutesConfig{
			Sessions: sessions, Service: access.NewService(pool, appender), ExpectedOrigin: firstOwnerOrigin,
		}
		routes.OwnerWaveTwo = &httpapi.OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes),
			Activation: policy.NewService(pool, nil, appender), Compliance: compliance.NewService(pool, appender),
			ExpectedOrigin: firstOwnerOrigin, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		}
	})
	const (
		sessionPath = "/api/v1/session"
		devicesPath = "/api/v1/devices"
	)
	type view struct {
		Authenticated bool               `json:"authenticated"`
		UserID        string             `json:"userId"`
		Role          authz.Role         `json:"role"`
		Capabilities  []authz.Capability `json:"capabilities"`
	}
	read := func(account consoleAccount) view {
		t.Helper()
		response := console.browserRequest(account, http.MethodGet, sessionPath, "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("session GET: status %d, want uncached 200", response.Code)
		}
		var got view
		must(json.Unmarshal(response.Body.Bytes(), &got))
		return got
	}
	assertCustomView := func(got view, userID string, want []authz.Capability) {
		t.Helper()
		if !got.Authenticated || got.UserID != userID || got.Role != authz.Custom || got.Capabilities == nil || !slices.Equal(got.Capabilities, want) {
			t.Fatalf("custom session: authenticated=%t role=%q capabilities=%v; want the assigned user and exact capabilities %v", got.Authenticated, got.Role, got.Capabilities, want)
		}
	}
	owner := console.signIn(oidcOnlySubject)
	ownerView := read(owner)
	if !ownerView.Authenticated || uuid.Validate(ownerView.UserID) != nil || ownerView.Role != authz.Owner || !slices.Contains(ownerView.Capabilities, authz.FleetRead) {
		t.Fatal("Owner session did not project the Owner role and fleet read")
	}
	if status := console.call(owner, http.MethodGet, devicesPath, "", nil); status != http.StatusOK {
		t.Fatalf("Owner fleet read: status %d, want 200", status)
	}

	// Seed definitions only. Access assignment and OIDC sign-in establish
	// the real users, sessions and paired cookies.
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	assign := func(subject, name string, grant authz.Capability) (uuid.UUID, string) {
		t.Helper()
		roleID := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, $2, 1, $3, clock_timestamp(), $3, clock_timestamp())`, roleID, name, ownerView.UserID)
		must(err)
		_, err = pool.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, roleID, grant)
		must(err)
		var assigned struct {
			UserID       string `json:"userId"`
			CustomRoleID string `json:"customRoleId"`
		}
		assignment := console.browserRequest(owner, http.MethodPost, "/api/v1/access/users", `{"subject":"`+subject+`","customRoleId":"`+roleID.String()+`","scope":{"kind":"fleet"}}`)
		if assignment.Code != http.StatusCreated || json.Unmarshal(assignment.Body.Bytes(), &assigned) != nil || uuid.Validate(assigned.UserID) != nil || assigned.CustomRoleID != roleID.String() {
			t.Fatalf("preassign %s: status %d", subject, assignment.Code)
		}
		return roleID, assigned.UserID
	}
	const fleetSubject, policySubject = "fixture-fleet-reader", "fixture-policy-reader"
	roleID, readerID := assign(fleetSubject, "Fixture fleet reader", authz.FleetRead)
	_, deniedID := assign(policySubject, "Fixture policy reader", authz.PolicyRead)
	if ownerView.UserID == readerID || ownerView.UserID == deniedID || readerID == deniedID {
		t.Fatal("Owner, fleet reader and policy reader must have distinct user IDs")
	}
	reader := console.signIn(fleetSubject)
	denied := console.signIn(policySubject)
	refresh := func(want []authz.Capability) {
		t.Helper()
		response := console.browserRequest(reader, http.MethodPost, sessionPath+"/refresh", "{}")
		if response.Code != http.StatusOK || fixtureCookie(t, response, reader.session.Name).Value != reader.session.Value || fixtureCookie(t, response, reader.csrf.Name).Value != reader.csrf.Value {
			t.Fatalf("custom session refresh did not keep paired cookies: status %d", response.Code)
		}
		var refreshed struct {
			Session view `json:"session"`
		}
		must(json.Unmarshal(response.Body.Bytes(), &refreshed))
		assertCustomView(refreshed.Session, readerID, want)
	}
	assertCustomView(read(reader), readerID, []authz.Capability{authz.FleetRead})
	refresh([]authz.Capability{authz.FleetRead})
	if status := console.call(reader, http.MethodGet, devicesPath, "", nil); status != http.StatusOK {
		t.Fatalf("fleet read with grant: status %d, want 200", status)
	}
	// Both custom sessions are live together. The role label and another
	// valid grant must not let the policy reader inherit the fleet reader's access.
	if status := console.call(denied, http.MethodGet, devicesPath, "", nil); status != http.StatusForbidden {
		t.Fatalf("fleet read with only the policy grant: status %d, want 403", status)
	}
	assertCustomView(read(denied), deniedID, []authz.Capability{authz.PolicyRead})

	// Change the committed role, not the session. No new sign-in may be
	// needed to lose the grant, including when the browser refreshes.
	_, err = pool.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id = $1 AND capability = $2`, roleID, authz.FleetRead)
	must(err)
	assertCustomView(read(reader), readerID, []authz.Capability{})
	refresh([]authz.Capability{})
	if status := console.call(reader, http.MethodGet, devicesPath, "", nil); status != http.StatusForbidden {
		t.Fatalf("fleet read after grant removal: status %d, want 403", status)
	}

	var document struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum []any `json:"enum"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/openapi.json", "", &document); status != http.StatusOK {
		t.Fatalf("read serving OpenAPI: status %d", status)
	}
	if values := document.Components.Schemas["BrowserSessionView"].Properties["role"].Enum; !slices.Contains(values, any("custom")) {
		t.Fatalf("serving session role enum omits custom: %v", values)
	}
}
