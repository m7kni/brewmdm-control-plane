package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestProductionFileVaultBearerReachesApprovalBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	tokens, err := newServingAPITokenService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, h, idp, fileVaultServingEnvironment(idp.server.URL, "production"), func(routes *httpapi.RouterConfig) {
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: routes.BrowserSessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
	})
	owner := console.signIn(oidcOnlySubject)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	input := `{"name":"fixture approval boundary","scopes":["agent:operations","agent:device-secrets"],"expiresAt":"` + time.Now().UTC().Add(time.Hour).Format(time.RFC3339) + `"}`
	issued := console.browserRequest(owner, http.MethodPost, "/api/v1/access/api-tokens", input)
	var credential apitoken.Minted
	if issued.Code != http.StatusCreated || json.Unmarshal(issued.Body.Bytes(), &credential) != nil || credential.Secret == "" {
		t.Fatalf("synthetic credential mint = %d, want 201", issued.Code)
	}
	request := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+"/api/v1/mdm/filevault/devices/fixture-unreviewed/recovery-key/reveal", strings.NewReader(`{"approvalId":"`+uuid.NewString()+`"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+credential.Secret)
	response := console.record(request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), `"error":"forbidden"`) {
		t.Fatalf("production approval boundary = %d, want generic 403 for unknown approval", response.Code)
	}
	var uses int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events WHERE actor_token_id=$1 AND operation='use' AND request_operation='POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal'`, credential.Token.ID).Scan(&uses)
	if err != nil || uses != 1 {
		t.Fatal("refusal did not follow admission of the scoped credential to the exact route")
	}
}
