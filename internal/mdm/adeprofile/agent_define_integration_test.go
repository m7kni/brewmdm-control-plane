package adeprofile_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
)

func TestOwnerAgentCredentialDefinesADEProfile(t *testing.T) {
	t.Parallel()
	c := newConsoleWithRoutes(t, func(c *console, config *httpapi.RouterConfig) {
		pool := c.h.ApplicationPool()
		tokens, err := apitoken.NewService(pool)
		if err != nil {
			t.Fatal(err)
		}
		config.APITokens = &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(pool), Service: tokens.EnableReadScopes(), ExpectedOrigin: consoleOrigin}
	}, "SERIAL-A")
	const path = "/api/v1/mdm/ade-profiles"
	const operation = "POST " + path
	if w := c.request(operatorSession, http.MethodPost, path, definition(uuid.New(), nil)); w.Code != http.StatusForbidden {
		t.Fatalf("browser without mdm.ade.manage = %d, want 403", w.Code)
	}
	browserID := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, path, definition(browserID, nil)), http.StatusAccepted)
	c.run(true)
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, c.owner)
	var agentTokenID string
	mint := func(scope apitoken.Scope) string {
		t.Helper()
		body, err := json.Marshal(map[string]any{"name": string(scope), "scopes": []apitoken.Scope{scope}, "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		minted := decode[apitoken.Minted](c, c.request(ownerSession, http.MethodPost, "/api/v1/access/api-tokens", string(body)), http.StatusCreated)
		if scope == apitoken.AgentOperations {
			agentTokenID = minted.Token.ID
		}
		return minted.Secret
	}
	agent, narrow := mint(apitoken.AgentOperations), mint(apitoken.FleetRead)
	doc := decode[struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/openapi.json", ""), http.StatusOK)
	c.seed(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1`, c.owner)
	const fixtureName = "Fixture agent profile"
	id := uuid.New()
	body := definition(id, map[string]any{"profileName": fixtureName})
	if w := c.request(ownerSession, http.MethodPost, path, body); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked browser = %d, want 401", w.Code)
	}
	post := func(secret, body string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, consoleOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+secret)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		c.router.ServeHTTP(w, r)
		return w
	}
	before := c.apple.calls
	change := decode[adeprofile.Change](c, post(agent, body, nil), http.StatusAccepted)
	if change.ID != id.String() || change.Outcome != adeprofile.OutcomePending || c.apple.calls != before {
		t.Fatal("bearer did not queue exactly the requested definition before the provider call")
	}
	if doc.Operations[operation] != "mdm.ade.manage" {
		t.Error("live OpenAPI does not describe the mounted bearer capability")
	}
	if w := post(narrow, body, nil); w.Code != http.StatusForbidden {
		t.Errorf("narrow fleet token = %d, want 403", w.Code)
	}
	if w := post(agent, body, map[string]string{"Origin": consoleOrigin}); w.Code != http.StatusBadRequest {
		t.Errorf("bearer with browser framing = %d, want 400", w.Code)
	}
	if w := post(agent, body, map[string]string{"Idempotency-Key": "definition-key"}); w.Code != http.StatusBadRequest {
		t.Errorf("bearer with an extra replay key = %d, want 400", w.Code)
	}
	if w := post(agent, definition(uuid.New(), map[string]any{"url": "https://other.example.test"}), nil); w.Code != http.StatusBadRequest {
		t.Errorf("bearer with a caller-chosen URL = %d, want 400", w.Code)
	}
	replay := decode[adeprofile.Change](c, post(agent, body, nil), http.StatusAccepted)
	if replay.ID != change.ID || !replay.RequestedAt.Equal(change.RequestedAt) {
		t.Fatal("repeat did not return the stored change")
	}
	if w := post(agent, definition(id, nil), nil); w.Code != http.StatusConflict {
		t.Errorf("same change ID with changed definition = %d, want 409", w.Code)
	}
	var effects, browserEffects, activeSessions, totalChanges int
	err := c.h.ApplicationPool().QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM mdm_ade_profile_changes c JOIN audit_events a ON a.subject_id=c.id
   JOIN api_agent_domain_events d ON d.event_id=a.id JOIN api_token_audit_events u ON u.id=d.use_event_id
   WHERE c.id=$1 AND c.requested_by_user_id=$2 AND a.actor_user_id=$2 AND a.event_type='mdm.ade-profile.change-requested'
     AND a.data='{"schemaVersion":1,"kind":"define","deviceCount":0}'::jsonb AND u.actor_user_id=$2
     AND u.actor_kind='api-token' AND u.operation='use' AND u.request_operation=$3 AND u.actor_token_id=$5 AND u.subject_token_id=$5),
 (SELECT count(*) FROM audit_events a LEFT JOIN api_agent_domain_events d ON d.event_id=a.id
   WHERE a.subject_id=$4 AND a.actor_user_id=$2 AND a.event_type='mdm.ade-profile.change-requested' AND d.use_event_id IS NULL),
 (SELECT count(*) FROM sessions WHERE user_id=$2 AND revoked_at IS NULL),
 (SELECT count(*) FROM mdm_ade_profile_changes)`, id, c.owner, operation, browserID, agentTokenID).Scan(&effects, &browserEffects, &activeSessions, &totalChanges)
	if err != nil || effects != 1 || browserEffects != 1 || activeSessions != 0 || totalChanges != 2 || c.apple.calls != before {
		t.Fatalf("wanted one linked value-free bearer event, one browser event, no new sessions or extra change: %d/%d/%d/%d (%v)", effects, browserEffects, activeSessions, totalChanges, err)
	}
}
