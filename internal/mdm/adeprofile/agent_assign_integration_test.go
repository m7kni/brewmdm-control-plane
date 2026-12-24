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

func TestMountedADEAssignmentActorAttribution(t *testing.T) {
	t.Parallel()
	const browserDevice, device = "FIXTURE-BROWSER-MAC", "FIXTURE-AGENT-MAC"
	c := newConsoleWithRoutes(t, func(c *console, config *httpapi.RouterConfig) {
		pool := c.h.ApplicationPool()
		tokens, err := apitoken.NewService(pool)
		if err != nil {
			t.Fatal(err)
		}
		config.APITokens = &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(pool), Service: tokens, ExpectedOrigin: consoleOrigin}
	}, browserDevice, device)
	c.define()
	path := c.assignmentsPath()
	browser, delegated := uuid.New(), uuid.New()
	browserBody, agentBody := assignment(browser, browserDevice), assignment(delegated, device)
	if w := c.request(0, http.MethodPost, path, browserBody); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing browser session: HTTP %d", w.Code)
	}
	browserChange := decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, path, browserBody), http.StatusAccepted)
	if browserChange.ID != browser.String() || browserChange.Outcome != adeprofile.OutcomePending {
		t.Fatal("browser did not queue the exact change")
	}
	c.run(true)

	const management = "/api/v1/access/api-tokens"
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, c.owner)
	body, err := json.Marshal(map[string]any{"name": "fixture automation", "scopes": []apitoken.Scope{apitoken.AgentOperations}, "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	minted := c.request(ownerSession, http.MethodPost, management, string(body))
	var grant apitoken.Minted
	if minted.Code != http.StatusCreated || json.Unmarshal(minted.Body.Bytes(), &grant) != nil || grant.Secret == "" || grant.Token.ID == "" {
		t.Fatalf("fixture credential was not minted: HTTP %d", minted.Code)
	}
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE user_id=$1`, c.owner)
	bearer := func(secret, body string, mixed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, consoleOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+secret)
		if mixed {
			r.Header.Set("X-CSRF-Token", "unexpected-browser-state")
		}
		w := httptest.NewRecorder()
		c.router.ServeHTTP(w, r)
		return w
	}
	if w := bearer(grant.Secret, agentBody, true); w.Code != http.StatusBadRequest {
		t.Errorf("mixed browser and bearer request: HTTP %d", w.Code)
	}
	if w := bearer(uuid.NewString(), agentBody, false); w.Code != http.StatusUnauthorized {
		t.Errorf("unknown bearer: HTTP %d", w.Code)
	}
	beforeCalls := c.apple.calls
	if w := bearer(grant.Secret, assignment(delegated, "UNKNOWN-FIXTURE"), false); w.Code != http.StatusConflict {
		t.Fatalf("unknown device: HTTP %d, want 409", w.Code)
	}
	for range 2 {
		w := bearer(grant.Secret, agentBody, false)
		if w.Code != http.StatusAccepted {
			t.Fatalf("credential assignment or replay: HTTP %d, want 202", w.Code)
		}
		change := decode[adeprofile.Change](c, w, http.StatusAccepted)
		if change.ID != delegated.String() || change.Outcome != adeprofile.OutcomePending {
			t.Fatal("credential did not receive the exact pending change")
		}
	}
	if w := bearer(grant.Secret, assignment(delegated, "UNKNOWN-FIXTURE"), false); w.Code != http.StatusConflict {
		t.Errorf("change ID reused with a different body: HTTP %d", w.Code)
	}
	if beforeCalls != c.apple.calls {
		t.Fatal("assignment admission called the provider")
	}

	const route = "POST /api/v1/mdm/ade-profiles/{recordId}/assignments"
	var browserFacts, delegatedFacts, exactLink int
	err = c.h.ApplicationPool().QueryRow(t.Context(), `SELECT
 count(*) FILTER (WHERE c.id=$1 AND l.use_event_id IS NULL),
 count(*) FILTER (WHERE c.id=$2),
 count(*) FILTER (WHERE c.id=$2 AND u.actor_user_id=$3 AND u.actor_token_id=$4 AND u.request_operation=$5 AND r.resource_id=c.id)
FROM mdm_ade_profile_changes c
JOIN audit_events a ON a.subject_id=c.id AND a.actor_user_id=c.requested_by_user_id AND a.event_type='mdm.ade-profile.change-requested'
LEFT JOIN api_agent_domain_events l ON l.event_id=a.id
LEFT JOIN api_token_audit_events u ON u.id=l.use_event_id AND u.operation='use'
LEFT JOIN api_agent_resource_effects r ON r.use_event_id=u.id
WHERE c.id IN ($1,$2) AND c.requested_by_user_id=$3
 AND a.data='{"schemaVersion":1,"kind":"assign","deviceCount":1}'::jsonb`, browser, delegated, c.owner, grant.Token.ID, route).Scan(&browserFacts, &delegatedFacts, &exactLink)
	if err != nil || browserFacts != 1 || delegatedFacts != 1 || exactLink != 1 {
		t.Fatalf("assignment facts: browser %d, delegated %d, exact credential link %d (%v)", browserFacts, delegatedFacts, exactLink, err)
	}
	document := decode[struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/openapi.json", ""), http.StatusOK)
	if document.Operations[route] != "mdm.ade.manage" {
		t.Error("live OpenAPI does not describe the mounted bearer capability")
	}
	beforeAssignments := c.apple.assignments
	c.run(true)
	c.run(false)
	if c.apple.assignments != beforeAssignments+1 {
		t.Fatal("assignment replay did not produce exactly one provider assignment")
	}
	if result := c.change(delegated); result.Outcome != adeprofile.OutcomeCompleted || len(result.Devices) != 1 || result.Devices[0].Serial != device {
		t.Fatal("the existing worker did not settle exactly the admitted assignment")
	}
	if w := c.request(ownerSession, http.MethodDelete, management+"/"+grant.Token.ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("fixture revocation: HTTP %d", w.Code)
	}
	if w := bearer(grant.Secret, agentBody, false); w.Code != http.StatusUnauthorized {
		t.Errorf("revoked credential replay: HTTP %d", w.Code)
	}
}
