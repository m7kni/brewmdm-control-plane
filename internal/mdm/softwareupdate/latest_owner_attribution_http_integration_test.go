package softwareupdate_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const (
	latestResolutionEvent = "mdm.update-latest.resolution-committed"
	latestResolutionPath  = "/api/v1/mdm/update-latest/resolutions"
	latestResolutionOp    = "POST " + latestResolutionPath
	latestOrigin          = "https://control.example.test"
	latestEmptyResolve    = `{"acknowledgements":{}}`
)

type latestAttributionReady struct{}

func (latestAttributionReady) Ready(context.Context) error { return nil }

func latestAttributionRouter(t *testing.T, h *testdb.Harness, service *softwareupdate.LatestOwner) (http.Handler, *apitoken.Service) {
	t.Helper()
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	tokens.EnableReadScopes()
	sessions := auth.NewStore(h.ApplicationPool())
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion:  "test",
		Ready:           latestAttributionReady{},
		APITokens:       &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: latestOrigin},
		MDMUpdateLatest: &httpapi.MDMUpdateLatestRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: latestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router, tokens
}

func mintLatestFixtureToken(t *testing.T, tokens *apitoken.Service, owner auth.Session, scope apitoken.Scope) apitoken.Minted {
	t.Helper()
	minted, err := tokens.Mint(t.Context(), owner, apitoken.MintInput{Name: "Fixture agent", Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil || minted.Token.ID == "" || minted.Secret == "" {
		t.Fatal("fixture token could not be issued")
	}
	return minted
}

func latestBearerRequest(secret, key, body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, latestOrigin+latestResolutionPath, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+secret)
	request.Header.Set("Idempotency-Key", key)
	return request
}

func latestServe(router http.Handler, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func latestCommittedLaptop(t *testing.T, h *testdb.Harness, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("resolution returned HTTP %d, want 200", response.Code)
	}
	var body softwareupdate.LatestResolveResult
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Roles) != 1 || body.Roles[0].Role != "laptop" ||
		body.Roles[0].Outcome != softwareupdate.LatestOutcomeCommitted || body.Roles[0].Resolution.Effective == nil {
		t.Fatal("laptop did not report its committed resolution")
	}
	var revision int64
	var accepted string
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT resolution_revision,resolved_os_version FROM mdm_update_latest_intents WHERE role='laptop'`).Scan(&revision, &accepted); err != nil {
		t.Fatal(err)
	}
	if revision != 1 || accepted != "27.0.1" {
		t.Fatalf("stored target or revision missing: revision %d", revision)
	}
}

func TestMountedLatestResolutionAttribution(t *testing.T) {
	t.Parallel()
	for _, browser := range []bool{true, false} {
		name := "bearer"
		if browser {
			name = "browser"
		}
		t.Run(name, func(t *testing.T) {
			fault := &resolveCommitFault{}
			fault.fired.Store(true)
			h, service, owner := resolveHTTPFixture(t, fault)
			if _, err := h.AdminPool().Exec(t.Context(), `DELETE FROM mdm_update_latest_intents WHERE role='server'`); err != nil {
				t.Fatal(err)
			}
			router, tokens := latestAttributionRouter(t, h, service)
			const key = "synthetic-initial-resolution-key"
			if browser {
				response := latestServe(router, latestBrowserRequest(key, latestEmptyResolve, 0x22, 0x33))
				latestCommittedLaptop(t, h, response)
				assertLatestBrowserFacts(t, h, owner, latestFact{"laptop", 1, "stored"})
				return
			}
			token := mintLatestFixtureToken(t, tokens, owner, apitoken.AgentOperations)
			response := latestServe(router, latestBearerRequest(token.Secret, key, latestEmptyResolve))
			latestCommittedLaptop(t, h, response)
			use := nextLatestUse(t, h, owner, token.Token.ID, newLatestUseSet())
			assertLatestAgentFacts(t, h, owner, use, latestFact{"laptop", 1, "stored"})
		})
	}
	t.Run("mixed-cohorts-and-replay", testLatestMountedReplay)
	t.Run("exact-hold", testLatestMountedHold)
}

func assertLatestStatus(t *testing.T, response *httptest.ResponseRecorder, expected int) {
	t.Helper()
	if response.Code != expected {
		t.Fatalf("mounted resolution: HTTP %d, want %d", response.Code, expected)
	}
}

func latestResponse(t *testing.T, response *httptest.ResponseRecorder) softwareupdate.LatestResolveResult {
	t.Helper()
	assertLatestStatus(t, response, http.StatusOK)
	var result softwareupdate.LatestResolveResult
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func testLatestMountedReplay(t *testing.T) {
	devices := &resolveHTTPDevices{partialOnCall: 3, serverEmpty: true}
	fault := &resolveCommitFault{}
	fault.fired.Store(true)
	h, service, owner := resolveHTTPFixtureWithDevices(t, fault, devices)
	router, tokens := latestAttributionRouter(t, h, service)
	openAPI := latestServe(router, httptest.NewRequest(http.MethodGet, latestOrigin+"/api/v1/openapi.json", nil))
	var document struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
	}
	if openAPI.Code != http.StatusOK || json.Unmarshal(openAPI.Body.Bytes(), &document) != nil || document.Operations[latestResolutionOp] != "operations.create" {
		t.Fatal("served OpenAPI does not advertise the mounted resolution capability")
	}
	firstToken := mintLatestFixtureToken(t, tokens, owner, apitoken.AgentOperations)
	secondToken := mintLatestFixtureToken(t, tokens, owner, apitoken.AgentOperations)
	readOnly := mintLatestFixtureToken(t, tokens, owner, apitoken.FleetRead)
	const key = "synthetic-shared-retry-scope"
	post := func(secret, body string) *httptest.ResponseRecorder {
		return latestServe(router, latestBearerRequest(secret, key, body))
	}
	mixed := latestBearerRequest(firstToken.Secret, key, latestEmptyResolve)
	mixed.Header.Set("X-CSRF-Token", "fixture-mixed-mode")
	assertLatestStatus(t, latestServe(router, mixed), http.StatusBadRequest)
	assertLatestStatus(t, post(readOnly.Secret, latestEmptyResolve), http.StatusForbidden)
	assertLatestStatus(t, post(uuid.NewString(), latestEmptyResolve), http.StatusUnauthorized)
	withoutCSRF := latestBrowserRequest(key, latestEmptyResolve, 0x22, 0x33)
	withoutCSRF.Header.Del("X-CSRF-Token")
	assertLatestStatus(t, latestServe(router, withoutCSRF), http.StatusUnauthorized)

	first := post(firstToken.Secret, latestEmptyResolve)
	result := latestResponse(t, first)
	if len(result.Roles) != 2 || result.Roles[0].Role != "laptop" || result.Roles[0].Outcome != softwareupdate.LatestOutcomeCommitted ||
		result.Roles[1].Role != "server" || result.Roles[1].Outcome != softwareupdate.LatestOutcomeRefused || !strings.Contains(result.Roles[1].Error, "partial") {
		t.Fatal("partial sibling did not preserve the separately committed laptop")
	}
	assertLatestResolutionRevision(t, h, "laptop", 1)
	assertLatestResolutionRevision(t, h, "server", 0)
	firstSeen, secondSeen := newLatestUseSet(), newLatestUseSet()
	firstUse := nextLatestUse(t, h, owner, firstToken.Token.ID, firstSeen)
	assertLatestAgentFacts(t, h, owner, firstUse, latestFact{"laptop", 1, "stored"})

	replay := post(firstToken.Secret, latestEmptyResolve)
	assertLatestStatus(t, replay, http.StatusOK)
	if !bytes.Equal(first.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("same-token replay changed the original response")
	}
	assertLatestAgentFacts(t, h, owner, nextLatestUse(t, h, owner, firstToken.Token.ID, firstSeen))
	changed := `{"acknowledgements":{"laptop":{"version":"27.0.1","beforeDeadline":"2099-01-01T17:00:00","afterDeadline":"2099-01-02T17:00:00","reason":"fixture changed body"}}}`
	assertLatestStatus(t, post(firstToken.Secret, changed), http.StatusConflict)
	assertLatestAgentFacts(t, h, owner, nextLatestUse(t, h, owner, firstToken.Token.ID, firstSeen))

	// The same key and document from a second token or the issuer's browser
	// are fresh evaluations. The now-complete but empty server stays at 0.
	second := post(secondToken.Secret, latestEmptyResolve)
	result = latestResponse(t, second)
	if bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) || len(result.Roles) != 2 || result.Roles[1].Resolution.State != softwareupdate.LatestPending || result.Roles[1].Outcome != softwareupdate.LatestOutcomeCommitted {
		t.Fatal("a second token adopted the first receipt or invented a server target")
	}
	assertLatestAgentFacts(t, h, owner, nextLatestUse(t, h, owner, secondToken.Token.ID, secondSeen), latestFact{"laptop", 2, "stored"}, latestFact{"server", 0, "unchanged"})
	browser := latestServe(router, latestBrowserRequest(key, latestEmptyResolve, 0x22, 0x33))
	assertLatestStatus(t, browser, http.StatusOK)
	assertLatestBrowserFacts(t, h, owner, latestFact{"laptop", 3, "stored"}, latestFact{"server", 0, "unchanged"})

	// A plausible actor with a use from another token cannot write or replay.
	mismatch := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(secondToken.Token.ID), UseID: firstUse, Capability: authz.OperationsCreate}}
	if _, err := service.Resolve(t.Context(), mismatch, softwareupdate.LatestResolveRequest{Key: key}); !errors.Is(err, softwareupdate.ErrLatestForbidden) {
		t.Fatal("writer accepted a use that belongs to another token")
	}

	// A failure at the new evidence insert rolls back the successful store.
	latestFixtureSQL(t, h, `ALTER TABLE audit_events ADD CONSTRAINT fixture_no_resolution_fact CHECK (event_type <> 'mdm.update-latest.resolution-committed') NOT VALID`)
	fresh := func(key string) *httptest.ResponseRecorder {
		return latestServe(router, latestBearerRequest(secondToken.Secret, key, latestEmptyResolve))
	}
	failed := latestResponse(t, fresh("synthetic-evidence-failure"))
	if len(failed.Roles) != 2 || failed.Roles[0].Outcome != softwareupdate.LatestOutcomeRefused || failed.Roles[1].Outcome != softwareupdate.LatestOutcomeRefused {
		t.Fatal("failure to write evidence did not refuse both affected cohorts")
	}
	latestFixtureSQL(t, h, `ALTER TABLE audit_events DROP CONSTRAINT fixture_no_resolution_fact`)
	assertLatestAgentFacts(t, h, owner, nextLatestUse(t, h, owner, secondToken.Token.ID, secondSeen))

	devices.partialOnCall = devices.calls + 1
	assertLatestStatus(t, fresh("synthetic-partial-preflight"), http.StatusConflict)
	assertLatestAgentFacts(t, h, owner, nextLatestUse(t, h, owner, secondToken.Token.ID, secondSeen))
	latestFixtureSQL(t, h, `UPDATE mdm_software_update_catalogue_state SET last_error_code='transport' WHERE singleton`)
	assertLatestStatus(t, fresh("synthetic-stale-preflight"), http.StatusConflict)
	assertLatestAgentFacts(t, h, owner, nextLatestUse(t, h, owner, secondToken.Token.ID, secondSeen))

	latestFixtureSQL(t, h, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$2 WHERE id=$1`, firstToken.Token.ID, owner.UserID)
	assertLatestStatus(t, post(firstToken.Secret, latestEmptyResolve), http.StatusUnauthorized)
	assertLatestResolutionRevision(t, h, "laptop", 3)
	assertLatestResolutionRevision(t, h, "server", 0)
	assertLatestAgentFacts(t, h, owner, firstUse, latestFact{"laptop", 1, "stored"})
	var facts, receipts int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM audit_events WHERE event_type=$1),(SELECT count(*) FROM mdm_update_latest_resolve_receipts)`, latestResolutionEvent).Scan(&facts, &receipts); err != nil {
		t.Fatal(err)
	}
	if facts != 5 || receipts != 3 {
		t.Fatalf("replay/refusals left %d resolution facts and %d receipts, want 5 and 3", facts, receipts)
	}
}

func latestFixtureSQL(t *testing.T, h *testdb.Harness, query string, args ...any) {
	t.Helper()
	if _, err := h.AdminPool().Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func testLatestMountedHold(t *testing.T) {
	fault := &resolveCommitFault{}
	fault.fired.Store(true)
	h, service, owner := resolveHTTPFixture(t, fault)
	latestFixtureSQL(t, h, `DELETE FROM mdm_update_latest_intents WHERE role='server'`)
	router, tokens := latestAttributionRouter(t, h, service)
	credential := mintLatestFixtureToken(t, tokens, owner, apitoken.AgentOperations)
	initial := latestServe(router, latestBrowserRequest("synthetic-hold-initial", latestEmptyResolve, 0x22, 0x33))
	latestCommittedLaptop(t, h, initial)
	if _, err := service.Set(t.Context(), owner, softwareupdate.LatestSetRequest{Role: "laptop", ExpectedRevision: 1, Intent: softwareupdate.LatestIntent{DelayDays: 10, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}}); err != nil {
		t.Fatal(err)
	}
	post := func(key, body string) *httptest.ResponseRecorder {
		return latestServe(router, latestBearerRequest(credential.Secret, key, body))
	}
	held := latestResponse(t, post("synthetic-record-hold", latestEmptyResolve))
	if len(held.Roles) != 1 || held.Roles[0].Resolution.State != softwareupdate.LatestHeld || held.Roles[0].Resolution.Hold == nil {
		t.Fatal("the exact extension was not held")
	}
	hold := *held.Roles[0].Resolution.Hold
	seen := newLatestUseSet()
	// The first held result writes a group hold and advances the revision,
	// even though the accepted target itself did not move.
	assertLatestResolutionRevision(t, h, "laptop", 2)
	assertLatestAgentFacts(t, h, owner, nextLatestUse(t, h, owner, credential.Token.ID, seen), latestFact{"laptop", 2, "stored"})

	ackBody := func(after string) string {
		return fmt.Sprintf(`{"acknowledgements":{"laptop":{"version":%q,"beforeDeadline":%q,"afterDeadline":%q,"reason":"fixture acknowledgement"}}}`, hold.Version, hold.BeforeDeadline, after)
	}
	correct := ackBody(hold.AfterDeadline)
	operator := latestFixtureBrowser(t, h, authz.Operator, 0x44, 0x55)
	assertLatestStatus(t, latestServe(router, latestBrowserRequest("synthetic-operator-hold-ack", correct, 0x44, 0x55)), http.StatusForbidden)
	assertLatestBrowserFacts(t, h, operator)
	wrong := latestResponse(t, post("synthetic-wrong-hold-ack", ackBody(hold.BeforeDeadline)))
	if len(wrong.Roles) != 1 || wrong.Roles[0].Resolution.State != softwareupdate.LatestHeld {
		t.Fatal("a mismatched acknowledgement released the hold")
	}
	unchangedUse := nextLatestUse(t, h, owner, credential.Token.ID, seen)
	assertLatestAgentFacts(t, h, owner, unchangedUse, latestFact{"laptop", 2, "unchanged"})
	assertLatestResolutionRevision(t, h, "laptop", 2)

	released := post("synthetic-exact-hold-ack", correct)
	result := latestResponse(t, released)
	if len(result.Roles) != 1 || result.Roles[0].Resolution.Acknowledged == nil || *result.Roles[0].Resolution.Acknowledged != hold {
		t.Fatal("the admitted Owner use did not accept the exact hold")
	}
	use := nextLatestUse(t, h, owner, credential.Token.ID, seen)
	assertLatestAgentFacts(t, h, owner, use, latestFact{"laptop", 3, "stored"})
	assertLatestResolutionRevision(t, h, "laptop", 3)
	var all, exact int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*),count(*) FILTER (WHERE a.actor_user_id=$1 AND l.use_event_id=$2 AND a.data=jsonb_build_object('schemaVersion',1,'role','laptop','version',$3::text,'beforeDeadline',$4::text,'afterDeadline',$5::text))
FROM audit_events a LEFT JOIN api_agent_domain_events l ON l.event_id=a.id WHERE a.event_type='mdm.update-latest.hold-acknowledged'`, owner.UserID, use, hold.Version, hold.BeforeDeadline, hold.AfterDeadline).Scan(&all, &exact); err != nil {
		t.Fatal(err)
	}
	if all != 1 || exact != 1 {
		t.Fatal("old hold fact is not attributed once to the exact same use and approved pair")
	}
	replay := post("synthetic-exact-hold-ack", correct)
	assertLatestStatus(t, replay, http.StatusOK)
	if !bytes.Equal(released.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("replay did not return the original acknowledgement response")
	}
	replayUse := nextLatestUse(t, h, owner, credential.Token.ID, seen)
	var links int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM api_agent_domain_events WHERE use_event_id=$1`, replayUse).Scan(&links); err != nil || links != 0 {
		t.Fatal("replayed acknowledgement added a domain link")
	}
}

func latestFixtureBrowser(t *testing.T, h *testdb.Harness, role authz.Role, sessionByte, csrfByte byte) auth.Session {
	t.Helper()
	user, sid := uuid.New(), uuid.New()
	digest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), bytes.Repeat([]byte{sessionByte}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), bytes.Repeat([]byte{csrfByte}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))...))
	latestFixtureSQL(t, h, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	latestFixtureSQL(t, h, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, sid, user, digest[:], csrf[:])
	testdb.SignIn(t.Context(), t, h.ApplicationPool(), sid)
	return auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
}
