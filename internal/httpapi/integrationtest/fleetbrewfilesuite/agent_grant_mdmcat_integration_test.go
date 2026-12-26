package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// TestMdmcatAgentGrantWithdrawalPreview covers the configuration withdrawal
// preview read for an agent grant: the issuing Owner's browser and the agent
// get the same status and the use is recorded; a revoked grant is refused by
// the service's own recheck and then by the route; a grant whose issuer was
// demoted or disabled is refused. The withdrawal admission remains separate
// from its request validation.
func TestMdmcatAgentGrantWithdrawalPreview(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	cohorts, err := cohort.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	appender := audit.NewPostgresAppender()
	withdrawer, err := cohort.NewWithdrawer(cohorts, appender, declarative.NewOperatorService(pool, appender, false))
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: agentParityOrigin, BrowserSessions: sessions,
		APITokens:      &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: agentParityOrigin},
		MDMWithdrawals: &httpapi.MDMConfigurationWithdrawalRoutesConfig{Sessions: sessions, Service: withdrawer, ExpectedOrigin: agentParityOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := pool.Exec(ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", owner.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	identifier := "com.example.mdmcat.withdrawal"
	if _, err := h.MigrationPool().Exec(ctx, "INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,'Fixture',$4,sha256($4),ARRAY['com.apple.MCX'],'raw_upload')", uuid.New(), identifier, uuid.New(), []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	const route = "GET /api/v1/mdm/configuration-withdrawals/preview"
	path := "/api/v1/mdm/configuration-withdrawals/preview?payloadIdentifier=" + identifier
	console := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		r.Header.Set("Origin", agentParityOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		return serve(r)
	}
	bearer := func(secret, method, target string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, body)
		r.Header.Set("Authorization", "Bearer "+secret)
		return serve(r)
	}
	mint := func(issuer auth.Session) apitoken.Minted {
		t.Helper()
		minted, err := tokens.Mint(ctx, issuer, apitoken.MintInput{Name: "mdmcat " + uuid.NewString()[:8], Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}
	grant := mint(owner)

	browser := console()
	if browser.Code != 200 {
		t.Fatalf("browser Owner preview: %d %s", browser.Code, browser.Body)
	}
	if agent := bearer(grant.Secret, "GET", path, nil); agent.Code != browser.Code {
		t.Fatalf("agent preview: %d %s, browser Owner got %d", agent.Code, agent.Body, browser.Code)
	}
	var uses int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation=$3", grant.Token.ID, owner.UserID, route).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("recorded uses of the preview=%d err=%v", uses, err)
	}

	// The same admitted use is refused by the service's recheck after revocation.
	admitted, err := tokens.AdmitAgent(ctx, grant.Secret, route)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: admitted.UseID, Capability: authz.OperationsRead}}
	useCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), admitted.UseID)
	request := cohort.WithdrawalRequest{PayloadIdentifier: identifier}
	if _, err := withdrawer.PreviewWithdrawal(useCtx, session, request); err != nil {
		t.Fatalf("preview before revocation: %v", err)
	}
	if err := tokens.Revoke(ctx, owner, grant.Token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := withdrawer.PreviewWithdrawal(useCtx, session, request); !errors.Is(err, cohort.ErrForbidden) {
		t.Fatalf("preview after revocation with the same use: %v, want forbidden", err)
	}
	if w := bearer(grant.Secret, "GET", path, nil); w.Code != 401 {
		t.Fatalf("revoked grant at the route: %d", w.Code)
	}

	// A demoted (below Admin) or disabled issuer ends the grant (issue #89).
	for _, loss := range []string{"UPDATE access_assignments SET role='operator' WHERE user_id=$1", "UPDATE users SET state='disabled' WHERE id=$1"} {
		issuer := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
		lost := mint(issuer)
		if _, err := h.MigrationPool().Exec(ctx, loss, issuer.UserID); err != nil {
			t.Fatal(err)
		}
		if w := bearer(lost.Secret, "GET", path, nil); w.Code != 403 {
			t.Errorf("%s: grant got %d, want 403", loss, w.Code)
		}
	}

	// Admit a live grant to the withdrawal, but reject malformed JSON without
	// writing a receipt. A scoped read never confers a write by itself.
	other := mint(owner)
	if w := bearer(other.Secret, "POST", "/api/v1/mdm/configuration-withdrawals", strings.NewReader("{}")); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed withdrawal with a grant: %d", w.Code)
	}
	var withdrawalUses, receipts int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM api_token_audit_events WHERE actor_token_id=$1 AND request_operation='POST /api/v1/mdm/configuration-withdrawals'),(SELECT count(*) FROM mdm_configuration_withdrawal_receipts)`, other.Token.ID).Scan(&withdrawalUses, &receipts); err != nil || withdrawalUses != 1 || receipts != 0 {
		t.Fatalf("malformed withdrawal: uses=%d, receipts=%d (%v)", withdrawalUses, receipts, err)
	}
}
