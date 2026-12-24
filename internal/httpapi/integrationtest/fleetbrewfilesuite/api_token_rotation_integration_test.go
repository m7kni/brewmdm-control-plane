package fleetbrewfilesuite

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestAPITokenRotationPreservesExactAuthorityAndOverlap(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, _ *httpapi.RouterConfig) { kit.tokens.EnableReadScopes() })
	const collection = "/api/v1/access/api-tokens"
	mint := func(issuer auth.Session, scopes []apitoken.Scope, lifetime time.Duration) apitoken.Minted {
		t.Helper()
		result, err := kit.tokens.Mint(kit.ctx, issuer, apitoken.MintInput{Name: "rotation fixture", Scopes: scopes, ExpiresAt: time.Now().Add(lifetime)})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	source := mint(kit.owner, []apitoken.Scope{apitoken.FleetConfigExport}, 48*time.Hour)
	path := collection + "/" + source.Token.ID + "/rotate"
	rotate := func() int { return kit.console(http.MethodPost, path, "", "").Code }
	before := kit.snapshot("api_tokens", "api_token_scopes", "api_token_audit_events")

	browser := func(session auth.Session, path string) *httptest.ResponseRecorder {
		t.Helper()
		creds, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token := profileRemovalHTTPDigest("brewmdm.session-token/v1", creds.SessionToken)
		csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", creds.CSRFToken)
		if _, err := kit.pool.Exec(kit.ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", session.ID, token[:], csrf[:]); err != nil {
			t.Fatal(err)
		}
		r := kit.request(http.MethodPost, path, "", "")
		addBrowserSessionCredentials(r, creds.SessionToken, creds.CSRFToken)
		r.Header.Set("Origin", agentKitOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		return kit.serve(r)
	}
	for _, role := range []authz.Role{authz.Admin, authz.Owner} {
		other := seedAPITokenBrowserSession(kit.ctx, t, kit.h, role)
		if got := browser(other, path).Code; got != http.StatusForbidden {
			t.Errorf("different issuer (%s) got %d, want 403", role, got)
		}
	}
	mixed := kit.request(http.MethodPost, path, "", "")
	mixed.Header.Set("Authorization", "Bearer "+kit.grant.Secret)
	mixed.Header.Set("Origin", agentKitOrigin)
	if got := kit.serve(mixed).Code; got != http.StatusBadRequest {
		t.Errorf("mixed bearer and browser rotation got %d, want 400", got)
	}
	if got := kit.console(http.MethodPost, path, `{"scopes":["fleet-config:apply"]}`, "").Code; got != http.StatusBadRequest {
		t.Errorf("scope override got %d, want 400", got)
	}
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	stale := kit.console(http.MethodPost, path, "", "")
	if stale.Code != http.StatusForbidden || !strings.Contains(stale.Body.String(), `"error":"step-up-required"`) {
		t.Errorf("aged confirmation got %d or wrong code, want step-up-required", stale.Code)
	}
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	kit.unchanged(before)

	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `CREATE FUNCTION fixture_refuse_token_rotation_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'synthetic audit refusal'; END; $$;
		CREATE TRIGGER fixture_refuse_token_rotation_audit BEFORE INSERT ON api_token_audit_events
		FOR EACH ROW WHEN (NEW.operation = 'rotate') EXECUTE FUNCTION fixture_refuse_token_rotation_audit()`); err != nil {
		t.Fatal(err)
	}
	if got := rotate(); got != http.StatusServiceUnavailable {
		t.Errorf("rotation with unavailable audit got %d, want 503", got)
	}
	kit.unchanged(before)
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `DROP TRIGGER fixture_refuse_token_rotation_audit ON api_token_audit_events`); err != nil {
		t.Fatal(err)
	}

	w := kit.console(http.MethodPost, path, "", "")
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("issuing browser got %d or missing no-store, want 201 and no-store", w.Code)
	}
	var result struct {
		Token             apitoken.Token
		Secret            string
		PreviousExpiresAt time.Time
	}
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatal("invalid rotation response")
	}
	if result.Token.ID == source.Token.ID || result.Token.Name != source.Token.Name || result.Token.CreatedByUserID != kit.owner.UserID || !slices.Equal(result.Token.Scopes, source.Token.Scopes) || result.Secret == "" || result.Secret == source.Secret {
		t.Fatal("replacement changed authority or reused the original token")
	}
	if result.Token.ExpiresAt.Sub(result.Token.CreatedAt) != apitoken.MaximumLifetime || result.PreviousExpiresAt.Sub(result.Token.CreatedAt) != 24*time.Hour {
		t.Fatal("replacement lifetime or overlap was not bounded")
	}
	if got := rotate(); got != http.StatusConflict {
		t.Errorf("second rotation got %d, want 409", got)
	}
	for _, value := range []string{source.Secret, result.Secret} {
		if _, err := kit.tokens.Authorize(kit.ctx, value, apitoken.FleetConfigExport); err != nil {
			t.Errorf("token did not retain export authority during overlap: %v", err)
		}
		if _, err := kit.tokens.Authorize(kit.ctx, value, apitoken.FleetConfigPlan); !errors.Is(err, apitoken.ErrForbidden) {
			t.Errorf("token acquired a different scope during overlap: %v", err)
		}
	}
	list := kit.console(http.MethodGet, collection, "", "")
	ledger := kit.console(http.MethodGet, "/api/v1/access/api-token-audit-events", "", "")
	for _, body := range []string{list.Body.String(), ledger.Body.String()} {
		if strings.Contains(body, source.Secret) || strings.Contains(body, result.Secret) {
			t.Fatal("bearer material leaked into metadata")
		}
	}
	type listedToken struct {
		ID        string
		CanRotate bool
		ExpiresAt time.Time
	}
	var listed struct{ Items []listedToken }
	if list.Code != http.StatusOK || json.NewDecoder(list.Body).Decode(&listed) != nil || !slices.ContainsFunc(listed.Items, func(token listedToken) bool {
		return token.ID == source.Token.ID && !token.CanRotate && token.ExpiresAt.Equal(result.PreviousExpiresAt)
	}) || !slices.ContainsFunc(listed.Items, func(token listedToken) bool {
		return token.ID == result.Token.ID && token.CanRotate && token.ExpiresAt.Equal(result.Token.ExpiresAt)
	}) {
		t.Fatal("the list did not distinguish the persisted overlap from the eligible replacement")
	}
	var events struct{ Items []apitoken.AuditEvent }
	if ledger.Code != http.StatusOK || json.NewDecoder(ledger.Body).Decode(&events) != nil || !slices.ContainsFunc(events.Items, func(event apitoken.AuditEvent) bool {
		return event.Operation == "rotate" && event.SubjectTokenID == source.Token.ID && event.ActorUserID != nil && *event.ActorUserID == kit.owner.UserID && slices.Equal(event.Scopes, source.Token.Scopes)
	}) {
		t.Fatal("the issuing browser's rotation was not audited on the old token")
	}
	if got := kit.console(http.MethodDelete, collection+"/"+source.Token.ID, "", "").Code; got != http.StatusNoContent {
		t.Fatalf("revoke old token got %d, want 204", got)
	}
	if _, err := kit.tokens.Authorize(kit.ctx, source.Secret, apitoken.FleetConfigExport); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Errorf("revoked token retained authority: %v", err)
	}
	if _, err := kit.tokens.Authorize(kit.ctx, result.Secret, apitoken.FleetConfigExport); err != nil {
		t.Errorf("replacement was revoked with the old token: %v", err)
	}

	// An Admin can rotate their own read-only token, but a shorter existing
	// expiry is never extended.
	admin := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Admin)
	read := mint(admin, []apitoken.Scope{apitoken.FleetRead}, time.Hour)
	var adminExpiry time.Time
	if err := kit.pool.QueryRow(kit.ctx, `SELECT expires_at FROM api_tokens WHERE id=$1`, read.Token.ID).Scan(&adminExpiry); err != nil {
		t.Fatal(err)
	}
	w = browser(admin, collection+"/"+read.Token.ID+"/rotate")
	var adminResult struct {
		Token             apitoken.Token
		PreviousExpiresAt time.Time
	}
	if w.Code != http.StatusCreated || json.NewDecoder(w.Body).Decode(&adminResult) != nil ||
		!adminResult.PreviousExpiresAt.Equal(adminExpiry) || !slices.Equal(adminResult.Token.Scopes, read.Token.Scopes) {
		t.Fatalf("Admin rotation got %d, changed scope, or extended the previous expiry", w.Code)
	}
}
