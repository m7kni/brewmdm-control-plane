package fleetbrewfilesuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// Each refusal below reaches a real HTTP handler and real PostgreSQL token
// authority. Keeping the setup outside the assertion means deleting the
// corresponding check in the authority changes the observed HTTP status.
func TestScopedAPITokenBearerRejectsScopeExpiryRevocationAndRateLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	session := seedAPITokenBrowserSession(ctx, t, harness, authz.Owner)
	service, err := apitoken.NewServiceWithRateLimit(harness.ApplicationPool(), apitoken.RateLimit{Requests: 1, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("list includes scopes without querying through an open result set", func(t *testing.T) {
		minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "listed", Scopes: []apitoken.Scope{apitoken.FleetConfigExport, apitoken.FleetConfigPlan}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := service.List(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range tokens {
			if token.ID == minted.Token.ID {
				if len(token.Scopes) != 2 || token.Scopes[0] != apitoken.FleetConfigExport || token.Scopes[1] != apitoken.FleetConfigPlan {
					t.Fatalf("listed scopes=%v, want export and plan", token.Scopes)
				}
				return
			}
		}
		t.Fatalf("minted token %s absent from list", minted.Token.ID)
	})

	t.Run("list is restricted to owner and admin authority", func(t *testing.T) {
		auditor := seedAPITokenBrowserSession(ctx, t, harness, authz.Auditor)
		if _, err := service.List(ctx, auditor); !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("auditor list error=%v, want forbidden", err)
		}
	})

	protected := httpapi.RequireAPIToken(service, apitoken.FleetConfigExport, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	server := httptest.NewServer(protected)
	t.Cleanup(server.Close)

	request := func(secret string) *http.Request {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		return req
	}
	do := func(secret string) *http.Response {
		response, err := server.Client().Do(request(secret))
		if err != nil {
			t.Fatal(err)
		}
		return response
	}

	t.Run("apply requires a transaction-bound consumer", func(t *testing.T) {
		minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "apply", Scopes: []apitoken.Scope{apitoken.FleetConfigApply}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		called := false
		applyServer := httptest.NewServer(httpapi.RequireAPIToken(service, apitoken.FleetConfigApply, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			called = true
			writer.WriteHeader(http.StatusNoContent)
		})))
		t.Cleanup(applyServer.Close)
		applyRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, applyServer.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		applyRequest.Header.Set("Authorization", "Bearer "+minted.Secret)
		response, err := applyServer.Client().Do(applyRequest)
		if err != nil {
			t.Fatal(err)
		}
		defer closeAPITokenResponseBody(t, response)
		if response.StatusCode != http.StatusForbidden || called {
			t.Fatalf("request-level apply status=%d called=%t, want authority-level refusal before handler", response.StatusCode, called)
		}
	})

	t.Run("scope", func(t *testing.T) {
		minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "plan-only", Scopes: []apitoken.Scope{apitoken.FleetConfigPlan}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		response := do(minted.Secret)
		defer closeAPITokenResponseBody(t, response)
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("missing export scope status=%d, want %d", response.StatusCode, http.StatusForbidden)
		}
	})

	t.Run("expiry", func(t *testing.T) {
		minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "expires", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, minted.Token.ID); err != nil {
			t.Fatal(err)
		}
		response := do(minted.Secret)
		defer closeAPITokenResponseBody(t, response)
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expired token status=%d, want %d", response.StatusCode, http.StatusUnauthorized)
		}
	})

	t.Run("revocation", func(t *testing.T) {
		minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "revoke", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Revoke(ctx, session, minted.Token.ID); err != nil {
			t.Fatal(err)
		}
		response := do(minted.Secret)
		defer closeAPITokenResponseBody(t, response)
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("revoked token status=%d, want %d", response.StatusCode, http.StatusUnauthorized)
		}
	})

	t.Run("rate limit", func(t *testing.T) {
		minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "rate", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		first := do(minted.Secret)
		closeAPITokenResponseBody(t, first)
		if first.StatusCode != http.StatusNoContent {
			t.Fatalf("first request status=%d, want %d", first.StatusCode, http.StatusNoContent)
		}
		second := do(minted.Secret)
		defer closeAPITokenResponseBody(t, second)
		if second.StatusCode != http.StatusTooManyRequests || second.Header.Get("Retry-After") == "" {
			t.Fatalf("rate-limited response status=%d retry-after=%q", second.StatusCode, second.Header.Get("Retry-After"))
		}
	})
}

func TestAPITokenApplyAuthorizationRecordsUseOutsideRolledBackConsumer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	session := seedAPITokenBrowserSession(ctx, t, harness, authz.Owner)
	service, err := apitoken.NewServiceWithLimits(
		harness.ApplicationPool(),
		apitoken.RateLimit{Requests: 1, Window: time.Minute},
		apitoken.RateLimit{Requests: 100, Window: time.Minute},
	)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "rollback", Scopes: []apitoken.Scope{apitoken.FleetConfigApply}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}

	consumer, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AuthorizeInTx(ctx, consumer, minted.Secret, apitoken.FleetConfigApply); err != nil {
		t.Fatal(err)
	}
	if err := consumer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	var uses, requests int
	var lastUsedAt *time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=$1 AND operation='use'),
			rate_window_requests,
			last_used_at
		FROM api_tokens WHERE id=$1`, minted.Token.ID).Scan(&uses, &requests, &lastUsedAt); err != nil {
		t.Fatal(err)
	}
	if uses != 1 || requests != 1 || lastUsedAt == nil {
		t.Fatalf("durable use evidence after rollback: audits=%d requests=%d lastUsedAt=%v, want 1/1/non-nil", uses, requests, lastUsedAt)
	}

	second, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Rollback(ctx) }()
	if _, err := service.AuthorizeInTx(ctx, second, minted.Secret, apitoken.FleetConfigApply); !errors.As(err, new(*apitoken.RateLimitedError)) {
		t.Fatalf("second rolled-back apply authorization error=%v, want durable rate limit", err)
	}
}

func TestAPITokenAuthorizeRefusesApplyWithoutOpeningRequestTransaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	session := seedAPITokenBrowserSession(ctx, t, harness, authz.Owner)
	service, err := apitoken.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "direct-apply", Scopes: []apitoken.Scope{apitoken.FleetConfigApply}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authorize(ctx, minted.Secret, apitoken.FleetConfigApply); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("Authorize(apply) error=%v, want forbidden from service authority", err)
	}
}

func TestAPITokenBoundaryKeepsMalformedPresentationsSeparate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	session := seedAPITokenBrowserSession(ctx, t, harness, authz.Owner)
	for _, fixture := range []struct {
		name, peer string
		boundary   int
	}{
		{name: "trusted peer", peer: "203.0.113.20:443", boundary: 5}, // One unit per source.
		{name: "no trusted peer", peer: "127.0.0.1:443", boundary: 1},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			service, err := apitoken.NewServiceWithLimits(harness.ApplicationPool(),
				apitoken.RateLimit{Requests: 1, Window: time.Minute},
				apitoken.RateLimit{Requests: fixture.boundary, Window: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "separate-windows", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			handler := httpapi.RequireAPIToken(service, apitoken.FleetConfigExport, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			present := func(presentation string) *httptest.ResponseRecorder {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
				r.RemoteAddr = fixture.peer
				r.Header.Set("Authorization", "Bearer "+presentation)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			if got := present("not-a-token"); got.Code != http.StatusUnauthorized || !bytes.Contains(got.Body.Bytes(), []byte(`"error":"unauthorized"`)) {
				t.Fatalf("malformed presentation status=%d, want uniform unauthorized", got.Code)
			}
			if got := present("not-a-token"); got.Code != http.StatusTooManyRequests || got.Header().Get("Retry-After") == "" {
				t.Fatalf("malformed limiter status=%d, want rate limit with retry delay", got.Code)
			}
			if got := present(minted.Secret); got.Code != http.StatusNoContent {
				t.Fatalf("first valid use after malformed limit: status=%d, want %d", got.Code, http.StatusNoContent)
			}
			if got := present(minted.Secret); got.Code != http.StatusTooManyRequests || got.Header().Get("Retry-After") == "" {
				t.Fatalf("second valid use: status=%d, want durable rate limit with retry delay", got.Code)
			}
		})
	}
}

func TestAPITokenBoundaryMetersRevokedPresentationsBeforeLookup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	session := seedAPITokenBrowserSession(ctx, t, harness, authz.Owner)
	service, err := apitoken.NewServiceWithLimits(
		harness.ApplicationPool(),
		apitoken.DefaultRateLimit,
		apitoken.RateLimit{Requests: 2, Window: time.Minute},
	)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "revoked-boundary", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Revoke(ctx, session, minted.Token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authorize(ctx, "not-a-token", apitoken.FleetConfigExport); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("invalid presentation error=%v, want unauthorized", err)
	}
	for range 2 {
		if _, err := service.Authorize(ctx, minted.Secret, apitoken.FleetConfigExport); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("revoked presentation error=%v, want unauthorized", err)
		}
	}

	lock, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(ctx) }()
	if _, err := lock.Exec(ctx, `SELECT id FROM api_tokens WHERE id=$1 FOR UPDATE`, minted.Token.ID); err != nil {
		t.Fatal(err)
	}
	limitedCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if _, err := service.Authorize(limitedCtx, minted.Secret, apitoken.FleetConfigExport); !errors.As(err, new(*apitoken.RateLimitedError)) {
		t.Fatalf("exhausted boundary error=%v, want rate limit before locked token lookup", err)
	}
}

func TestAPITokenAuditEventsAreReadableFromBrowserOperatorRoute(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	session := seedAPITokenBrowserSession(ctx, t, harness, authz.Owner)
	service, err := apitoken.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "visible-audit", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authorize(ctx, minted.Secret, apitoken.FleetConfigExport); err != nil {
		t.Fatal(err)
	}

	sessionToken := bytes.Repeat([]byte{0x61}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x62}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	router := chi.NewRouter()
	err = httpapi.MountAPITokenRoutes(router, httpapi.APITokenRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSession, gotCSRF []byte, scope authz.SessionScope) (auth.Session, error) {
			if !bytes.Equal(gotSession, sessionToken) || !bytes.Equal(gotCSRF, csrfToken) || scope != authz.GeneralSession {
				t.Fatalf("unexpected browser audit credentials")
			}
			return session, nil
		}),
		Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/access/api-token-audit-events", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	// #nosec G124 -- the double-submit CSRF cookie must remain readable by the browser client; Secure and SameSite are pinned here.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Secure: true, SameSite: http.SameSiteStrictMode})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"operation":"use"`)) || !bytes.Contains(response.Body.Bytes(), []byte(minted.Token.ID)) {
		t.Fatalf("audit route status=%d body=%s, want token use event", response.Code, response.Body.String())
	}
}

func TestAPITokenListKeepsRevokedRowsAndExcludesExpiredRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	session := seedAPITokenBrowserSession(ctx, t, harness, authz.Owner)
	service, err := apitoken.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	active, err := service.Mint(ctx, session, apitoken.MintInput{Name: "active-list-row", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := service.Mint(ctx, session, apitoken.MintInput{Name: "revoked-list-row", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Revoke(ctx, session, revoked.Token.ID); err != nil {
		t.Fatal(err)
	}
	expired, err := service.Mint(ctx, session, apitoken.MintInput{Name: "expired-list-row", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, expired.Token.ID); err != nil {
		t.Fatal(err)
	}

	tokens, err := service.List(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 {
		t.Fatalf("token list=%v, want the active and the revoked token only", tokens)
	}
	byID := map[string]apitoken.Token{}
	for _, token := range tokens {
		byID[token.ID] = token
	}
	if row, ok := byID[active.Token.ID]; !ok || row.RevokedAt != nil || row.RevokedByUserID != nil {
		t.Fatalf("active row=%+v ok=%v, want no revocation fields", row, ok)
	}
	if row, ok := byID[revoked.Token.ID]; !ok || row.RevokedAt == nil || row.RevokedByUserID == nil || *row.RevokedByUserID != session.UserID {
		t.Fatalf("revoked row=%+v ok=%v, want it listed with revoker %s", row, ok, session.UserID)
	}
	var staleAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events WHERE subject_token_id IN ($1,$2)`, revoked.Token.ID, expired.Token.ID).Scan(&staleAudits); err != nil {
		t.Fatal(err)
	}
	if staleAudits != 3 {
		t.Fatalf("stale token audit rows=%d, want retained mint/mint/revoke evidence", staleAudits)
	}
}

func closeAPITokenResponseBody(t *testing.T, response *http.Response) {
	t.Helper()
	if err := response.Body.Close(); err != nil {
		t.Errorf("close response body: %v", err)
	}
}

var (
	apiTokenSchemaOnce   sync.Once
	apiTokenSchemaSource appschema.Source
	apiTokenSchemaErr    error
)

// startAPITokenHarness returns a harness holding the complete current schema,
// built with Build, on its own clone of the binary's template.
func startAPITokenHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	apiTokenSchemaOnce.Do(func() {
		// The complete catalogue: the apply gate column and its ledger live in a
		// later fragment that depends on the group and Brewfile tables.
		files := fstest.MapFS{}
		names, err := os.ReadDir("../../../../db/schema")
		if err != nil {
			apiTokenSchemaErr = err
			return
		}
		for _, entry := range names {
			name := entry.Name()
			if !strings.HasSuffix(name, ".sql") {
				continue
			}
			content, err := os.ReadFile("../../../../db/schema/" + name) // #nosec G304 -- committed schema fragment names.
			if err != nil {
				apiTokenSchemaErr = err
				return
			}
			files[name] = &fstest.MapFile{Data: content}
		}
		apiTokenSchemaSource, apiTokenSchemaErr = appschema.Build(files)
	})
	if apiTokenSchemaErr != nil {
		t.Fatal(apiTokenSchemaErr)
	}
	return testdb.StartWithSchema(t, apiTokenSchemaSource)
}

func seedAPITokenBrowserSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role authz.Role) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, string(role)); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("api-token-session:"+sessionID.String())), sha256.Sum256([]byte("api-token-csrf:"+sessionID.String()))
	// Fresh-session authorization compares against PostgreSQL time and rejects
	// future proofs, so the fixture must not stamp authority from the host clock.
	var now time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,$5,$6,$7)`, sessionID, userID, token[:], csrf[:], now, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

// Fleet configuration belongs to Owners and Admins. A bearer token carries that
// authority without a session, so minting one must demand the same live
// capability or an Operator could export through the bearer route.
func TestAPITokenMintingFleetConfigScopesRequiresOwnerOrAdmin(t *testing.T) {
	ctx := context.Background()
	harness := startAPITokenHarness(t)
	service, err := apitoken.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	mint := func(session auth.Session, name string, scopes ...apitoken.Scope) (apitoken.Minted, error) {
		return service.Mint(ctx, session, apitoken.MintInput{Name: name, Scopes: scopes, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	}
	tokenRows := func(name string) int {
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE name=$1`, name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	fleetScopes := []apitoken.Scope{apitoken.FleetConfigExport, apitoken.FleetConfigPlan, apitoken.FleetConfigApply}

	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		session := seedAPITokenBrowserSession(ctx, t, harness, role)
		for _, scope := range fleetScopes {
			name := string(role) + "-" + string(scope)
			if _, err := mint(session, name, scope); !errors.Is(err, apitoken.ErrForbidden) {
				t.Fatalf("%s mint of %s error=%v, want forbidden", role, scope, err)
			}
			if rows := tokenRows(name); rows != 0 {
				t.Fatalf("%s refused mint of %s left %d token rows", role, scope, rows)
			}
		}
		name := string(role) + "-mixed"
		if _, err := mint(session, name, apitoken.FleetConfigApply, apitoken.FleetConfigExport); !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("%s mint mixing apply with export error=%v, want forbidden", role, err)
		}
		if rows := tokenRows(name); rows != 0 {
			t.Fatalf("%s refused mixed mint left %d token rows", role, rows)
		}
	}

	for _, role := range []authz.Role{authz.Owner, authz.Admin} {
		session := seedAPITokenBrowserSession(ctx, t, harness, role)
		for _, scope := range fleetScopes {
			if _, err := mint(session, string(role)+"-"+string(scope), scope); err != nil {
				t.Fatalf("%s mint of %s error=%v, want success", role, scope, err)
			}
		}
		if _, err := mint(session, string(role)+"-export-plan", apitoken.FleetConfigExport, apitoken.FleetConfigPlan); err != nil {
			t.Fatalf("%s mint of both read scopes error=%v, want success", role, err)
		}
	}
}
