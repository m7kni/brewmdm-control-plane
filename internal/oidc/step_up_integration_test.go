package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// stepUpProvider is a fake identity provider whose token response the test
// shapes per authorization code.
type stepUpProvider struct {
	server    *httptest.Server
	key       *rsa.PrivateKey
	nonce     atomic.Value
	challenge atomic.Value
	exchanges atomic.Int64
}

func newStepUpProvider(t *testing.T) *stepUpProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	provider := &stepUpProvider{key: key}
	provider.server = httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/keys":
			response.Header().Set("Content-Type", "application/json")
			_, _ = response.Write(testJWKS(key.PublicKey))
		case "/token":
			provider.exchanges.Add(1)
			if err := request.ParseForm(); err != nil || oauthS256Challenge(request.Form.Get("code_verifier")) != provider.challenge.Load().(string) {
				http.Error(response, "invalid exchange binding", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			claims := map[string]any{
				"iss": provider.server.URL, "sub": "provider-subject", "aud": []string{"brewmdm-client"},
				"nonce": provider.nonce.Load().(string), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
				"auth_time": now.Unix(),
			}
			switch request.Form.Get("code") {
			case "authorization-code", "step-up-fresh":
			case "step-up-stale":
				claims["auth_time"] = now.Add(-time.Hour).Unix()
			case "step-up-skewed":
				// The provider's clock runs behind, inside the leeway.
				claims["auth_time"] = now.Add(-30 * time.Second).Unix()
			case "step-up-beyond-leeway":
				claims["auth_time"] = now.Add(-3 * time.Minute).Unix()
			case "step-up-missing":
				delete(claims, "auth_time")
			case "step-up-wrong-subject":
				claims["sub"] = "another-provider-subject"
			case "step-up-wrong-nonce":
				claims["nonce"] = "substituted-nonce"
			default:
				http.Error(response, "unknown code", http.StatusBadRequest)
				return
			}
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(map[string]any{"access_token": "access-token", "token_type": "Bearer", "id_token": signTestIDToken(t, key, claims)})
		default:
			http.NotFound(response, request)
		}
	}))
	t.Cleanup(provider.server.Close)
	return provider
}

func (provider *stepUpProvider) expect(t *testing.T, authorizationURL string) url.Values {
	t.Helper()
	parsed, err := url.Parse(authorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	provider.nonce.Store(query.Get("nonce"))
	provider.challenge.Store(query.Get("code_challenge"))
	return query
}

func stepUpService(t *testing.T, harness *testdb.Harness, provider *stepUpProvider) *Service {
	t.Helper()
	ctx := context.Background()
	issuer := provider.server.URL
	binding := ClientBinding{Issuer: issuer, ClientID: "brewmdm-client", RedirectURI: issuer + "/callback"}
	connection := testConnectionConfig(t, binding, issuer+"/authorize", issuer+"/token", issuer+"/keys", true)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO oidc_connections (
			issuer, client_id, client_secret_reference, client_secret_version_locator,
			token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
			token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
		) VALUES ($1, $2, $3, $4, 'client_secret_basic', $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		connection.Issuer, connection.ClientID, connection.ClientSecretReference,
		connection.ClientSecretVersionLocator, connection.RedirectURI, connection.DiscoveryDocumentURI, connection.DiscoveryDocumentDigest[:],
		connection.AuthorizationEndpoint, connection.TokenEndpoint, connection.JWKSURI,
		connection.JITEnabled, connection.ConfigRevision, connection.ConfigDigest[:]); err != nil {
		t.Fatalf("insert OIDC connection: %v", err)
	}
	return NewService(ServiceConfig{
		Pool: harness.ApplicationPool(), Binding: binding,
		AttemptKeyReference: testAttemptKeyReference, AttemptKeyCustody: testAttemptKeyCustody(t), Random: rand.Reader, Admission: allowAuthorizationStart{},
		HTTPClient: provider.server.Client(), SecretResolver: staticClientSecret("resolved-client-secret"),
		SessionMinter: NewAuthGeneralSessionMinter(rand.Reader), Auditor: audit.NewPostgresAppender(),
	})
}

// signInForStepUp signs in through the provider and ages the new session's
// proof by an hour, so only a step-up can refresh it. The first sign-in
// creates the just-in-time user with no console role and is refused; the
// user is then given a role, as an Owner or a SCIM mapping would.
func signInForStepUp(t *testing.T, harness *testdb.Harness, service *Service, provider *stepUpProvider) GeneralSession {
	t.Helper()
	ctx := context.Background()
	roleless, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rolelessQuery := provider.expect(t, roleless.URL)
	if _, err := service.CompleteAuthorization(ctx, rolelessQuery.Get("state"), "authorization-code", roleless.BrowserCorrelation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("role-less first sign-in = %v, want ErrUnavailable", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO access_assignments(user_id,role,limited) SELECT user_id,'auditor',false FROM oidc_identities WHERE subject='provider-subject'`); err != nil {
		t.Fatal(err)
	}
	initiation, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatal(err)
	}
	query := provider.expect(t, initiation.URL)
	if query.Has("prompt") || query.Has("max_age") {
		t.Fatalf("sign-in asked for re-authentication: %v", query)
	}
	session, err := service.CompleteAuthorization(ctx, query.Get("state"), "authorization-code", initiation.BrowserCorrelation)
	if err != nil {
		t.Fatalf("sign in: %v", err)
	}
	// A session carries authority only on a startup-bound connection.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest = config_digest WHERE state = 'active'`); err != nil {
		t.Fatalf("bind the connection: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 hour' WHERE id = $1`, session.ID); err != nil {
		t.Fatal(err)
	}
	return session
}

func stepUpProofAge(t *testing.T, harness *testdb.Harness, sessionID uuid.UUID) time.Duration {
	t.Helper()
	var age float64
	if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT extract(epoch FROM clock_timestamp() - fresh_at) FROM sessions WHERE id = $1`, sessionID).Scan(&age); err != nil {
		t.Fatal(err)
	}
	return time.Duration(age * float64(time.Second))
}

func TestIdentityProviderStepUpRefreshesTheSameSessionOnlyForAFreshReauthenticationOfItsOwnSubject(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()
	provider := newStepUpProvider(t)
	service := stepUpService(t, harness, provider)
	session := signInForStepUp(t, harness, service, provider)
	store := authpkg.NewStore(harness.ApplicationPool())
	var sessionCount int
	countSessions := func() int {
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&sessionCount); err != nil {
			t.Fatal(err)
		}
		return sessionCount
	}
	before := countSessions()
	if err := requireFreshSession(ctx, harness, session.UserID, session.ID); err == nil {
		t.Fatal("an hour-old SSO proof was fresh before the step-up")
	}
	begin := func() (url.Values, string, uuid.UUID) {
		t.Helper()
		request, err := service.BeginStepUp(ctx, session.UserID, session.ID)
		if err != nil {
			t.Fatalf("BeginStepUp: %v", err)
		}
		query := provider.expect(t, request.URL)
		wantMaxAge := strconv.FormatInt(int64(authz.FreshnessWindow/time.Second), 10)
		if query.Get("prompt") != "login" || query.Get("max_age") != wantMaxAge {
			t.Fatalf("step-up authorization request = %v, want prompt=login and max_age=%s", query, wantMaxAge)
		}
		return query, request.BrowserCorrelation, request.AttemptRef
	}

	for _, refused := range []struct {
		code string
		want error
	}{
		{"step-up-stale", ErrUnavailable},
		{"step-up-beyond-leeway", ErrUnavailable},
		{"step-up-missing", ErrStepUpAuthTimeMissing},
		{"step-up-wrong-subject", ErrUnavailable},
		{"step-up-wrong-nonce", ErrUnavailable},
	} {
		query, correlation, _ := begin()
		if err := service.CompleteStepUp(ctx, session.ID, query.Get("state"), refused.code, correlation); !errors.Is(err, refused.want) {
			t.Fatalf("%s step-up = %v, want %v", refused.code, err, refused.want)
		}
		if age := stepUpProofAge(t, harness, session.ID); age < 50*time.Minute {
			t.Fatalf("%s step-up moved the proof (age %s)", refused.code, age)
		}
	}

	// A user whose console role was removed after the attempt began (an
	// Owner's change or a SCIM unmapping) cannot step up.
	rolelessQuery, rolelessCorrelation, _ := begin()
	if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM access_assignments WHERE user_id=$1`, session.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.CompleteStepUp(ctx, session.ID, rolelessQuery.Get("state"), "step-up-fresh", rolelessCorrelation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("role-less step-up = %v, want ErrUnavailable", err)
	}
	if age := stepUpProofAge(t, harness, session.ID); age < 50*time.Minute {
		t.Fatalf("role-less step-up moved the proof (age %s)", age)
	}
	if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO access_assignments(user_id,role,limited) VALUES ($1,'auditor',false)`, session.UserID); err != nil {
		t.Fatal(err)
	}

	// Another session's step-up attempt cannot complete for this one, and a
	// sign-in callback cannot consume a step-up attempt.
	query, correlation, _ := begin()
	if err := service.CompleteStepUp(ctx, uuid.New(), query.Get("state"), "step-up-fresh", correlation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("step-up completed for another session: %v", err)
	}
	if _, err := service.CompleteAuthorization(ctx, query.Get("state"), "authorization-code", correlation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("sign-in consumed a step-up attempt: %v", err)
	}

	query, correlation, completedRef := begin()
	if err := service.CompleteStepUp(ctx, session.ID, query.Get("state"), "step-up-fresh", correlation); err != nil {
		t.Fatalf("fresh step-up: %v", err)
	}
	if age := stepUpProofAge(t, harness, session.ID); age > time.Minute {
		t.Fatalf("fresh step-up left the proof %s old", age)
	}
	if err := requireFreshSession(ctx, harness, session.UserID, session.ID); err != nil {
		t.Fatalf("session after the step-up: %v", err)
	}
	authorized, err := store.AuthorizeSession(ctx, session.SessionToken, session.CSRFToken, authpkg.GeneralSession)
	if err != nil || authorized.ID != session.ID.String() {
		t.Fatalf("the same cookies no longer authorize the session: %#v %v", authorized, err)
	}
	if after := countSessions(); after != before {
		t.Fatalf("step-up minted a session: %d sessions, was %d", after, before)
	}
	if outcome, err := service.CancelStepUp(ctx, session.UserID, session.ID, completedRef); err != nil || outcome != StepUpAlreadySettled {
		t.Fatalf("cancel after confirmation = %q (%v)", outcome, err)
	}
	skewedQuery, skewedCorrelation, _ := begin()
	abandoned, err := service.BeginStepUp(ctx, session.UserID, session.ID)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if outcome, err := service.CancelStepUp(ctx, session.UserID, session.ID, abandoned.AttemptRef); err != nil || outcome != StepUpCancellationConfirmed {
			t.Fatalf("cancel before starting provider confirmation = %q (%v)", outcome, err)
		}
	}
	stillFresh, err := store.AuthorizeSession(ctx, session.SessionToken, session.CSRFToken, authpkg.GeneralSession)
	if err != nil || !stillFresh.FreshAt.Equal(authorized.FreshAt) {
		t.Fatalf("cancellation changed the session's existing proof: %v", err)
	}
	// A provider clock running behind by less than the limits file's leeway is
	// still a fresh re-authentication.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 hour' WHERE id = $1`, session.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.CompleteStepUp(ctx, session.ID, skewedQuery.Get("state"), "step-up-skewed", skewedCorrelation); err != nil {
		t.Fatalf("step-up with auth_time inside the leeway: %v", err)
	}
	if age := stepUpProofAge(t, harness, session.ID); age > time.Minute {
		t.Fatalf("skewed step-up left the proof %s old", age)
	}
	exchanges := provider.exchanges.Load()
	if err := service.CompleteStepUp(ctx, session.ID, query.Get("state"), "step-up-fresh", correlation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("replayed step-up state = %v", err)
	}
	if provider.exchanges.Load() != exchanges {
		t.Fatal("a replayed state reached the token endpoint")
	}
	var audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'user.authenticated' AND actor_user_id = $1`, session.UserID).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("authentication audits = %d (%v), want the sign-in and the two step-ups", audits, err)
	}
}

func TestIdentityProviderStepUpRefusesASessionThatIsNotSSO(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	provider := newStepUpProvider(t)
	service := stepUpService(t, harness, provider)
	session := signInForStepUp(t, harness, service, provider)
	if _, err := service.BeginStepUp(context.Background(), session.UserID, uuid.New()); !errors.Is(err, ErrStepUpNotSSO) {
		t.Fatalf("step-up for an unknown session = %v", err)
	}
	if _, err := harness.AdminPool().Exec(context.Background(), `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.BeginStepUp(context.Background(), session.UserID, session.ID); !errors.Is(err, ErrStepUpNotSSO) {
		t.Fatalf("step-up for a revoked session = %v", err)
	}
}

// requireFreshSession asks for the step-up check that a mutation makes.
func requireFreshSession(ctx context.Context, harness *testdb.Harness, userID, sessionID uuid.UUID) error {
	return storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		return authpkg.RequireFreshGeneralSession(ctx, tx, userID, sessionID, now)
	})
}
