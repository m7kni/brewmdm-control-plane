package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestBeginAuthorizationPersistsOnlyDigestAndBoundCiphertext(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()

	binding := ClientBinding{
		Issuer:      "https://issuer.example.test",
		ClientID:    "brewmdm-client",
		RedirectURI: "https://brewmdm.example.test/api/v1/auth/oidc/callback",
	}
	connection := testConnectionConfig(t, binding, binding.Issuer+"/authorize", binding.Issuer+"/token", binding.Issuer+"/keys", false)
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

	limits := DefaultLimits()
	service := NewService(ServiceConfig{
		Pool:                harness.ApplicationPool(),
		Binding:             binding,
		AttemptKeyReference: testAttemptKeyReference,
		AttemptKeyCustody:   testAttemptKeyCustody(t),
		Random:              rand.Reader,
		Admission:           allowAuthorizationStart{},
	})
	request, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("BeginAuthorization() error = %v", err)
	}

	authorizationURL, err := url.Parse(request.URL)
	if err != nil {
		t.Fatalf("parse authorization URL: %v", err)
	}
	if got, want := authorizationURL.Scheme+"://"+authorizationURL.Host+authorizationURL.Path, binding.Issuer+"/authorize"; got != want {
		t.Fatalf("authorization endpoint = %q, want %q", got, want)
	}
	query := authorizationURL.Query()
	correlation, err := base64.RawURLEncoding.DecodeString(request.BrowserCorrelation)
	if err != nil || len(correlation) != limits.StateBytes || strings.Contains(request.URL, request.BrowserCorrelation) {
		t.Fatalf("browser correlation decoded to %d bytes, error %v, URL exposure %t", len(correlation), err, strings.Contains(request.URL, request.BrowserCorrelation))
	}
	for name, want := range map[string]string{
		"client_id":             binding.ClientID,
		"redirect_uri":          binding.RedirectURI,
		"response_type":         "code",
		"scope":                 "openid",
		"code_challenge_method": "S256",
	} {
		if got := query.Get(name); got != want {
			t.Fatalf("authorization parameter %s = %q, want %q", name, got, want)
		}
	}
	state, err := base64.RawURLEncoding.DecodeString(query.Get("state"))
	if err != nil || len(state) != limits.StateBytes {
		t.Fatalf("state decodes to %d bytes, error %v; want %d", len(state), err, limits.StateBytes)
	}
	nonce, err := base64.RawURLEncoding.DecodeString(query.Get("nonce"))
	if err != nil || len(nonce) != limits.NonceBytes {
		t.Fatalf("nonce decodes to %d bytes, error %v; want %d", len(nonce), err, limits.NonceBytes)
	}
	if challenge := query.Get("code_challenge"); len(challenge) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		t.Fatalf("S256 challenge length = %d", len(challenge))
	}

	var stateDigest, correlationDigest, nonceCiphertext, verifierCiphertext []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `
			SELECT state_digest, browser_correlation_digest, nonce_ciphertext, code_verifier_ciphertext
			FROM oidc_authorization_attempts`).Scan(&stateDigest, &correlationDigest, &nonceCiphertext, &verifierCiphertext); err != nil {
		t.Fatalf("read authorization attempt: %v", err)
	}
	if len(stateDigest) != sha256.Size || bytes.Equal(stateDigest, state) || bytes.Contains(nonceCiphertext, nonce) {
		t.Fatal("authorization attempt exposed state or nonce plaintext")
	}
	if len(correlationDigest) != sha256.Size || bytes.Equal(correlationDigest, correlation) {
		t.Fatal("authorization attempt exposed browser-correlation plaintext")
	}
	if len(nonceCiphertext) == 0 || len(verifierCiphertext) == 0 || bytes.Equal(nonceCiphertext, verifierCiphertext) {
		t.Fatal("authorization attempt did not retain distinct ciphertext-only nonce and verifier")
	}
}

func TestBeginAuthorizationCommitsAdmissionRejectionWithoutAttemptPersistence(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()
	service := NewService(ServiceConfig{
		Pool: harness.ApplicationPool(), Binding: ClientBinding{
			Issuer: "https://issuer.example.test", ClientID: "brewmdm-client",
			RedirectURI: "https://brewmdm.example.test/api/v1/auth/oidc/callback",
		},
		AttemptKeyReference: testAttemptKeyReference, AttemptKeyCustody: testAttemptKeyCustody(t),
		Random: rand.Reader, Admission: rejectAuthorizationStart{err: ErrAdmissionExhausted},
	})
	if _, err := service.BeginAuthorization(ctx); !errors.Is(err, ErrAdmissionExhausted) {
		t.Fatalf("BeginAuthorization() = %v, want admission exhaustion", err)
	}
	var attempts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM oidc_authorization_attempts`).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 {
		t.Fatalf("authorization attempts after rejection = %d", attempts)
	}
	var spends int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM admission_global_quota_buckets WHERE bucket_name = 'oidc-authorization-start-global'`).Scan(&spends); err != nil {
		t.Fatal(err)
	}
	if spends != 1 {
		t.Fatalf("committed admission spend rows = %d", spends)
	}
}

func TestAuthorizationClaimRequiresExactBrowserCorrelationAndConsumesOnce(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()
	binding := ClientBinding{
		Issuer: "https://issuer.example.test", ClientID: "brewmdm-client",
		RedirectURI: "https://brewmdm.example.test/callback",
	}
	connection := testConnectionConfig(t, binding, binding.Issuer+"/authorize", binding.Issuer+"/token", binding.Issuer+"/keys", false)
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
    token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
) VALUES ($1, $2, $3, $4, 'client_secret_basic', $5, $6, $7, $8, $9, $10, false, $11, $12)`,
		connection.Issuer, connection.ClientID, connection.ClientSecretReference,
		connection.ClientSecretVersionLocator, connection.RedirectURI, connection.DiscoveryDocumentURI, connection.DiscoveryDocumentDigest[:],
		connection.AuthorizationEndpoint, connection.TokenEndpoint, connection.JWKSURI,
		connection.ConfigRevision, connection.ConfigDigest[:]); err != nil {
		t.Fatalf("insert OIDC connection: %v", err)
	}
	service := NewService(ServiceConfig{
		Pool: harness.ApplicationPool(), Binding: binding,
		AttemptKeyReference: testAttemptKeyReference, AttemptKeyCustody: testAttemptKeyCustody(t), Random: rand.Reader, Admission: allowAuthorizationStart{},
	})
	first, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("first BeginAuthorization() error = %v", err)
	}
	second, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("second BeginAuthorization() error = %v", err)
	}
	firstURL, err := url.Parse(first.URL)
	if err != nil {
		t.Fatalf("parse first authorization URL: %v", err)
	}
	secondURL, err := url.Parse(second.URL)
	if err != nil {
		t.Fatalf("parse second authorization URL: %v", err)
	}
	firstState := digestState(firstURL.Query().Get("state"))
	firstCorrelation := digestBrowserCorrelation(first.BrowserCorrelation)
	secondCorrelation := digestBrowserCorrelation(second.BrowserCorrelation)
	if _, err := service.claimAuthorization(ctx, uuid.Nil, firstState, secondCorrelation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("swapped browser correlation claim error = %v, want ErrUnavailable", err)
	}
	if _, err := service.claimAuthorization(ctx, uuid.Nil, firstState, firstCorrelation); err != nil {
		t.Fatalf("exact browser correlation claim error = %v", err)
	}
	if _, err := service.claimAuthorization(ctx, uuid.Nil, firstState, firstCorrelation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("replayed browser correlation claim error = %v, want ErrUnavailable", err)
	}
	secondState := digestState(secondURL.Query().Get("state"))
	if _, err := service.claimAuthorization(ctx, uuid.Nil, secondState, secondCorrelation); err != nil {
		t.Fatalf("independent browser correlation claim error = %v", err)
	}
}

func TestCompleteAuthorizationVerifiesTokenAndCreatesOnlyARolelessUser(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()

	signingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	var issuer string
	var expectedNonce, expectedChallenge atomic.Value
	var exchangeRotation atomic.Value
	exchangeRotation.Store((func() error)(func() error { return nil }))
	var tokenExchanges atomic.Int64
	var jwksFetches atomic.Int64
	provider := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/keys":
			jwksFetches.Add(1)
			response.Header().Set("Content-Type", "application/json")
			_, _ = response.Write(testJWKS(signingKey.PublicKey))
		case "/token":
			tokenExchanges.Add(1)
			if err := request.ParseForm(); err != nil {
				http.Error(response, "invalid request", http.StatusBadRequest)
				return
			}
			clientID, clientSecret, basicOK := request.BasicAuth()
			code := request.Form.Get("code")
			verifier := request.Form.Get("code_verifier")
			if (code != "authorization-code" && code != "rotate-during-exchange" && code != "invalid-nonce" && code != "unknown-identity" &&
				code != "missing-iat" && code != "wrong-azp" && code != "multiple-audience-without-azp") ||
				!basicOK || clientID != "brewmdm-client" || clientSecret != "resolved-client-secret" ||
				request.Form.Get("redirect_uri") != issuer+"/callback" ||
				oauthS256Challenge(verifier) != expectedChallenge.Load().(string) {
				http.Error(response, "invalid exchange binding", http.StatusBadRequest)
				return
			}
			if code == "rotate-during-exchange" {
				if err := exchangeRotation.Load().(func() error)(); err != nil {
					http.Error(response, "rotation failed", http.StatusInternalServerError)
					return
				}
			}
			now := time.Now().UTC()
			nonce := expectedNonce.Load().(string)
			subject := "provider-subject"
			if code == "invalid-nonce" {
				nonce = "substituted-nonce"
			}
			if code == "unknown-identity" {
				subject = "unknown-provider-subject"
			}
			claims := map[string]any{
				"iss": issuer, "sub": subject, "aud": []string{"brewmdm-client"},
				"nonce": nonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			}
			switch code {
			case "missing-iat":
				delete(claims, "iat")
			case "wrong-azp":
				claims["azp"] = "substituted-client"
			case "multiple-audience-without-azp":
				claims["aud"] = []string{"brewmdm-client", "other-client"}
			}
			idToken := signTestIDToken(t, signingKey, claims)
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(map[string]any{
				"access_token": "access-token", "token_type": "Bearer", "id_token": idToken,
			})
		default:
			http.NotFound(response, request)
		}
	}))
	defer provider.Close()
	issuer = provider.URL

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

	service := NewService(ServiceConfig{
		Pool: harness.ApplicationPool(), Binding: binding,
		AttemptKeyReference: testAttemptKeyReference, AttemptKeyCustody: testAttemptKeyCustody(t), Random: rand.Reader, Admission: allowAuthorizationStart{},
		HTTPClient: provider.Client(), SecretResolver: staticClientSecret("resolved-client-secret"),
		SessionMinter: NewAuthGeneralSessionMinter(rand.Reader), Auditor: audit.NewPostgresAppender(),
	})
	retiredInitiation, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("retired-config BeginAuthorization() error = %v", err)
	}
	retiredURL, err := url.Parse(retiredInitiation.URL)
	if err != nil {
		t.Fatalf("parse retired-config authorization URL: %v", err)
	}
	expectedNonce.Store(retiredURL.Query().Get("nonce"))
	expectedChallenge.Store(retiredURL.Query().Get("code_challenge"))
	connection = nextTestConnectionConfig(t, connection, func(changed *Connection) {
		changed.ClientSecretVersionLocator = "version/2"
	})
	if err := updateTestConnectionConfig(ctx, harness.ApplicationPool(), connection); err != nil {
		t.Fatalf("rotate OIDC connection before claim: %v", err)
	}
	if _, err := service.CompleteAuthorization(ctx, retiredURL.Query().Get("state"), "authorization-code", retiredInitiation.BrowserCorrelation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("retired-config completion error = %v, want ErrUnavailable", err)
	}
	if exchanges := tokenExchanges.Load(); exchanges != 0 {
		t.Fatalf("retired config reached token exchange %d times", exchanges)
	}
	// A first sign-in through a just-in-time identity creates the user with no
	// console role and mints no session: a role comes only from an explicit
	// assignment. The user and identity persist so a role can be assigned.
	noRoleInitiation, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("no-role BeginAuthorization() error = %v", err)
	}
	noRoleURL, err := url.Parse(noRoleInitiation.URL)
	if err != nil {
		t.Fatalf("parse no-role authorization URL: %v", err)
	}
	expectedNonce.Store(noRoleURL.Query().Get("nonce"))
	expectedChallenge.Store(noRoleURL.Query().Get("code_challenge"))
	if refused, err := service.CompleteAuthorization(ctx, noRoleURL.Query().Get("state"), "authorization-code", noRoleInitiation.BrowserCorrelation); !errors.Is(err, ErrUnavailable) || len(refused.SessionToken) != 0 {
		t.Fatalf("role-less just-in-time completion = %#v, %v; want ErrUnavailable and no session", refused, err)
	}
	var jitRole *string
	var jitUsers, jitSessions, jitAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT a.role FROM access_assignments a JOIN oidc_identities AS identity ON identity.user_id = a.user_id WHERE identity.subject = 'provider-subject'),
		       (SELECT count(*) FROM oidc_identities WHERE subject = 'provider-subject'),
		       (SELECT count(*) FROM sessions),
		       (SELECT count(*) FROM audit_events WHERE event_type = 'user.authenticated')`).Scan(&jitRole, &jitUsers, &jitSessions, &jitAudits); err != nil {
		t.Fatalf("read role-less JIT effects: %v", err)
	}
	if jitRole != nil || jitUsers != 1 || jitSessions != 0 || jitAudits != 0 {
		t.Fatalf("role-less JIT effects role=%v identities=%d sessions=%d audits=%d, want no role, one identity, no session, no audit", jitRole, jitUsers, jitSessions, jitAudits)
	}
	// Assigning a role (an Owner's role change or a SCIM mapping) lets the same
	// identity sign in.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO access_assignments(user_id,role,limited) SELECT user_id,'auditor',false FROM oidc_identities WHERE subject='provider-subject'`); err != nil {
		t.Fatalf("assign role: %v", err)
	}
	initiation, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("BeginAuthorization() error = %v", err)
	}
	parsed, err := url.Parse(initiation.URL)
	if err != nil {
		t.Fatalf("parse authorization URL: %v", err)
	}
	expectedNonce.Store(parsed.Query().Get("nonce"))
	expectedChallenge.Store(parsed.Query().Get("code_challenge"))

	session, err := service.CompleteAuthorization(ctx, parsed.Query().Get("state"), "authorization-code", initiation.BrowserCorrelation)
	if err != nil {
		t.Fatalf("CompleteAuthorization() error = %v", err)
	}
	if session.ID == uuid.Nil || session.UserID == uuid.Nil || len(session.SessionToken) == 0 || len(session.CSRFToken) == 0 {
		t.Fatalf("CompleteAuthorization() session = %#v", session)
	}

	var role, issuerRead, subject string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT a.role, identity.issuer, identity.subject
		FROM users AS user_record JOIN access_assignments a ON a.user_id=user_record.id
		JOIN oidc_identities AS identity ON identity.user_id = user_record.id
		WHERE user_record.id = $1`, session.UserID).Scan(&role, &issuerRead, &subject); err != nil {
		t.Fatalf("read JIT identity: %v", err)
	}
	if role != "auditor" || issuerRead != issuer || subject != "provider-subject" {
		t.Fatalf("JIT identity = role %q, issuer %q, subject %q", role, issuerRead, subject)
	}
	var sessionCount, auditCount, outboxCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions WHERE id = $1 AND user_id = $2`, session.ID, session.UserID).Scan(&sessionCount); err != nil {
		t.Fatalf("count general session: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'user.authenticated' AND actor_user_id = $1 AND subject_id = $1`, session.UserID).Scan(&auditCount); err != nil {
		t.Fatalf("count authentication audit event: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic = 'audit.event-recorded'`).Scan(&outboxCount); err != nil {
		t.Fatalf("count audit outbox event: %v", err)
	}
	if sessionCount != 1 || auditCount != 1 || outboxCount != 1 {
		t.Fatalf("atomic effects session=%d audit=%d outbox=%d", sessionCount, auditCount, outboxCount)
	}
	// A session carries authority only on a startup-bound connection.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest = config_digest`); err != nil {
		t.Fatalf("bind the connection: %v", err)
	}
	authorized, err := authpkg.NewStore(harness.ApplicationPool()).AuthorizeSession(ctx, session.SessionToken, session.CSRFToken, authpkg.GeneralSession)
	if err != nil || authorized.ID != session.ID.String() || authorized.UserID != session.UserID.String() {
		t.Fatalf("authorize minted OIDC general session = %#v, %v", authorized, err)
	}
	if _, err := service.CompleteAuthorization(ctx, parsed.Query().Get("state"), "authorization-code", initiation.BrowserCorrelation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("replayed completion error = %v, want ErrUnavailable", err)
	}
	if exchanges := tokenExchanges.Load(); exchanges != 2 {
		t.Fatalf("token exchanges after replay = %d, want 2", exchanges)
	}

	concurrentInitiation, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("concurrent BeginAuthorization() error = %v", err)
	}
	concurrentURL, err := url.Parse(concurrentInitiation.URL)
	if err != nil {
		t.Fatalf("parse concurrent authorization URL: %v", err)
	}
	expectedNonce.Store(concurrentURL.Query().Get("nonce"))
	expectedChallenge.Store(concurrentURL.Query().Get("code_challenge"))
	results := make(chan error, 2)
	var completions sync.WaitGroup
	completions.Add(2)
	for range 2 {
		go func() {
			defer completions.Done()
			_, completeErr := service.CompleteAuthorization(ctx, concurrentURL.Query().Get("state"), "authorization-code", concurrentInitiation.BrowserCorrelation)
			results <- completeErr
		}()
	}
	completions.Wait()
	close(results)
	var successes, unavailable int
	for result := range results {
		switch {
		case result == nil:
			successes++
		case errors.Is(result, ErrUnavailable):
			unavailable++
		default:
			t.Fatalf("concurrent completion error = %v", result)
		}
	}
	if successes != 1 || unavailable != 1 || tokenExchanges.Load() != 3 {
		t.Fatalf("concurrent outcomes success=%d unavailable=%d exchanges=%d", successes, unavailable, tokenExchanges.Load())
	}

	finalRotationInitiation, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatalf("final-rotation BeginAuthorization() error = %v", err)
	}
	finalRotationURL, err := url.Parse(finalRotationInitiation.URL)
	if err != nil {
		t.Fatalf("parse final-rotation authorization URL: %v", err)
	}
	expectedNonce.Store(finalRotationURL.Query().Get("nonce"))
	expectedChallenge.Store(finalRotationURL.Query().Get("code_challenge"))
	connection = nextTestConnectionConfig(t, connection, func(changed *Connection) {
		changed.ClientSecretVersionLocator = "version/3"
	})
	exchangeRotation.Store((func() error)(func() error {
		return updateTestConnectionConfig(ctx, harness.ApplicationPool(), connection)
	}))
	if _, err := service.CompleteAuthorization(ctx, finalRotationURL.Query().Get("state"), "rotate-during-exchange", finalRotationInitiation.BrowserCorrelation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("final-rotation completion error = %v, want ErrUnavailable", err)
	}
	if exchanges := tokenExchanges.Load(); exchanges != 4 {
		t.Fatalf("token exchanges after final rotation = %d, want 4", exchanges)
	}

	connection = nextTestConnectionConfig(t, connection, func(changed *Connection) {
		changed.JITEnabled = false
	})
	if err := updateTestConnectionConfig(ctx, harness.ApplicationPool(), connection); err != nil {
		t.Fatalf("disable JIT: %v", err)
	}
	completeFailure := func(code string) error {
		t.Helper()
		initiation, beginErr := service.BeginAuthorization(ctx)
		if beginErr != nil {
			t.Fatalf("%s BeginAuthorization() error = %v", code, beginErr)
		}
		authorizationURL, parseErr := url.Parse(initiation.URL)
		if parseErr != nil {
			t.Fatalf("parse %s authorization URL: %v", code, parseErr)
		}
		expectedNonce.Store(authorizationURL.Query().Get("nonce"))
		expectedChallenge.Store(authorizationURL.Query().Get("code_challenge"))
		_, completeErr := service.CompleteAuthorization(ctx, authorizationURL.Query().Get("state"), code, initiation.BrowserCorrelation)
		return completeErr
	}
	invalidClaimError := completeFailure("invalid-nonce")
	unknownIdentityError := completeFailure("unknown-identity")
	if !errors.Is(invalidClaimError, ErrUnavailable) || !errors.Is(unknownIdentityError, ErrUnavailable) || invalidClaimError.Error() != unknownIdentityError.Error() {
		t.Fatalf("non-enumerating outcomes invalid=%v unknown=%v", invalidClaimError, unknownIdentityError)
	}
	for _, code := range []string{"missing-iat", "wrong-azp", "multiple-audience-without-azp"} {
		if err := completeFailure(code); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s completion error = %v, want ErrUnavailable", code, err)
		}
	}
	var finalUsers, finalSessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&finalUsers); err != nil {
		t.Fatalf("count final users: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&finalSessions); err != nil {
		t.Fatalf("count final sessions: %v", err)
	}
	if finalUsers != 1 || finalSessions != 2 {
		t.Fatalf("failed callbacks changed identity effects users=%d sessions=%d", finalUsers, finalSessions)
	}
	if got := jwksFetches.Load(); got != 2 {
		t.Fatalf("JWKS fetches = %d, want one fetch for each exact connection-config digest", got)
	}
}

type allowAuthorizationStart struct{}

func (allowAuthorizationStart) AdmitOIDCAuthorizationStart(context.Context, pgx.Tx) error { return nil }

type rejectAuthorizationStart struct{ err error }

func (admission rejectAuthorizationStart) AdmitOIDCAuthorizationStart(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `INSERT INTO admission_global_quota_buckets
    (bucket_name, available_tokens, refilled_at, cooldown_until)
VALUES ('oidc-authorization-start-global', 0, clock_timestamp(), clock_timestamp())`); err != nil {
		return err
	}
	return admission.err
}

func TestFinalLoginSerializesConcurrentUserDisable(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()
	binding := ClientBinding{
		Issuer: "https://issuer.example.test", ClientID: "brewmdm-client",
		RedirectURI: "https://brewmdm.example.test/callback",
	}
	connection := testConnectionConfig(t, binding, binding.Issuer+"/authorize", binding.Issuer+"/token", binding.Issuer+"/keys", false)
	var connectionID, userID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
    token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
) VALUES ($1, $2, $3, $4, 'client_secret_basic', $5, $6, $7, $8, $9, $10, false, $11, $12)
RETURNING id`, connection.Issuer, connection.ClientID, connection.ClientSecretReference,
		connection.ClientSecretVersionLocator, connection.RedirectURI, connection.DiscoveryDocumentURI, connection.DiscoveryDocumentDigest[:],
		connection.AuthorizationEndpoint, connection.TokenEndpoint, connection.JWKSURI,
		connection.ConfigRevision, connection.ConfigDigest[:]).Scan(&connectionID); err != nil {
		t.Fatalf("insert OIDC connection: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person RETURNING user_id`).Scan(&userID); err != nil {
		t.Fatalf("insert OIDC user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
VALUES ($1, $2, 'provider-subject', $3)`, connectionID, connection.Issuer, userID); err != nil {
		t.Fatalf("insert OIDC identity: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	service := NewService(ServiceConfig{
		Pool:          harness.ApplicationPool(),
		SessionMinter: blockingGeneralSessionMinter{entered: entered, release: release},
		Auditor:       audit.NewPostgresAppender(),
	})
	loginResult := make(chan error, 1)
	go func() {
		_, completeErr := service.completeIdentity(ctx, connectionID, connection, verifiedIdentity{
			identity: Identity{Issuer: connection.Issuer, Subject: "provider-subject"}, expiresAt: time.Now().Add(time.Minute),
		}, nil)
		loginResult <- completeErr
	}()
	<-entered

	disableResult := make(chan error, 1)
	go func() {
		_, disableErr := harness.ApplicationPool().Exec(ctx, `
/* oidc-disable-race */
UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, userID)
		disableResult <- disableErr
	}()
	waitForOIDCDisableLock(ctx, t, harness)
	close(release)
	if err := <-loginResult; err != nil {
		t.Fatalf("locked final login error = %v", err)
	}
	if err := <-disableResult; err != nil {
		t.Fatalf("concurrent disable error = %v", err)
	}
	if _, err := service.completeIdentity(ctx, connectionID, connection, verifiedIdentity{
		identity: Identity{Issuer: connection.Issuer, Subject: "provider-subject"}, expiresAt: time.Now().Add(time.Minute),
	}, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("post-disable final login error = %v, want ErrUnavailable", err)
	}
	var sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id = $1`, userID).Scan(&sessions); err != nil {
		t.Fatalf("count final sessions: %v", err)
	}
	if sessions != 1 {
		t.Fatalf("sessions after disable race = %d, want 1", sessions)
	}
}

func TestFinalLoginRechecksTokenExpiryAfterAuthorityLocks(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()
	binding := ClientBinding{
		Issuer: "https://issuer.example.test", ClientID: "brewmdm-client",
		RedirectURI: "https://brewmdm.example.test/callback",
	}
	connection := testConnectionConfig(t, binding, binding.Issuer+"/authorize", binding.Issuer+"/token", binding.Issuer+"/keys", true)
	var connectionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
    token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
) VALUES ($1, $2, $3, $4, 'client_secret_basic', $5, $6, $7, $8, $9, $10, true, $11, $12)
RETURNING id`, connection.Issuer, connection.ClientID, connection.ClientSecretReference,
		connection.ClientSecretVersionLocator, connection.RedirectURI, connection.DiscoveryDocumentURI, connection.DiscoveryDocumentDigest[:],
		connection.AuthorizationEndpoint, connection.TokenEndpoint, connection.JWKSURI,
		connection.ConfigRevision, connection.ConfigDigest[:]).Scan(&connectionID); err != nil {
		t.Fatalf("insert OIDC connection: %v", err)
	}

	blocker, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin authority blocker: %v", err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := blocker.Exec(ctx, `SELECT id FROM oidc_connections WHERE id = $1 FOR UPDATE`, connectionID); err != nil {
		t.Fatalf("lock OIDC connection: %v", err)
	}

	service := NewService(ServiceConfig{
		Pool: harness.ApplicationPool(), SessionMinter: testGeneralSessionMinter{}, Auditor: audit.NewPostgresAppender(),
	})
	expiresAt := time.Now().UTC().Add(250 * time.Millisecond)
	result := make(chan error, 1)
	go func() {
		_, completeErr := service.completeIdentity(ctx, connectionID, connection, verifiedIdentity{
			identity:  Identity{Issuer: connection.Issuer, Subject: "expiring-provider-subject"},
			expiresAt: expiresAt,
		}, nil)
		result <- completeErr
	}()
	select {
	case early := <-result:
		t.Fatalf("final login escaped connection lock early: %v", early)
	case <-time.After(50 * time.Millisecond):
	}
	if wait := time.Until(expiresAt.Add(50 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("release authority blocker: %v", err)
	}
	if err := <-result; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expired final login error = %v, want ErrUnavailable", err)
	}

	var users, identities, sessions, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT (SELECT count(*) FROM users),
       (SELECT count(*) FROM oidc_identities),
       (SELECT count(*) FROM sessions),
       (SELECT count(*) FROM audit_events WHERE event_type = 'user.authenticated')`).
		Scan(&users, &identities, &sessions, &audits); err != nil {
		t.Fatalf("read expired final-login effects: %v", err)
	}
	if users != 0 || identities != 0 || sessions != 0 || audits != 0 {
		t.Fatalf("expired final login committed users=%d identities=%d sessions=%d audits=%d", users, identities, sessions, audits)
	}
}

type staticClientSecret string

func (secret staticClientSecret) ResolveOIDCClientSecret(_ context.Context, reference, versionLocator string) (ResolvedClientSecret, error) {
	return ResolvedClientSecret{Reference: reference, VersionLocator: versionLocator, Material: []byte(secret)}, nil
}

type testGeneralSessionMinter struct{}

func (testGeneralSessionMinter) MintGeneralSession(ctx context.Context, tx pgx.Tx, userID, identityID uuid.UUID) (GeneralSession, error) {
	now := time.Now().UTC()
	tokenMaterial := uuid.New()
	csrfMaterial := uuid.New()
	token := sha256.Sum256(tokenMaterial[:])
	csrf := sha256.Sum256(csrfMaterial[:])
	var sessionID uuid.UUID
	err := tx.QueryRow(ctx, `
		INSERT INTO sessions (
			user_id, scope, oidc_identity_id, token_digest, csrf_digest, fresh_at, created_at,
			last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, 'general', $2, $3, $4, $5, $5, $5, $6, $7)
		RETURNING id`, userID, identityID, token[:], csrf[:], now, now.Add(time.Minute), now.Add(2*time.Minute)).Scan(&sessionID)
	if err != nil {
		return GeneralSession{}, err
	}
	return GeneralSession{
		ID: sessionID, UserID: userID,
		SessionToken: append([]byte(nil), tokenMaterial[:]...), CSRFToken: append([]byte(nil), csrfMaterial[:]...),
	}, nil
}

type blockingGeneralSessionMinter struct {
	entered chan<- struct{}
	release <-chan struct{}
}

func (minter blockingGeneralSessionMinter) MintGeneralSession(ctx context.Context, tx pgx.Tx, userID, identityID uuid.UUID) (GeneralSession, error) {
	close(minter.entered)
	<-minter.release
	return testGeneralSessionMinter{}.MintGeneralSession(ctx, tx, userID, identityID)
}

func waitForOIDCDisableLock(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := harness.AdminPool().QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM pg_stat_activity
    WHERE datname = current_database() AND query LIKE '%oidc-disable-race%'
      AND wait_event_type = 'Lock'
)`).Scan(&blocked); err != nil {
			t.Fatalf("inspect concurrent disable lock: %v", err)
		}
		if blocked {
			return
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("concurrent user disable did not block behind final login")
		}
	}
}

func oauthS256Challenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func signTestIDToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "RS256", "kid": "test-key", "typ": "JWT"})
	if err != nil {
		t.Fatalf("marshal JWT header: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal JWT claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign ID token: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func testJWKS(key rsa.PublicKey) []byte {
	exponent := make([]byte, 4)
	binary.BigEndian.PutUint32(exponent, uint32(key.E)) // #nosec G115 -- RSA public exponents fit this wire field.
	exponent = bytes.TrimLeft(exponent, "\x00")
	document := fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"test-key","use":"sig","alg":"RS256","n":"%s","e":"%s"}]}`,
		base64.RawURLEncoding.EncodeToString(key.N.FillBytes(make([]byte, (key.N.BitLen()+7)/8))),
		base64.RawURLEncoding.EncodeToString(exponent))
	return []byte(document)
}

func testConnectionConfig(t *testing.T, binding ClientBinding, authorizationEndpoint, tokenEndpoint, jwksURI string, jitEnabled bool) Connection {
	t.Helper()
	connection := Connection{ // #nosec G101 -- values are opaque test locators; no plaintext credential is present.
		Issuer: binding.Issuer, ClientID: binding.ClientID,
		ClientSecretReference: "secret://oidc/client", ClientSecretVersionLocator: "version/1",
		RedirectURI: binding.RedirectURI, AuthorizationEndpoint: authorizationEndpoint,
		TokenEndpoint: tokenEndpoint, TokenEndpointAuthMethod: tokenEndpointAuthClientSecretBasic,
		JWKSURI: jwksURI, JITEnabled: jitEnabled, ConfigRevision: 1,
	}
	connection.DiscoveryDocumentURI, _ = issuerDiscoveryURL(binding.Issuer)
	connection.DiscoveryDocumentDigest = sha256.Sum256([]byte("test discovery\x00" + binding.Issuer))
	digest, err := connectionConfigDigest(connection)
	if err != nil {
		t.Fatalf("build test OIDC connection config digest: %v", err)
	}
	connection.ConfigDigest = digest
	return connection
}

const testAttemptKeyReference = "attempt-key://oidc/test/version/1"

func testAttemptKeyCustody(t *testing.T) AttemptKeyCustody {
	t.Helper()
	custody, err := NewStaticAttemptKeyCustody(testAttemptKeyReference, bytes.Repeat([]byte{0x31}, DefaultLimits().AuthorizationAttemptKeyBytes))
	if err != nil {
		t.Fatalf("NewStaticAttemptKeyCustody() error = %v", err)
	}
	return custody
}

func nextTestConnectionConfig(t *testing.T, current Connection, mutate func(*Connection)) Connection {
	t.Helper()
	next := current
	next.ConfigRevision++
	mutate(&next)
	digest, err := connectionConfigDigest(next)
	if err != nil {
		t.Fatalf("build rotated test OIDC connection config digest: %v", err)
	}
	next.ConfigDigest = digest
	return next
}

type oidcConnectionConfigUpdater interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func updateTestConnectionConfig(ctx context.Context, database oidcConnectionConfigUpdater, connection Connection) error {
	method, ok := connection.TokenEndpointAuthMethod.databaseValue()
	if !ok {
		return ErrConfiguration
	}
	_, err := database.Exec(ctx, `
UPDATE oidc_connections
SET issuer = $1, client_id = $2, client_secret_reference = $3,
    client_secret_version_locator = $4, token_endpoint_auth_method = $5,
	redirect_uri = $6, discovery_document_uri = $7, discovery_document_digest = $8,
	authorization_endpoint = $9, token_endpoint = $10,
	jwks_uri = $11, jit_enabled = $12, config_revision = $13, config_digest = $14
WHERE singleton`, connection.Issuer, connection.ClientID, connection.ClientSecretReference,
		connection.ClientSecretVersionLocator, method, connection.RedirectURI,
		connection.DiscoveryDocumentURI, connection.DiscoveryDocumentDigest[:],
		connection.AuthorizationEndpoint, connection.TokenEndpoint, connection.JWKSURI,
		connection.JITEnabled, connection.ConfigRevision, connection.ConfigDigest[:])
	return err
}
