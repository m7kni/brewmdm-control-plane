package oidc

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// TestCompleteAuthorizationRealFailuresAreDiagnosable drives the completion
// branches a live provider actually trips through the whole stack. The public
// 401 stays identical for every one of them, so the log record is the only
// thing that can tell them apart - that is the contract under test.
//
// The token-exchange case is the one this exists for: a real Entra sign-in
// failed here and left no evidence at all beyond an HTTP timing measurement.
func TestCompleteAuthorizationRealFailuresAreDiagnosable(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()

	var tokenBehaviour atomic.Value
	tokenBehaviour.Store("refuse-client")
	provider := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/token" {
			http.NotFound(response, request)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		switch tokenBehaviour.Load().(string) {
		case "refuse-client":
			// Shaped like Microsoft Entra's response to a stale client secret,
			// including the descriptive text that must never reach the log.
			response.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(response).Encode(map[string]any{
				"error":             "invalid_client",
				"error_description": "AADSTS7000215: Invalid client secret provided. Ensure the secret being sent in the request is the client secret value.",
				"error_codes":       []int{7000215},
			})
		case "omit-id-token":
			_ = json.NewEncoder(response).Encode(map[string]any{"access_token": "access-token", "token_type": "Bearer"})
		default:
			http.Error(response, "unconfigured", http.StatusInternalServerError)
		}
	}))
	defer provider.Close()

	issuer := provider.URL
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
		AttemptKeyReference: testAttemptKeyReference, AttemptKeyCustody: testAttemptKeyCustody(t),
		Random: rand.Reader, Admission: allowAuthorizationStart{},
		HTTPClient: provider.Client(), SecretResolver: staticClientSecret("resolved-client-secret"),
		SessionMinter: NewAuthGeneralSessionMinter(rand.Reader), Auditor: audit.NewPostgresAppender(),
	})

	begin := func(t *testing.T) (state, correlation string) {
		t.Helper()
		initiation, beginErr := service.BeginAuthorization(ctx)
		if beginErr != nil {
			t.Fatalf("BeginAuthorization() error = %v", beginErr)
		}
		parsed, parseErr := url.Parse(initiation.URL)
		if parseErr != nil {
			t.Fatalf("parse authorization URL: %v", parseErr)
		}
		return parsed.Query().Get("state"), initiation.BrowserCorrelation
	}

	for _, testCase := range []struct {
		name               string
		behaviour          string
		mutate             func(t *testing.T, state, correlation string) (string, string)
		cause              string
		providerStatusCode int
		providerErrorCode  string
	}{
		{
			name: "provider refuses the token exchange", behaviour: "refuse-client",
			cause: "token-exchange-failed", providerStatusCode: http.StatusUnauthorized, providerErrorCode: "invalid_client",
		},
		{
			name: "provider returns no ID token", behaviour: "omit-id-token",
			cause: "id-token-missing",
		},
		{
			name: "state was never issued", behaviour: "refuse-client",
			mutate: func(t *testing.T, _, correlation string) (string, string) {
				return presentedTestSecret(t), correlation
			},
			cause: "attempt-not-found",
		},
		{
			name: "correlation cookie belongs to another attempt", behaviour: "refuse-client",
			mutate: func(t *testing.T, state, _ string) (string, string) {
				return state, presentedTestSecret(t)
			},
			cause: "browser-correlation-mismatch",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			tokenBehaviour.Store(testCase.behaviour)
			state, correlation := begin(t)
			if testCase.mutate != nil {
				state, correlation = testCase.mutate(t, state, correlation)
			}
			logged, records := captureAuthenticationRecords(t)

			session, err := service.CompleteAuthorization(logged, state, "authorization-code", correlation)

			if !errors.Is(err, ErrUnavailable) || err.Error() != ErrUnavailable.Error() {
				t.Fatalf("CompleteAuthorization() error = %v, want the bare indistinguishable sentinel", err)
			}
			if len(session.SessionToken) != 0 || len(session.CSRFToken) != 0 {
				t.Fatal("CompleteAuthorization() returned session material for a refused ceremony")
			}
			collected := records()
			if len(collected) != 1 {
				t.Fatalf("records = %#v, want exactly one", collected)
			}
			record := collected[0]
			if record.Cause != testCase.cause || record.Subsystem != "oidc" || record.Route != "/api/v1/auth/oidc/callback" {
				t.Fatalf("record = %+v, want cause %q on the callback route", record, testCase.cause)
			}
			if record.ProviderStatusCode != testCase.providerStatusCode || record.ProviderErrorCode != testCase.providerErrorCode {
				t.Fatalf("provider detail = %d %q, want %d %q", record.ProviderStatusCode, record.ProviderErrorCode, testCase.providerStatusCode, testCase.providerErrorCode)
			}
			// The provider's descriptive text, the client secret and the
			// ceremony's own presented secrets must never appear in the record.
			for _, forbidden := range []string{
				"AADSTS7000215", "Invalid client secret", "resolved-client-secret",
				state, correlation, "authorization-code",
			} {
				if strings.Contains(record.Raw, forbidden) {
					t.Fatalf("record %q leaked %q", record.Raw, forbidden)
				}
			}
		})
	}
}
