package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestPlatformSSOProviderExchangesOneBrowserBoundCode(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	tenant := uuid.New()
	issuer := "https://login.microsoftonline.com/" + tenant.String() + "/v2.0"
	const device = "devices.example.test"
	const clientID = "fixture-client"
	redirect := "https://" + device + PlatformSSOCallbackPath
	binding := ClientBinding{Issuer: issuer, ClientID: clientID, RedirectURI: "https://console.example.test/api/v1/oidc/callback"}
	connection := testConnectionConfig(t, binding, issuer+"/authorize", issuer+"/token", issuer+"/keys", false)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO oidc_connections (
issuer, client_id, client_secret_reference, client_secret_version_locator, token_endpoint_auth_method,
redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint, token_endpoint,
jwks_uri, jit_enabled, config_revision, config_digest)
VALUES ($1,$2,$3,$4,'client_secret_basic',$5,$6,$7,$8,$9,$10,false,$11,$12)`,
		connection.Issuer, connection.ClientID, connection.ClientSecretReference, connection.ClientSecretVersionLocator,
		connection.RedirectURI, connection.DiscoveryDocumentURI, connection.DiscoveryDocumentDigest[:],
		connection.AuthorizationEndpoint, connection.TokenEndpoint, connection.JWKSURI, connection.ConfigRevision, connection.ConfigDigest[:]); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var nonce, challenge, token string
	var exchanges int
	providerHTTP := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body []byte
		switch r.URL.String() {
		case connection.TokenEndpoint:
			exchanges++
			id, _, ok := r.BasicAuth()
			if r.Method != http.MethodPost || !ok || id != clientID || r.ParseForm() != nil ||
				r.Form.Get("redirect_uri") != redirect || oauthS256Challenge(r.Form.Get("code_verifier")) != challenge || r.Form.Get("code") != "fixture-code" {
				return nil, errors.New("unexpected OAuth exchange")
			}
			body, _ = json.Marshal(map[string]string{"access_token": "fixture-provider-token", "token_type": "Bearer", "id_token": token})
		case connection.JWKSURI:
			body = testJWKS(key.PublicKey)
		default:
			return nil, errors.New("fixture network denied")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
	})}
	service, _ := bindStartupEnrolmentFixture(t, harness, NewService(ServiceConfig{
		Pool: harness.ApplicationPool(), Binding: binding, AttemptKeyReference: testAttemptKeyReference,
		AttemptKeyCustody: testAttemptKeyCustody(t), Random: rand.Reader, Admission: allowAuthorizationStart{},
		HTTPClient: providerHTTP, SecretResolver: staticClientSecret("fixture-material"),
		SessionMinter: NewAuthGeneralSessionMinter(rand.Reader), Auditor: audit.NewPostgresAppender(),
	}))
	person := seedRolelessEnrolmentIdentity(t, harness, service)
	factory, err := NewStartupBoundAuthenticationFactory(service.startupBinding, service.pool, rand.Reader, providerHTTP, service.sessionMinter, service.auditor, service.admission)
	if err != nil {
		t.Fatal(err)
	}
	if NewPlatformSSOProvider(factory, uuid.New(), device).Ready(ctx) {
		t.Fatal("provider accepted a different tenant")
	}
	provider := NewPlatformSSOProvider(factory, tenant, device)
	if !provider.Ready(ctx) {
		t.Fatal("the configured tenant is unavailable")
	}
	startCallback := func(t *testing.T) (func(string) int, string) {
		t.Helper()
		attempt := uuid.New()
		start := httptest.NewRecorder()
		provider.StartPlatformSSO(ctx, start, attempt)
		location, err := url.Parse(start.Header().Get("Location"))
		if err != nil || start.Code != http.StatusSeeOther || location.Scheme != "https" || location.Hostname() != "login.microsoftonline.com" {
			t.Fatalf("start did not redirect to the provider: %d", start.Code)
		}
		params := location.Query()
		nonce, challenge = params.Get("nonce"), params.Get("code_challenge")
		if params.Get("response_mode") != "query" || params.Get("redirect_uri") != redirect || nonce == "" || challenge == "" || params.Get("code_challenge_method") != "S256" {
			t.Fatal("wrong device callback, nonce or PKCE configuration")
		}
		cookies := start.Result().Cookies()
		if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
			t.Fatal("missing protected browser correlation")
		}
		now := time.Now().UTC()
		token = signTestIDToken(t, key, map[string]any{"iss": issuer, "aud": clientID, "sub": "provider-subject", "nonce": nonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
		query := url.Values{"state": {params.Get("state")}, "code": {"fixture-code"}, "session_state": {"ignored-provider-value"}}
		callback := func(cookieValue string) int {
			t.Helper()
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, redirect+"?"+query.Encode(), nil)
			if cookieValue != "" {
				r.Header.Set("Cookie", cookies[0].Name+"="+cookieValue)
			}
			w := httptest.NewRecorder()
			// ADE's live start and browser binding are separately checked by the
			// gate. Always admit here so the OIDC correlation itself is exercised.
			provider.Callback(w, r, func(uuid.UUID) bool { return true }, func(_ pgx.Tx, got uuid.UUID) (func(), error) {
				if got != attempt {
					t.Fatal("provider completed another ADE attempt")
				}
				return func() { w.WriteHeader(http.StatusNoContent) }, nil
			})
			return w.Code
		}
		return callback, cookies[0].Value
	}
	callback, cookie := startCallback(t)
	_, correlation, _ := strings.Cut(cookie, ".")
	foreign := uuid.NewString() + "." + correlation
	if callback("") != http.StatusForbidden || callback(foreign) != http.StatusForbidden || exchanges != 0 {
		t.Fatal("a missing cookie or switched ADE attempt reached the token endpoint")
	}
	if callback(cookie) != http.StatusNoContent || callback(cookie) != http.StatusForbidden || exchanges != 1 {
		t.Fatalf("callback did not admit exactly one exchange: %d", exchanges)
	}

	t.Run("ADE web sign-in uses its own callback and records the admitted identity once", func(t *testing.T) {
		original := redirect
		defer func() { redirect = original }()
		redirect = "https://" + device + ADECallbackPath
		web := ADEProvider{Authentication: factory, Host: device}
		id := uuid.New()
		start, err := web.Begin(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		location, err := url.Parse(start.URL)
		if err != nil || location.Query().Get("redirect_uri") != redirect {
			t.Fatal("missing device callback")
		}
		params := location.Query()
		nonce, challenge = params.Get("nonce"), params.Get("code_challenge")
		now := time.Now().UTC()
		token = signTestIDToken(t, key, map[string]any{"iss": issuer, "aud": clientID, "sub": "provider-subject", "nonce": nonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
		query := url.Values{"state": {params.Get("state")}, "code": {"fixture-code"}}
		callback := httptest.NewRequestWithContext(ctx, http.MethodGet, redirect+"?"+query.Encode(), nil)
		settled := 0
		record := func(_ pgx.Tx, got EnrolmentIdentity) error {
			if got.UserID != person.UserID || got.IdentityID != person.IdentityID || got.AuthorityDigest == [32]byte{} {
				t.Fatal("wrong ADE user")
			}
			settled++
			return nil
		}
		if !web.MatchesLegacyCallback(ctx, id, params.Get("state"), start.BrowserCorrelation) || web.MatchesLegacyCallback(ctx, id, "other", start.BrowserCorrelation) || web.MatchesLegacyCallback(ctx, id, params.Get("state"), "other") {
			t.Fatal("fixed-cookie handover must match both state and browser")
		}
		if web.Complete(callback, uuid.New(), start.BrowserCorrelation, record) == nil {
			t.Fatal("admitted a different attempt")
		}
		if err = web.Complete(callback, id, start.BrowserCorrelation, record); err != nil {
			t.Fatal(err)
		}
		if web.Complete(callback, id, start.BrowserCorrelation, record) == nil || settled != 1 {
			t.Fatal("replayed ADE admission")
		}
	})
	seed := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.AdminPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Only membership changes between the two policy cases. In both cases
	// the identity is active, roleless and linked, and the portal is off.
	seed(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES ('enrolmentPage.scimGroups','["fixture-staff"]',1,$1,$2,clock_timestamp()),
       ('enrolmentPage.enabled','false',1,$1,$2,clock_timestamp())`, person.UserID, uuid.New())
	directoryID := uuid.New()
	seed(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
SELECT $1,'fixture-person','fixture-person',user_id,id,issuer,subject,true,clock_timestamp(),clock_timestamp()
FROM oidc_identities WHERE id=$2`, directoryID, person.IdentityID)
	seed(`INSERT INTO scim_group_role_mappings(external_group_id,role,configured_by_user_id,created_at,updated_at)
VALUES ('fixture-staff','auditor',$1,clock_timestamp(),clock_timestamp())`, person.UserID)
	seed(`INSERT INTO scim_groups(external_group_id,display_name,created_at,updated_at)
VALUES ('fixture-staff','Fixture staff',clock_timestamp(),clock_timestamp())`)
	t.Run("active_without_membership", func(t *testing.T) {
		callback, cookie := startCallback(t)
		before := exchanges
		if got := callback(cookie); got != http.StatusForbidden || exchanges != before+1 {
			t.Fatalf("active non-member callback: status=%d, exchanges=%d; want refusal after a verified exchange", got, exchanges-before)
		}
	})
	t.Run("member_with_portal_off", func(t *testing.T) {
		seed(`INSERT INTO scim_group_memberships(external_group_id,scim_identity_id,created_at)
VALUES ('fixture-staff',$1,clock_timestamp())`, directoryID)
		callback, cookie := startCallback(t)
		if got := callback(cookie); got != http.StatusNoContent {
			t.Fatalf("entitled roleless member callback with portal off: status=%d", got)
		}
	})
	var consoleSessions, portalSessions int
	var roleless bool
	if err := harness.AdminPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM sessions),
(SELECT count(*) FROM user_enrolment_sign_ins), NOT EXISTS(SELECT FROM access_assignments WHERE user_id=$1) FROM users WHERE id=$1`, person.UserID).Scan(&consoleSessions, &portalSessions, &roleless); err != nil {
		t.Fatal(err)
	}
	if consoleSessions != 0 || portalSessions != 0 || !roleless {
		t.Fatal("Platform SSO created a console or portal session or granted a role")
	}
}
