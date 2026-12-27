package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
)

// The Access page reports the sign-in that happened: one provider sign-in per
// user, unmoved by a refresh and advanced by the next sign-in.
func TestAccessHTTPReportsActualSSOAfterLocalProviderLogin(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	user, identity := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'owner' FROM person`, user); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	var nonce, challenge atomic.Value
	var exchanges atomic.Int64
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(oidc.DiscoveryDocument{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys", ResponseTypesSupported: []string{"code"}, CodeChallengeMethodsSupport: []string{"S256"}, TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "local", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "invalid form", 400)
				return
			}
			id, secret, ok := r.BasicAuth()
			hash := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !ok || id != "brewmdm-local" || secret != "local-secret" || r.Form.Get("code") != "local-code" || base64.RawURLEncoding.EncodeToString(hash[:]) != challenge.Load().(string) {
				http.Error(w, "binding refused", 400)
				return
			}
			exchanges.Add(1)
			claims, _ := json.Marshal(map[string]any{"iss": issuer, "sub": "local-subject", "aud": "brewmdm-local", "nonce": nonce.Load().(string), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"local","typ":"JWT"}`))
			unsigned := header + "." + base64.RawURLEncoding.EncodeToString(claims)
			digest := sha256.Sum256([]byte(unsigned))
			signature, signErr := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if signErr != nil {
				http.Error(w, "signing failed", 500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "local-token", "token_type": "Bearer", "id_token": unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	issuer = provider.URL
	binding := oidc.ClientBinding{Issuer: issuer, ClientID: "brewmdm-local", RedirectURI: issuer + "/callback"}
	secretBinding := oidc.ClientSecretBinding{Reference: "secret://oidc/local", VersionLocator: "version/1"}
	resolver, err := oidc.NewStaticClientSecretResolver(secretBinding, []byte("local-secret"))
	if err != nil {
		t.Fatal(err)
	}
	connection, err := oidc.NewDiscoveryAcquirer(provider.Client()).Acquire(ctx, binding, secretBinding, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = oidc.NewConnectionConfigStore(h.ApplicationPool()).Create(ctx, connection); err != nil {
		t.Fatal(err)
	}
	// A session carries authority only on a startup-bound connection.
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest = config_digest WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	var connectionID uuid.UUID
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT id FROM oidc_connections WHERE singleton`).Scan(&connectionID); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO oidc_identities(id,connection_id,user_id,issuer,subject,state) VALUES($1,$2,$3,$4,'local-subject','active')`, identity, connectionID, user, issuer); err != nil {
		t.Fatal(err)
	}
	keyReference := "attempt-key://oidc/local/version/1"
	custody, err := oidc.NewStaticAttemptKeyCustody(keyReference, bytes.Repeat([]byte{0x42}, oidc.DefaultLimits().AuthorizationAttemptKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	admission, err := quota.NewOIDCAdmissionController()
	if err != nil {
		t.Fatal(err)
	}
	login := oidc.NewService(oidc.ServiceConfig{Pool: h.ApplicationPool(), Binding: binding, AttemptKeyReference: keyReference, AttemptKeyCustody: custody, Random: rand.Reader, HTTPClient: provider.Client(), SecretResolver: resolver, SessionMinter: oidc.NewAuthGeneralSessionMinter(rand.Reader), Auditor: audit.NewPostgresAppender(), Admission: admission})
	signIn := func() oidc.GeneralSession {
		t.Helper()
		before := exchanges.Load()
		begin, err := login.BeginAuthorization(ctx)
		if err != nil {
			t.Fatal(err)
		}
		authURL, err := url.Parse(begin.URL)
		if err != nil {
			t.Fatal(err)
		}
		nonce.Store(authURL.Query().Get("nonce"))
		challenge.Store(authURL.Query().Get("code_challenge"))
		session, err := login.CompleteAuthorization(ctx, authURL.Query().Get("state"), "local-code", begin.BrowserCorrelation)
		if err != nil {
			t.Fatal(err)
		}
		if made := exchanges.Load() - before; made != 1 {
			t.Fatalf("provider exchanges=%d", made)
		}
		return session
	}
	signedIn := signIn()
	router := chi.NewRouter()
	if err = MountWaveFiveReadRoutes(router, WaveFiveReadRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool(), audit.NewPostgresAppender()), Access: accessread.NewService(h.ApplicationPool(), 10), Policy: policyread.NewService(h.ApplicationPool(), 10, 1048576), ExpectedOrigin: "https://control.example.test", CursorUTF8Bytes: 4096, ResponseBytes: 1048576}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/access/users", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	csrf := base64.RawURLEncoding.EncodeToString(signedIn.CSRFToken)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(signedIn.SessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("Access GET %d %s", response.Code, response.Body.String())
	}
	var page accessread.UserPage
	if err = json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
		t.Fatalf("Access projection=%#v err=%v", page, err)
	}
	row := page.Items[0]
	if row.LastSignInMethod == nil || *row.LastSignInMethod != "sso" || row.LastSignInAt == nil || row.DisplayName != nil || row.Email != nil || len(row.SignInMethods) != 1 || row.SignInMethods[0] != "sso" {
		t.Fatalf("actual SSO sign-in=%#v", row)
	}
	if _, _, err = auth.NewStore(h.ApplicationPool()).RefreshBrowserSession(ctx, signedIn.SessionToken, signedIn.CSRFToken); err != nil {
		t.Fatal(err)
	}
	var unchangedSession uuid.UUID
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT session_id FROM auth_user_sign_in_summaries WHERE user_id=$1`, user).Scan(&unchangedSession); err != nil || unchangedSession != signedIn.ID {
		t.Fatalf("refresh/activity changed latest authentication=%s err=%v", unchangedSession, err)
	}
	nextSignIn := signIn()
	var nextMethod string
	var nextSession uuid.UUID
	var advanced bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT summary.method,summary.session_id,summary.signed_in_at>s.created_at FROM auth_user_sign_in_summaries summary JOIN sessions s ON s.id=$2 WHERE summary.user_id=$1`, user, signedIn.ID).Scan(&nextMethod, &nextSession, &advanced); err != nil || nextMethod != "sso" || nextSession == signedIn.ID || nextSession != nextSignIn.ID || !advanced {
		t.Fatalf("later actual authentication method=%s session=%s advanced=%v err=%v", nextMethod, nextSession, advanced, err)
	}
	var exact bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT signed_in_at=s.created_at FROM auth_user_sign_in_summaries summary JOIN sessions s ON s.id=summary.session_id WHERE summary.user_id=$1`, user).Scan(&exact); err != nil || !exact {
		t.Fatalf("persisted authentication timestamp exact=%v err=%v", exact, err)
	}
}
