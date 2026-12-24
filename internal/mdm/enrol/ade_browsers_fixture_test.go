//go:build brewmdm_ade_fixture

package enrol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// The external provider supplies a different identity for each test code.
// The real handler binds the browser and issues through the real bridge.
type browserProvider struct {
	pool    *pgxpool.Pool
	persons map[string]oidc.EnrolmentIdentity
}

func (p browserProvider) Begin(_ context.Context, id uuid.UUID) (oidc.AuthorizationRequest, error) {
	return oidc.AuthorizationRequest{URL: "https://issuer.example.test/start?state=s-" + id.String(), BrowserCorrelation: "b-" + id.String()}, nil
}
func (p browserProvider) MatchesLegacyCallback(_ context.Context, id uuid.UUID, state, browser string) bool {
	return state == "s-"+id.String() && browser == "b-"+id.String()
}
func (p browserProvider) Complete(r *http.Request, id uuid.UUID, browser string, settle func(pgx.Tx, oidc.EnrolmentIdentity) error) error {
	q := r.URL.Query()
	person, ok := p.persons[q.Get("code")]
	if !ok || !p.MatchesLegacyCallback(r.Context(), id, q.Get("state"), browser) {
		return ErrIdentityRefused
	}
	return pgx.BeginFunc(r.Context(), p.pool, func(tx pgx.Tx) error { return settle(tx, person) })
}
func TestADEEnrolFixtureWebBrowsers(t *testing.T) {
	for _, race := range []bool{false, true} {
		name := "lost_page"
		if race {
			name = "two_people"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv(machineinfo.FixtureClockVariable, "")
			verifier, sign := platformSSOMachineInfo(t)
			raw := sign(platformSSOCapable)
			f := newPlatformSSOFixture(t, verifier, raw)
			configureWebProfile(t, f)
			provider := browserProvider{pool: f.pool, persons: map[string]oidc.EnrolmentIdentity{}}
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			connection := uuid.New()
			exec("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))", connection)
			for _, subject := range []string{"one", "two"} {
				user, identity := uuid.New(), uuid.New()
				exec("INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", user)
				exec("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test',$4,$3)", identity, connection, user, subject)

				provider.persons[subject] = oidc.EnrolmentIdentity{UserID: user, IdentityID: identity, AuthorityDigest: sha256.Sum256([]byte(subject))}
			}
			handler, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: f.config, Signer: f.signer, Minimum: f.minimum})
			if err != nil {
				t.Fatal(err)
			}
			host := f.config.ServerURL.Host
			web := adeWebRoutes(handler, host, provider)
			var cookies []*http.Cookie
			var states []string
			for range 2 {
				r := httptest.NewRequestWithContext(f.ctx, http.MethodGet, "https://"+host+ADEWebPath, nil)
				r.Header.Set("X-Apple-Aspen-Deviceinfo", base64.StdEncoding.EncodeToString(raw))
				for _, c := range cookies {
					r.AddCookie(c)
				}
				w := httptest.NewRecorder()
				web.ServeHTTP(w, r)
				u, e := url.Parse(w.Header().Get("Location"))
				response := w.Result()
				got := response.Cookies()
				if err := response.Body.Close(); err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusSeeOther || e != nil || len(got) != 1 || !got[0].HttpOnly || !got[0].Secure {
					t.Fatalf("browser start returned %d, cookies=%d", w.Code, len(got))
				}
				states = append(states, u.Query().Get("state"))
				cookies = append(cookies, got[0])
			}
			if states[0] == states[1] || cookies[0].Name == cookies[1].Name {
				t.Fatal("second tab replaced browser proof")
			}
			var count int
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mdm_ade_sign_in_attempts WHERE state='started' AND machineinfo_cms IS NOT NULL AND browser_binding_sha256 IS NOT NULL").Scan(&count); err != nil || count != 2 {
				t.Fatalf("waiting attempts %d %v", count, err)
			}
			finish := func(i int, cookies []*http.Cookie) *httptest.ResponseRecorder {
				person := []string{"one", "two"}[i]
				request := httptest.NewRequestWithContext(f.ctx, http.MethodGet, "https://"+host+oidc.ADECallbackPath+"?state="+states[i]+"&code="+person, nil)
				for _, c := range cookies {
					request.AddCookie(c)
				}
				w := httptest.NewRecorder()
				web.ServeHTTP(w, request)
				return w
			}
			if w := finish(0, cookies[1:]); w.Code != 403 || !strings.Contains(w.Body.String(), "browser") {
				t.Fatalf("wrong cookie: %d", w.Code)
			}
			var first, second *httptest.ResponseRecorder
			if race {
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- finish(0, cookies) }()
				second = finish(1, cookies)
				first = <-done
			} else {
				second = finish(1, cookies[1:])
				first = finish(0, cookies[:1])
			}
			winner, other := second, first
			person := "two"
			if race && first.Code == 200 {
				winner, other = first, second
				person = "one"
			}
			if winner.Code != 200 || winner.Header().Get("Content-Type") != "application/x-apple-aspen-config" || winner.Body.Len() == 0 || other.Code != 403 || !strings.Contains(other.Body.String(), "Another sign-in") {
				t.Fatalf("profile status %d, other status %d, clear answer %t", winner.Code, other.Code, strings.Contains(other.Body.String(), "Another sign-in"))
			}
			var correct bool
			err = f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER(WHERE state='issued' AND user_id=$1)=1
 AND count(*) FILTER(WHERE state='abandoned' AND closed_reason='another-issued')=1
 AND bool_and(machineinfo_cms IS NULL AND browser_binding_sha256 IS NULL)
 AND (SELECT count(*)=1 FROM mdm_ade_enrolment_bridges)
 FROM mdm_ade_sign_in_attempts`, provider.persons[person].UserID).Scan(&correct)
			if err != nil || !correct {
				t.Fatalf("expected one bridge and matching person with peer settled: %v", err)
			}
		})
	}
}
