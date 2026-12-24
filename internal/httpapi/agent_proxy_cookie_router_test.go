package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// proxyCookieTokens admits every bearer as a valid agent credential and counts
// the admissions, so a refused request is seen to stop before one.
type proxyCookieTokens struct {
	APITokenBrowserService
	admissions *int
}

func (tokens proxyCookieTokens) AdmitAgent(context.Context, string, string) (apitoken.Actor, error) {
	*tokens.admissions++
	return apitoken.Actor{UseID: uuid.New(), TokenID: uuid.NewString(), Scope: apitoken.AgentOperations, MintedByUserID: uuid.NewString()}, nil
}

// storedRuntimeSettings is the Settings service with a store behind it, as the
// composed runtimesettings.Store is.
type storedRuntimeSettings struct {
	*runtimeSettingsServiceStub
	runtimesettings.Static
}

// An agent credential reaches the console through an identity-aware proxy that
// adds its own cookie, as Cloudflare Access adds CF_Authorization (#2953).
// The request goes through the composed router to an agent-delegable read.
func TestAgentCredentialIsAdmittedBehindAnIdentityAwareProxy(t *testing.T) {
	t.Parallel()
	const origin = "https://control.example.test"
	pool := new(pgxpool.Pool) // Nothing here reaches the database.
	compose := func(stored runtimesettings.Static) (http.Handler, *runtimeSettingsServiceStub, *int) {
		t.Helper()
		settings, admissions := &runtimeSettingsServiceStub{}, new(int)
		router, err := NewRouter(RouterConfig{
			ReleaseVersion:  "test-release",
			Ready:           ownerBaselineOpenAPIReadiness{},
			BrowserOrigin:   origin,
			BrowserSessions: auth.NewStore(pool),
			APITokens:       &APITokenRoutesConfig{Sessions: ownerWaveTwoSessionsStub{}, Service: proxyCookieTokens{admissions: admissions}, ExpectedOrigin: origin},
			RuntimeSettings: &RuntimeSettingsRoutesConfig{
				Sessions:       ownerWaveTwoSessionsStub{},
				Service:        storedRuntimeSettings{settings, stored},
				Features:       func(context.Context) []runtimesettings.FeatureStatus { return nil },
				ExpectedOrigin: origin,
			},
		})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		return router, settings, admissions
	}
	read := func(router http.Handler, cookies ...string) int {
		request := httptest.NewRequest(http.MethodGet, origin+"/api/v1/settings/runtime", nil)
		request.Header.Set("Authorization", "Bearer agent-credential-fixture")
		for _, line := range cookies {
			request.Header.Add("Cookie", line)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response.Code
	}

	router, settings, admissions := compose(nil)
	if got := read(router, "CF_Authorization=edge-assertion-fixture"); got != http.StatusOK || settings.reads != 1 || *admissions != 1 {
		t.Fatalf("agent credential with only the proxy cookie = %d (reads %d, admissions %d), want 200 after one admission", got, settings.reads, *admissions)
	}
	for _, cookies := range [][]string{
		{"__Host-brewmdm-session=session-fixture"},
		{"CF_Authorization=edge-assertion-fixture; __Host-brewmdm-csrf=csrf-fixture"},
		{"CF_Authorization=edge-assertion-fixture", "unlisted=value"},
	} {
		if got := read(router, cookies...); got != http.StatusBadRequest || *admissions != 1 {
			t.Fatalf("agent credential with cookies %q = %d (admissions %d), want 400 before admission", cookies, got, *admissions)
		}
	}

	// The Owner's saved list replaces the shipped one.
	router, settings, admissions = compose(runtimesettings.Static{"apiTokens.ignoredProxyCookies": []string{"_oauth2_proxy"}})
	if got := read(router, "CF_Authorization=edge-assertion-fixture"); got != http.StatusBadRequest || *admissions != 0 {
		t.Fatalf("a cookie dropped from the saved list = %d (admissions %d), want 400", got, *admissions)
	}
	if got := read(router, "_oauth2_proxy=edge-session-fixture"); got != http.StatusOK || settings.reads != 1 {
		t.Fatalf("a cookie on the saved list = %d (reads %d), want 200", got, settings.reads)
	}
}
