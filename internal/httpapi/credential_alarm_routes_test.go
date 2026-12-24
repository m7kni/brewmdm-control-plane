package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
)

type credentialAlarmServiceFunc func(context.Context, auth.Session) (credentialalarm.ActiveRead, error)

func (fn credentialAlarmServiceFunc) Active(ctx context.Context, session auth.Session) (credentialalarm.ActiveRead, error) {
	return fn(ctx, session)
}

func credentialAlarmTestRouter(t *testing.T, responseBytes uint64, service credentialAlarmServiceFunc) (chi.Router, *int) {
	t.Helper()
	calls := new(int)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if responseBytes != 0 {
		limits.ResponseBytes = responseBytes
	}
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, _, _ []byte, scope authz.SessionScope) (auth.Session, error) {
		if scope != auth.GeneralSession {
			return auth.Session{}, auth.ErrSessionUnavailable
		}
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
	})
	router := chi.NewRouter()
	if err = MountCredentialAlarmRoutes(router, CredentialAlarmRoutesConfig{Sessions: sessions, ExpectedOrigin: appsCatalogueTestOrigin, Limits: limits, Service: credentialAlarmServiceFunc(func(ctx context.Context, session auth.Session) (credentialalarm.ActiveRead, error) {
		*calls++
		return service(ctx, session)
	})}); err != nil {
		t.Fatal(err)
	}
	return router, calls
}

func credentialAlarmFixtureRead(context.Context, auth.Session) (credentialalarm.ActiveRead, error) {
	return credentialalarm.ActiveRead{AsOf: time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC), Alarms: []credentialalarm.ActiveAlarm{{Kind: credentialalarm.KindADEToken, ExpiresAt: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), Window: credentialalarm.Window30, RecordedAt: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)}}}, nil
}

// The Owner header contracts hold: CSRF even for GET, no Content-Type,
// Content-Encoding, Idempotency-Key, query or body, and same-origin Fetch
// Metadata. Refused requests never reach the read.
func TestCredentialAlarmRouteOwnerHeaderContracts(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		edit   func(*http.Request)
		status int
	}{
		"valid":               {func(*http.Request) {}, http.StatusOK},
		"missing-csrf-header": {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
		"mismatched-csrf":     {func(r *http.Request) { r.Header.Set("X-CSRF-Token", "other") }, http.StatusUnauthorized},
		"no-session":          {func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("X-CSRF-Token", "x") }, http.StatusUnauthorized},
		"content-type":        {func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusBadRequest},
		"content-encoding":    {func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusBadRequest},
		"idempotency-key":     {func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 16)) }, http.StatusBadRequest},
		"cross-site":          {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusBadRequest},
		"navigate":            {func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") }, http.StatusBadRequest},
		"foreign-origin":      {func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, http.StatusBadRequest},
		"query":               {func(r *http.Request) { r.URL.RawQuery = "kind=ade-token" }, http.StatusBadRequest},
		"empty-query":         {func(r *http.Request) { r.URL.ForceQuery = true }, http.StatusBadRequest},
		"body":                {func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("{}")); r.ContentLength = 2 }, http.StatusBadRequest},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			router, calls := credentialAlarmTestRouter(t, 0, credentialAlarmFixtureRead)
			request := mdmDeviceRouteRequest(http.MethodGet, credentialAlarmsPath)
			c.edit(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != c.status {
				t.Fatalf("status=%d want %d body=%s", response.Code, c.status, response.Body)
			}
			if (c.status == http.StatusOK) != (*calls == 1) {
				t.Fatalf("service calls=%d for status %d", *calls, c.status)
			}
			if c.status == http.StatusOK && (response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != `{"asOf":"2026-10-25T00:00:00Z","alarms":[{"kind":"ade-token","expiresAt":"2026-11-20T00:00:00Z","window":"30d","recordedAt":"2026-10-24T00:00:00Z"}]}`) {
				t.Fatalf("headers=%v body=%s", response.Header(), response.Body)
			}
		})
	}
}

func TestCredentialAlarmRouteFailuresAreNotEmptySuccess(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		service credentialAlarmServiceFunc
		bytes   uint64
		status  int
	}{
		"forbidden": {func(context.Context, auth.Session) (credentialalarm.ActiveRead, error) {
			return credentialalarm.ActiveRead{}, credentialalarm.ErrReadForbidden
		}, 0, http.StatusForbidden},
		"unavailable": {func(context.Context, auth.Session) (credentialalarm.ActiveRead, error) {
			return credentialalarm.ActiveRead{}, errors.New("private storage detail")
		}, 0, http.StatusServiceUnavailable},
		"oversize": {credentialAlarmFixtureRead, 16, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			router, _ := credentialAlarmTestRouter(t, c.bytes, c.service)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, credentialAlarmsPath))
			if response.Code != c.status || strings.Contains(response.Body.String(), "alarms") || strings.Contains(response.Body.String(), "private storage detail") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body)
			}
		})
	}
}
