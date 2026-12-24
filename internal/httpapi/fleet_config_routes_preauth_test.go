package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// endlessBody yields an unbounded JSON-looking stream and counts what the
// handler actually pulls from it.
type endlessBody struct{ read int64 }

func (body *endlessBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	body.read += int64(len(p))
	return len(p), nil
}

func (*endlessBody) Close() error { return nil }

type rejectingFleetSessions struct{ err error }

func (sessions rejectingFleetSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	if sessions.err != nil {
		return auth.Session{}, sessions.err
	}
	return auth.Session{}, auth.ErrSessionUnavailable
}

// The services are constructed over a lazy pool that is never dialled: every
// request below must be refused before any dependency or body is touched.
func TestFleetConfigPlanRefusesUnauthenticatedBodyWithoutReadingIt(t *testing.T) {
	bounds, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	service, err := fleetconfig.NewService(pool, fleetconfig.Limits{MaximumTargets: 1})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err = MountFleetConfigRoutes(router, FleetConfigRoutesConfig{Tokens: tokens, Sessions: rejectingFleetSessions{}, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{name: "no credentials", status: 401},
		{name: "malformed bearer", mutate: func(r *http.Request) { r.Header.Set("Authorization", "bearer rejected") }, status: 401},
		{name: "unknown browser session", mutate: func(r *http.Request) {
			addOwnerWaveTwoCredentials(r)
			r.Header.Set("Origin", "https://console.example.test")
		}, status: 401},
	} {
		for _, route := range []string{"plan", "export"} {
			t.Run(tc.name+" "+route, func(t *testing.T) {
				body := &endlessBody{}
				request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/fleet-config/"+route, nil)
				request.Body = body
				request.Header.Set("Content-Type", "application/json")
				if tc.mutate != nil {
					tc.mutate(request)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if response.Code != tc.status || !strings.Contains(response.Body.String(), `"error":"unauthorized"`) {
					t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
				}
				if body.read != 0 {
					t.Fatalf("read %d body bytes before authentication (transport limit %d), want none", body.read, bounds.TransportBytes)
				}
			})
		}
	}
}

func TestFleetConfigPlanKeepsASessionWhenTheCheckCannotBeMade(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	service, err := fleetconfig.NewService(pool, fleetconfig.Limits{MaximumTargets: 1})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err = MountFleetConfigRoutes(router, FleetConfigRoutesConfig{Tokens: tokens, Sessions: rejectingFleetSessions{errors.New("session backend")}, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/fleet-config/plan", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Origin", "https://console.example.test")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s, want 503", response.Code, response.Body.String())
	}
}
