package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

type ownerDashboardReadStub struct{ value ownerread.Dashboard }

func (ownerDashboardReadStub) InvalidDeclarations(context.Context, auth.Session, int64) (ownerread.InvalidDeclarationPage, error) {
	return ownerread.InvalidDeclarationPage{}, ownerread.ErrUnavailable
}

func (stub ownerDashboardReadStub) Dashboard(context.Context, auth.Session) (ownerread.Dashboard, error) {
	return stub.value, nil
}

func TestOwnerDashboardRouteRequiresBrowserGETAndReturnsOnlyServiceTiles(t *testing.T) {
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	observed := time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC)
	if err := MountOwnerDashboardRoutes(router, OwnerDashboardRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: ownerDashboardReadStub{value: ownerread.Dashboard{Liveness: &ownerread.DashboardLiveness{Current: 2, ObservedAt: &observed}}}, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() == "" || !contains(response.Body.String(), `"liveness"`) || contains(response.Body.String(), `"operations"`) {
		t.Fatalf("response=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dashboard?unexpected=true", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("query response=%d", response.Code)
	}
}

func TestOwnerDashboardRouteReturnsAllFiveTiles(t *testing.T) {
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	observed := time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC)
	neverSeen := int64(3)
	dashboard := ownerread.Dashboard{
		OutdatedPackages:     &ownerread.DashboardOutdatedPackages{Count: 2, ObservedAt: &observed, Packages: []ownerread.DashboardPackage{{Kind: "formula", Identity: "homebrew/core/tree", DeviceCount: 2}}},
		AgentReleaseMismatch: &ownerread.DashboardCount{Count: 1, ObservedAt: &observed},
		Liveness: &ownerread.DashboardLiveness{Current: 4, Stale: 2, NeverSeen: &neverSeen, Retired: 1, ObservedAt: &observed,
			CurrentByManagement: &ownerread.DashboardManagementCounts{AgentOnly: 1, MDMOnly: 2, DualChannel: 1}},
		PolicyDeviation: &ownerread.DashboardPolicyDeviation{DashboardCount: ownerread.DashboardCount{Count: 5, ObservedAt: &observed},
			ByManagement: &ownerread.DashboardManagementCounts{AgentOnly: 2, MDMOnly: 1, DualChannel: 2}, UnknownPosture: 1},
		Operations: &ownerread.DashboardOperations{Running: 6, Queued: 7, RecentlyFailed: 8, ObservedAt: &observed},
	}
	if err := MountOwnerDashboardRoutes(router, OwnerDashboardRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: ownerDashboardReadStub{value: dashboard}, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
	var tiles map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &tiles); err != nil {
		t.Fatal(err)
	}
	if len(tiles) != 5 {
		t.Fatalf("tile count=%d body=%s", len(tiles), response.Body.String())
	}
	for _, name := range []string{"outdatedPackages", "agentReleaseMismatch", "liveness", "policyDeviation", "operations"} {
		if _, ok := tiles[name]; !ok {
			t.Fatalf("missing %s tile in %s", name, response.Body.String())
		}
	}
	var received ownerread.Dashboard
	if err := json.Unmarshal(response.Body.Bytes(), &received); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(received, dashboard) {
		t.Fatalf("dashboard=%#v want %#v", received, dashboard)
	}
}

func TestOwnerDashboardRouteKeepsDependencyUnavailable(t *testing.T) {
	// A closed pool fails connection acquisition without a network request.
	config, err := pgxpool.ParseConfig("postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	config.MinConns, config.MinIdleConns = 0, 0
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()

	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	if err := MountOwnerDashboardRoutes(router, OwnerDashboardRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: ownerread.NewService(pool, 1, 4096),
		ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var failure struct {
		Error     string `json:"error"`
		Retryable bool   `json:"retryable"`
	}
	if response.Code != http.StatusServiceUnavailable || json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error != "unavailable" || !failure.Retryable {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}

func contains(value, fragment string) bool {
	for index := 0; index+len(fragment) <= len(value); index++ {
		if value[index:index+len(fragment)] == fragment {
			return true
		}
	}
	return false
}

var _ authz.SessionScope
