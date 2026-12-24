package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/fleettrends"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

func TestDashboardHistoryCannotExhaustCurrentResponseBudget(t *testing.T) {
	t.Parallel()
	dashboard := ownerread.Dashboard{Liveness: &ownerread.DashboardLiveness{Current: 2}}
	current, err := json.Marshal(dashboard)
	if err != nil {
		t.Fatal(err)
	}
	dashboard.DailyHistory = &fleettrends.History{AsOf: "2026-01-31", Items: []fleettrends.Observation{}}
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	if err := MountOwnerDashboardRoutes(router, OwnerDashboardRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: ownerDashboardReadStub{value: dashboard},
		ExpectedOrigin: "https://control.example.test", ResponseBytes: uint64(len(current) + 1),
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != string(current)+"\n" {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}
