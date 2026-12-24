package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/lifecycledeadline"
)

type lifecycleDeadlineReadStub struct{ called bool }

func (stub *lifecycleDeadlineReadStub) Report(_ context.Context, _ auth.Session) (lifecycledeadline.Report, error) {
	stub.called = true
	return lifecycledeadline.Report{Deadlines: []lifecycledeadline.Deadline{}, PrefixDrift: lifecycledeadline.PrefixDrift{Status: "unknown", Summary: "second prefix is not collected"}}, nil
}

func TestLifecycleDeadlineRouteUsesOwnerReadContract(t *testing.T) {
	t.Parallel()
	reads := &lifecycleDeadlineReadStub{}
	router := chi.NewRouter()
	if err := MountLifecycleDeadlineRoutes(router, LifecycleDeadlineRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: "general"}}, Reads: reads, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/inventory/homebrew/lifecycle-deadlines", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !reads.called {
		t.Fatalf("response=%d called=%t body=%s", response.Code, reads.called, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/inventory/homebrew/lifecycle-deadlines?unexpected=true", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid query response=%d body=%s", response.Code, response.Body.String())
	}
}
