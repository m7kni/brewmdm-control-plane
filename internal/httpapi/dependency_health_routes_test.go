package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

type dependencyReadinessFunc func(context.Context) error

func (fn dependencyReadinessFunc) Ready(ctx context.Context) error { return fn(ctx) }

func TestDependencyHealthRoutesExposeOnlyClosedDatabaseState(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
	}{
		{name: "ready", wantStatus: http.StatusOK, wantBody: `{"dependency":"database","status":"ready"}` + "\n"},
		{name: "unavailable", err: errors.New("postgresql host and credential must not leak"), wantStatus: http.StatusServiceUnavailable, wantBody: `{"dependency":"database","status":"not-ready"}` + "\n"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			router := chi.NewRouter()
			if err := MountDependencyHealthRoutes(router, dependencyReadinessFunc(func(context.Context) error { return candidate.err })); err != nil {
				t.Fatalf("MountDependencyHealthRoutes: %v", err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz/database", nil))
			if response.Code != candidate.wantStatus || response.Body.String() != candidate.wantBody {
				t.Fatalf("response = %d %q", response.Code, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", response.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestDependencyHealthRoutesRequireCompleteDependencies(t *testing.T) {
	t.Parallel()
	if err := MountDependencyHealthRoutes(nil, dependencyReadinessFunc(func(context.Context) error { return nil })); err == nil {
		t.Fatal("nil router accepted")
	}
	if err := MountDependencyHealthRoutes(chi.NewRouter(), nil); err == nil {
		t.Fatal("nil database readiness accepted")
	}
}
