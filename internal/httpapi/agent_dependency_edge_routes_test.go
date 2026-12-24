package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

type dependencyEdgeReporterStub struct{ calls int }

func (s *dependencyEdgeReporterStub) Report(_ context.Context, _ string, _ []byte) (dependencyedge.ReportResult, error) {
	s.calls++
	return dependencyedge.ReportResult{ObservationID: "29a4cd56-4022-4d7c-9d08-0d3d1bdfa272", CollectedAt: time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC), BecameCurrent: true}, nil
}

func TestDependencyEdgeRouteAuthorizesThenReportsProtocolVector(t *testing.T) {
	t.Parallel()
	reporter := &dependencyEdgeReporterStub{}
	router := chi.NewRouter()
	if err := MountDependencyEdgeRoutes(router, DependencyEdgeRoutesConfig{Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
		return "29a4cd56-4022-4d7c-9d08-0d3d1bdfa272", nil
	}), Reporter: reporter}); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"hashRevision":"brewmdm.homebrew-dependency-edges/v1","collectedAt":"2026-08-11T12:00:00Z","packages":[{"identity":{"tap":"homebrew/core","token":"wget"},"declaredDependencies":[{"tap":"homebrew/core","token":"openssl@3"}],"installedDependencies":[{"tap":"homebrew/core","token":"openssl@3"}]}]}`)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/dependency-edges", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || reporter.calls != 1 {
		t.Fatalf("status=%d reports=%d", response.Code, reporter.calls)
	}
}
