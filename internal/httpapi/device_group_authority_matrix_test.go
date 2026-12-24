package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type authorityMatrixRouteService struct {
	deviceGroupRuleServiceStub
	called string
}

func (s *authorityMatrixRouteService) Create(context.Context, groups.CreateInput) (groups.MutationResult, error) {
	s.called = "create"
	return groups.MutationResult{}, groups.ErrForbidden
}
func (s *authorityMatrixRouteService) ReviseAt(context.Context, groups.ReviseInput, uint64) (groups.MutationResult, error) {
	s.called = "revise"
	return groups.MutationResult{}, groups.ErrForbidden
}
func (s *authorityMatrixRouteService) SetRule(context.Context, groups.SetRuleInput) error {
	s.called = "rule"
	return groups.ErrForbidden
}
func (s *authorityMatrixRouteService) Evaluate(context.Context, groups.EvaluateInput) (groups.Revision, bool, error) {
	s.called = "rule/evaluate"
	return groups.Revision{}, false, groups.ErrForbidden
}

// The service matrix exercises the real capability gate. This pins the four
// public paths to those gated methods and their 403 translation.
func TestDeviceGroupAuthorityMatrixRoutesReachGatedMethods(t *testing.T) {
	t.Parallel()
	const groupID = "123e4567-e89b-42d3-a456-426614174099"
	for _, route := range []struct{ name, path, body string }{
		{"create", "/api/v1/device-groups", `{"name":"Authority Matrix","endpointIds":[]}`},
		{"revise", "/api/v1/device-groups/" + groupID + "/revisions", `{"name":"Authority Matrix","endpointIds":[]}`},
		{"rule", "/api/v1/device-groups/" + groupID + "/rule", `{"predicate":{"fact":"ring","op":"equals","value":"canary"}}`},
		{"rule/evaluate", "/api/v1/device-groups/" + groupID + "/rule/evaluate", `{}`},
	} {
		t.Run(route.name, func(t *testing.T) {
			service := &authorityMatrixRouteService{}
			router := chi.NewRouter()
			mountDeviceGroupRuleTestRoutes(t, router, service)
			if err := MountDeviceGroupRoutes(router, DeviceGroupRoutesConfig{
				Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}}, Service: service, ExpectedOrigin: "https://control.example.test",
				IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: 4096, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
			}); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, route.path, strings.NewReader(route.body))
			addDeviceGroupRuleCredentials(request)
			request.Header.Set("Idempotency-Key", "authority-matrix-key-0001")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if service.called != route.name || response.Code != http.StatusForbidden {
				t.Fatalf("called=%q response=%d body=%s", service.called, response.Code, response.Body.String())
			}
		})
	}
}
