package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

type refusingUnassignService struct {
	*declarationRouteMutationSpy
	err error
}

func (service refusingUnassignService) Unassign(context.Context, auth.Session, string, string, string) (declarative.OperatorResult, error) {
	return declarative.OperatorResult{}, service.err
}

// A direct unassignment of a cohort-owned row is a 409 that names its cause.
// Any other conflict keeps the generic invalid-state cause sentence.
func TestMDMDeclarationUnassignNamesCohortOwnedConflict(t *testing.T) {
	t.Parallel()
	const body = `{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222"}`
	for _, test := range []struct {
		name      string
		err       error
		wantCause string
	}{
		{"cohort-owned", errors.Join(declarative.ErrOperatorConflict, declarative.ErrCohortOwnedAssignment), "cohort-owned-assignment"},
		{"all-devices-owned", errors.Join(declarative.ErrOperatorConflict, declarative.ErrStandingOwnedAssignment), "standing-owned-assignment"},
		{"other conflict", declarative.ErrOperatorConflict, "The request conflicts with current state."},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := chi.NewRouter()
			if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
				Sessions:  declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}},
				Authority: declarationRouteAuthority{}, Service: refusingUnassignService{&declarationRouteMutationSpy{}, test.err}, ExpectedOrigin: "https://control.example.test",
			}); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations/unassignments", body))
			if response.Code != http.StatusConflict || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d headers=%v body=%s", response.Code, response.Header(), response.Body)
			}
			var got map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got["error"] != "invalid-state" || got["cause"] != test.wantCause || got["retryable"] != false || got["requestId"] == "" || len(got) != 4 {
				t.Fatalf("body=%v", got)
			}
		})
	}
}
