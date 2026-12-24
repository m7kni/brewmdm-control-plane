package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
)

type mdmProfileRemovalAgentAuthority struct{ operation *string }

func (authority mdmProfileRemovalAgentAuthority) AdmitAgent(_ context.Context, _, operation string) (apitoken.Actor, error) {
	*authority.operation = operation
	return apitoken.Actor{UseID: uuid.New(), TokenID: uuid.NewString(), Scope: apitoken.AgentOperations, MintedByUserID: uuid.NewString()}, nil
}

func TestMDMProfileRemovalAdmitsAnAgentBearer(t *testing.T) {
	t.Parallel()
	var admitted string
	inner := mdmProfileTestRouter(t, &mdmProfileServiceStub{})
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), mdmProfileRemovalAgentAuthority{operation: &admitted})))
		})
	})
	router.Mount("/", inner)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/profiles/removals", strings.NewReader(`{"enrolmentId":"33333333-3333-4333-8333-333333333333","payloadIdentifier":"com.example.enrolment"}`))
	request.Header.Set("Authorization", "Bearer fixture-presentation")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || admitted != "POST /api/v1/mdm/profiles/removals" {
		t.Fatalf("status=%d admitted=%q body=%s", response.Code, admitted, response.Body.String())
	}
}
