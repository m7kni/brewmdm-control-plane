package fleetbrewfilesuite

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestRequestLevelApplyRefusalIsPermanentAndNonRetryable(t *testing.T) {
	t.Parallel()
	service, err := apitoken.NewService(&pgxpool.Pool{})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	handler := httpapi.RequireAPIToken(service, apitoken.FleetConfigApply, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/fleet-config/apply", nil)
	request.Header.Set("Authorization", "Bearer not-reached")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called || !strings.Contains(response.Body.String(), `"retryable":false`) {
		t.Fatalf("apply refusal status=%d called=%t body=%s, want permanent non-retryable 403", response.Code, called, response.Body.String())
	}
}
