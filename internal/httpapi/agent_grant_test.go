package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func contextWithAgentAuthority(ctx context.Context, service agentAuthority) context.Context {
	return context.WithValue(ctx, agentAuthorityKey{}, service)
}

// Admission on an agent-grant route keys its per-source throttle on the direct
// peer. A window of five gives each source one unit; malformed presentations are
// refused before any database use, so this pool is never dialled.
func TestAgentOperationBearerJunkIsChargedToTheDirectPeer(t *testing.T) {
	t.Parallel()
	service, err := apitoken.NewServiceWithLimits(&pgxpool.Pool{}, apitoken.DefaultRateLimit, apitoken.RateLimit{Requests: 5, Window: apitoken.DefaultRateLimit.Window})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), service)))
		})
	})
	router.Method(http.MethodPost, "/api/v1/agent-source-test", agentOperation{capability: authz.OperationsCreate, handler: func(http.ResponseWriter, *http.Request) {
		t.Fatal("junk reached the protected handler")
	}})
	present := func(remote, forwarded string) int {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/agent-source-test", nil)
		request.RemoteAddr = remote
		request.Header.Set("Authorization", "Bearer junk")
		if forwarded != "" {
			request.Header.Set("X-Forwarded-For", forwarded)
			request.Header.Set("Forwarded", "for="+forwarded)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response.Code
	}
	if got := present("203.0.113.20:1000", ""); got != http.StatusUnauthorized {
		t.Fatalf("first junk from peer=%d", got)
	}
	if got := present("203.0.113.20:1001", "192.0.2.20"); got != http.StatusTooManyRequests {
		t.Fatalf("one source was not throttled, or a forwarding header escaped its bucket: %d", got)
	}
	if got := present("198.51.100.20:1000", ""); got != http.StatusUnauthorized {
		t.Fatalf("another source shared the throttled bucket: %d", got)
	}
}
