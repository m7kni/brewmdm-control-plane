package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"
)

// Each client address has its own account-driven enrolment allowance. Clients
// the server cannot tell apart share a larger one, which is separate.
func TestAccountDrivenEnrolmentCountsEachAddress(t *testing.T) {
	t.Parallel()
	const enrolment = "/mdm/v1/account-driven/enrol"
	const callback = "/mdm/v1/account-driven/employee/callback"
	const discovery = "/.well-known/com.apple.remotemanagement"
	const office, elsewhere, proxied = "192.0.2.10:4000", "198.51.100.7:4000", "10.0.0.1:4000"
	type call func(method, path, peer, authorization string) *httptest.ResponseRecorder
	mounted := func(t *testing.T) call {
		t.Helper()
		ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		router := chi.NewRouter()
		if err := MountMDMRoutes(router, MDMRoutesConfig{CheckIn: ok, Connect: ok, SCEP: ok, AccountDriven: ok}); err != nil {
			t.Fatal(err)
		}
		return func(method, path, peer, authorization string) *httptest.ResponseRecorder {
			request := httptest.NewRequestWithContext(t.Context(), method, path, nil)
			request.RemoteAddr = peer
			if authorization != "" {
				request.Header.Set("Authorization", authorization)
			}
			answer := httptest.NewRecorder()
			router.ServeHTTP(answer, request)
			return answer
		}
	}
	admits := func(t *testing.T, call call, count int, method, path, peer, authorization string) {
		t.Helper()
		for i := range count {
			if answer := call(method, path, peer, authorization); answer.Code != http.StatusOK {
				t.Fatalf("%s request %d of %d = %d", path, i+1, count, answer.Code)
			}
		}
	}
	refuses := func(t *testing.T, answer *httptest.ResponseRecorder) {
		t.Helper()
		wait, err := strconv.Atoi(answer.Header().Get("Retry-After"))
		if answer.Code != http.StatusTooManyRequests || err != nil || wait < 1 || wait > 61 || answer.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("answer = %d, headers %v, want 429 with a wait of up to a minute", answer.Code, answer.Header())
		}
	}
	t.Run("starts", func(t *testing.T) {
		t.Parallel()
		call := mounted(t)
		admits(t, call, 60, http.MethodPost, enrolment, office, "")
		refuses(t, call(http.MethodPost, enrolment, office, ""))
		// The rest of an enrolment already under way is not a new start.
		admits(t, call, 1, http.MethodPost, enrolment, office, "Bearer token")
		admits(t, call, 1, http.MethodGet, callback, office, "")
		admits(t, call, 1, http.MethodPost, enrolment, elsewhere, "")
	})
	t.Run("one site", func(t *testing.T) {
		t.Parallel()
		call := mounted(t)
		for _, network := range []string{"10", "11", "12", "13", "14"} {
			admits(t, call, 60, http.MethodPost, enrolment, "[2001:db8:0:"+network+"::1]:4000", "")
		}
		refuses(t, call(http.MethodPost, enrolment, "[2001:db8:0:15::1]:4000", ""))
		admits(t, call, 1, http.MethodPost, enrolment, "[2001:db8:0:100::1]:4000", "")
		admits(t, call, 1, http.MethodPost, enrolment, office, "")
	})
	t.Run("every request", func(t *testing.T) {
		t.Parallel()
		call := mounted(t)
		admits(t, call, 200, http.MethodPost, enrolment, office, "Bearer token")
		admits(t, call, 100, http.MethodGet, callback, office, "")
		refuses(t, call(http.MethodPost, enrolment, office, "Bearer token"))
		refuses(t, call(http.MethodGet, callback, office, ""))
		admits(t, call, 1, http.MethodGet, callback, elsewhere, "")
		admits(t, call, 1, http.MethodGet, discovery, office, "")
	})
	t.Run("unknown address", func(t *testing.T) {
		t.Parallel()
		call := mounted(t)
		admits(t, call, 600, http.MethodPost, enrolment, proxied, "")
		refuses(t, call(http.MethodPost, enrolment, proxied, ""))
		refuses(t, call(http.MethodPost, enrolment, "10.0.0.2:4000", ""))
		admits(t, call, 1, http.MethodPost, enrolment, office, "")
	})
}
