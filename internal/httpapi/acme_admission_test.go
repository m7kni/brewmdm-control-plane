package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// An anonymous client writes a row with every ACME nonce and account it asks
// for, so both issuers count one address's requests together.
func TestACMEIssuersRefuseAFlood(t *testing.T) {
	t.Parallel()
	mounted := func(t *testing.T) func(method, path, peer string) *httptest.ResponseRecorder {
		t.Helper()
		ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		router := chi.NewRouter()
		if err := MountMDMRoutes(router, MDMRoutesConfig{CheckIn: ok, Connect: ok, SCEP: ok, ACME: ok, ServiceCA: &serviceCAPublicationFake{}}); err != nil {
			t.Fatal(err)
		}
		return func(method, path, peer string) *httptest.ResponseRecorder {
			request := httptest.NewRequestWithContext(t.Context(), method, path, nil)
			request.RemoteAddr = peer
			answer := httptest.NewRecorder()
			router.ServeHTTP(answer, request)
			return answer
		}
	}
	refused := func(t *testing.T, answer *httptest.ResponseRecorder) {
		t.Helper()
		if answer.Code != http.StatusTooManyRequests || answer.Header().Get("Content-Type") != "application/problem+json" ||
			!strings.Contains(answer.Body.String(), "urn:ietf:params:acme:error:rateLimited") {
			t.Fatalf("answer = %d %q, want the ACME rateLimited problem", answer.Code, answer.Body.String())
		}
		if wait, err := strconv.Atoi(answer.Header().Get("Retry-After")); err != nil || wait < 1 || wait > 61 {
			t.Fatalf("Retry-After = %q", answer.Header().Get("Retry-After"))
		}
	}
	const office, elsewhere = "192.0.2.10:4000", "198.51.100.7:4000"
	const enrolment, service = "/mdm/v1/acme/", enrol.ServiceACMEPath
	for _, limit := range []struct {
		method, endpoint string
		perAddress       int
	}{
		{http.MethodPost, "new-account", 600},
		{http.MethodPost, "new-order", 600},
		{http.MethodHead, "new-nonce", 6000},
	} {
		t.Run("one address "+limit.endpoint, func(t *testing.T) {
			t.Parallel()
			call := mounted(t)
			for i := range limit.perAddress {
				prefix := []string{enrolment, service}[i%2]
				if answer := call(limit.method, prefix+limit.endpoint, office); answer.Code == http.StatusTooManyRequests {
					t.Fatalf("request %d of %d was refused", i+1, limit.perAddress)
				}
			}
			refused(t, call(limit.method, enrolment+limit.endpoint, office))
			refused(t, call(limit.method, service+limit.endpoint, office))
			if answer := call(limit.method, enrolment+limit.endpoint, elsewhere); answer.Code == http.StatusTooManyRequests {
				t.Fatal("another address was refused")
			}
			if answer := call(http.MethodGet, enrolment+"directory", office); answer.Code != http.StatusOK {
				t.Fatalf("directory = %d; it writes nothing", answer.Code)
			}
			if answer := call(http.MethodGet, service+"directory", office); answer.Code != http.StatusNoContent {
				t.Fatalf("service directory = %d; it writes nothing", answer.Code)
			}
			if limit.endpoint == "new-nonce" {
				// The shared request allowance is spent. A resource ID can
				// spell "directory" on either issuer.
				for _, prefix := range []string{enrolment, service} {
					for _, resource := range []string{"account/directory", "account/directory/orders", "order/directory", "authz/directory", "chall/directory", "cert/directory"} {
						path := prefix + resource
						t.Run(path, func(t *testing.T) {
							refused(t, call(http.MethodPost, path, office))
						})
					}
				}
			}
		})
	}
	// Behind a proxy the server was not told about, the peer is not the client.
	// Those clients share one count, ten times what a known address has.
	for _, limit := range []struct {
		method, endpoint string
		shared           int
	}{
		{http.MethodPost, "new-account", 6000},
		{http.MethodPost, "new-order", 6000},
		{http.MethodHead, "new-nonce", 60000},
	} {
		t.Run("unknown address "+limit.endpoint, func(t *testing.T) {
			t.Parallel()
			call := mounted(t)
			for i := range limit.shared {
				if answer := call(limit.method, enrolment+limit.endpoint, "10.0.0.1:4000"); answer.Code == http.StatusTooManyRequests {
					t.Fatalf("request %d of %d was refused", i+1, limit.shared)
				}
			}
			refused(t, call(limit.method, enrolment+limit.endpoint, "10.0.0.1:4000"))
			refused(t, call(limit.method, service+limit.endpoint, "10.0.0.2:4000"))
			if answer := call(limit.method, enrolment+limit.endpoint, office); answer.Code == http.StatusTooManyRequests {
				t.Fatal("a known address was refused")
			}
		})
	}
}
