package httpapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// publicRouteTestLimits gives a declared length far more time than any public
// route's largest honest body needs, so only a per-route bound ends a stall early.
func publicRouteTestLimits() BodyReadLimits {
	return BodyReadLimits{Base: 250 * time.Millisecond, MinimumBytesPerSecond: 1 << 20, UnknownLength: 20 * time.Second, Maximum: 20 * time.Second}
}

// stalledRead sends one byte of a body and stops, then reports how the
// handler's read ended within the wait, if it did.
func stalledRead(t *testing.T, method, path, framing string, wait time.Duration) (bool, error) {
	t.Helper()
	results := make(chan error, 1)
	composed, err := ComposeBodyReadDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		results <- err
		w.WriteHeader(http.StatusBadRequest)
	}), publicRouteTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(composed)
	t.Cleanup(server.Close)
	conn := dialBodyReadServer(t, server)
	// Runs before server.Close, so a read that is still held is released.
	t.Cleanup(func() { _ = conn.Close() })
	first := "A"
	if strings.HasPrefix(framing, "Transfer-Encoding") {
		first = "1\r\nA\r\n"
	}
	if _, err := io.WriteString(conn, method+" "+path+" HTTP/1.1\r\nHost: example.test\r\n"+framing+"\r\n\r\n"+first); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-results:
		return true, got
	case <-time.After(wait):
		return false, nil
	}
}

func TestPublicRouteBodyReadDeadline(t *testing.T) {
	t.Parallel()
	cases := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/fleet-config/git-webhook"},
		{http.MethodPost, "/api/v1/user-enrolment/link-profile"},
		{http.MethodPost, "/agent/v1/enrollment/claims"},
		{http.MethodPost, "/agent/v1/authentication/session"},
		{http.MethodPost, "/agent/v1/device-key-rotation/challenges"},
		{http.MethodPost, "/agent/v1/homebrew-mirror-artefact-admissions"},
		{http.MethodPost, "/api/v1/agent/endpoint-secrets"},
		{http.MethodPost, "/api/v1/homebrew-mirror-materialisation-jobs/claim"},
		{http.MethodPost, "/api/v1/homebrew-mirror-materialisations"},
		{http.MethodPost, "/api/v1/homebrew-mirror-pins"},
		{http.MethodPost, "/app/v1/session"},
		{http.MethodPost, "/mdm/v1/acme/new-account"},
		{http.MethodPost, "/mdm/v1/scep"},
		{http.MethodPut, "/mdm/v1/checkin"},
		{http.MethodGet, "/api/v1/auth/oidc/callback"},
		{http.MethodGet, "/healthz"},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			t.Parallel()
			ended, err := stalledRead(t, c.method, c.path, "Transfer-Encoding: chunked", 8*time.Second)
			if !ended {
				t.Fatal("public route: the stalled body read is still held after 8s")
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("read error = %v, want the deadline", err)
			}
		})
	}
}

// A GET reads no body, so its declared length earns no extra time.
func TestPublicGetIgnoresItsDeclaredLength(t *testing.T) {
	t.Parallel()
	ended, err := stalledRead(t, http.MethodGet, "/api/v1/auth/oidc/callback", "Content-Length: 100000000", 8*time.Second)
	if !ended || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ended=%t error=%v, want the deadline", ended, err)
	}
}

// A length above what the route accepts is refused before any of the body is
// read. The handler still answers in its own words, and the connection closes.
func TestPublicRouteRefusesAnOversizedDeclaredLength(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ method, path, length string }{
		{http.MethodPost, "/api/v1/fleet-config/git-webhook", "1048577"},
		{http.MethodPost, "/api/v1/user-enrolment/link-profile", "100000000"},
		{http.MethodPost, "/agent/v1/enrollment/claims", "16385"},
		{http.MethodPost, "/agent/v1/device-key-rotation/complete", "100000000"},
		{http.MethodPost, "/agent/v1/homebrew-mirror-artefact-offers", "8193"},
		{http.MethodPost, "/api/v1/agent/endpoint-secrets", "100000000"},
		{http.MethodPost, "/api/v1/homebrew-mirror-materialisations", "8193"},
		{http.MethodPost, "/mdm/v1/acme/new-account", "1048577"},
		{http.MethodPost, "/mdm/v1/scep", "1048577"},
		{http.MethodPut, "/mdm/v1/checkin", "1048577"},
		{http.MethodPut, "/mdm/v1/connect", "14680065"},
	} {
		t.Run(c.path, func(t *testing.T) {
			t.Parallel()
			read := make(chan error, 1)
			composed, err := ComposeBodyReadDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count, err := io.Copy(io.Discard, r.Body)
				if count != 0 {
					err = errors.New("part of the body was read")
				}
				read <- err
				w.WriteHeader(http.StatusBadRequest)
			}), DefaultBodyReadLimits())
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(composed)
			t.Cleanup(server.Close)
			conn := dialBodyReadServer(t, server)
			t.Cleanup(func() { _ = conn.Close() })
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(conn, c.method+" "+c.path+" HTTP/1.1\r\nHost: example.test\r\nContent-Length: "+c.length+"\r\n\r\nA"); err != nil {
				t.Fatal(err)
			}
			answer, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("no answer to an oversized declared length: %v", err)
			}
			if got := string(answer); !strings.HasPrefix(got, "HTTP/1.1 400 ") || !strings.Contains(got, "Connection: close") {
				t.Fatalf("answer = %q", got)
			}
			var tooLarge *http.MaxBytesError
			if err := <-read; !errors.As(err, &tooLarge) {
				t.Fatalf("read error = %v, want the size refusal", err)
			}
		})
	}
}

// A command reply has a slow link's time when it declares its length, and only
// the usual two minutes when it does not.
func TestPublicRouteConnectAllowance(t *testing.T) {
	t.Parallel()
	limits := DefaultBodyReadLimits()
	for length, want := range map[int64]time.Duration{4 << 20: 286 * time.Second, 14 << 20: limits.Maximum, -1: limits.UnknownLength} {
		request := httptest.NewRequest(http.MethodPut, "/mdm/v1/connect", http.NoBody)
		request.ContentLength = length
		if got := limits.readAllowance(request, publicBodies()); got != want {
			t.Errorf("length %d: allowance %s, want %s", length, got, want)
		}
	}
}

// The largest body a route accepts still arrives whole.
func TestPublicRouteAcceptsItsLargestBody(t *testing.T) {
	t.Parallel()
	for path, size := range map[string]int{"/mdm/v1/checkin": 1 << 20, "/mdm/v1/connect": 14 << 20} {
		composed, err := ComposeBodyReadDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if count, err := io.Copy(io.Discard, r.Body); err != nil || count != int64(size) {
				w.WriteHeader(http.StatusBadRequest)
			}
		}), DefaultBodyReadLimits())
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(composed)
		t.Cleanup(server.Close)
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPut, server.URL+path, bytes.NewReader(make([]byte, size)))
		if err != nil {
			t.Fatal(err)
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("%s refused its largest body: %d", path, response.StatusCode)
		}
	}
}

// Signed-in and device uploads keep the allowance their declared length earns.
// A device's command reply is one of the largest and may come over a slow link.
func TestAuthenticatedUploadKeepsItsReadAllowance(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ method, path string }{
		{http.MethodPut, "/mdm/v1/connect"},
		{http.MethodPost, "/api/v1/fleet-config/plan"},
		{http.MethodPost, "/agent/v1/inventory/homebrew/snapshots"},
		{http.MethodPost, "/agent/v1/endpoint-log-stream/batches"},
	} {
		t.Run(c.path, func(t *testing.T) {
			t.Parallel()
			if ended, err := stalledRead(t, c.method, c.path, "Content-Length: 14000000", 3*time.Second); ended {
				t.Fatalf("upload cut off early: %v", err)
			}
		})
	}
}

func serveFrom(router http.Handler, remote, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	request.RemoteAddr = remote
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-GitHub-Event", "push")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

// serveUntilLimited counts the requests admitted before the first 429.
func serveUntilLimited(t *testing.T, router http.Handler, remote, path, body string, attempts int) (int, bool) {
	t.Helper()
	for admitted := range attempts {
		response := serveFrom(router, remote, path, body)
		if response.Code == http.StatusTooManyRequests {
			if response.Header().Get("Retry-After") == "" {
				t.Fatal("429 without Retry-After")
			}
			return admitted, true
		}
	}
	return attempts, false
}

func publicWebhookRouter(t *testing.T) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountFleetConfigRoutes(router, FleetConfigRoutesConfig{
		Tokens: &apitoken.Service{}, Sessions: struct{ OwnerEnrollmentSessions }{},
		Service: &fleetconfig.Service{}, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestGitWebhookIsRateLimited(t *testing.T) {
	t.Parallel()
	const path = "/api/v1/fleet-config/git-webhook"
	t.Run("one client address", func(t *testing.T) {
		router := publicWebhookRouter(t)
		admitted, limited := serveUntilLimited(t, router, "192.0.2.10:443", path, `{}`, 1000)
		if !limited || admitted < 30 {
			t.Fatalf("admitted=%d limited=%t", admitted, limited)
		}
		if got := serveFrom(router, "192.0.2.11:443", path, `{}`); got.Code != http.StatusUnauthorized {
			t.Fatalf("another address = %d, want its signature judged", got.Code)
		}
	})
	t.Run("behind a proxy", func(t *testing.T) {
		admitted, limited := serveUntilLimited(t, publicWebhookRouter(t), "10.0.0.2:443", path, `{}`, 1000)
		if !limited || admitted < 120 {
			t.Fatalf("admitted=%d limited=%t", admitted, limited)
		}
	})
}

func TestInteractiveClaimInitiationIsRateLimitedAboveAFleet(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, errors.New("synthetic")
	}})); err != nil {
		t.Fatal(err)
	}
	// A few hundred Macs behind one office address are all admitted.
	admitted, limited := serveUntilLimited(t, router, "192.0.2.20:443", "/agent/v1/enrollment/claims", agentInitiationBody(), 5000)
	if !limited || admitted < 500 {
		t.Fatalf("admitted=%d limited=%t", admitted, limited)
	}
}
