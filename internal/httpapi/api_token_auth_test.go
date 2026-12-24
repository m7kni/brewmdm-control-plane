package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestFleetConfigAgentHandlerDoesNotSeeProxyCookie(t *testing.T) {
	// Start at the handoff after token admission, with an inert agent actor.
	actor := apitoken.Actor{
		UseID: uuid.New(), TokenID: uuid.NewString(), Scope: apitoken.AgentOperations, MintedByUserID: uuid.NewString(),
	}
	settings := runtimesettings.Static{runtimesettings.IgnoredProxyCookies.Key(): []string{"proxy_fixture"}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/fleet-config/export", nil)
	request.Header.Set("Cookie", "proxy_fixture=fixture")

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if headerPresent(r, "Cookie") {
			t.Error("fleet-config handler saw a Cookie header")
		}
		if session, ok := auth.AdmittedAgent(r.Context()); !ok || session.AgentGrant == nil || session.AgentGrant.Capability != authz.FleetConfigExport {
			t.Error("fleet-config handler did not receive its admitted agent grant")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handoff := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveAuthorizedAPIToken(w, r, actor, apitoken.FleetConfigExport, next)
	})
	response := httptest.NewRecorder()
	withRuntimeSettingsSource(settings)(handoff).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want the fleet-config handler's 204", response.Code)
	}
}

func TestTrustedBearerSourceAcceptsOnlyAGloballyRoutableDirectPeer(t *testing.T) {
	for remote, want := range map[string]bool{
		"203.0.113.20:443":          true,
		"[2001:db8::1]:443":         true,
		"[::ffff:203.0.113.20]:443": true,
		"10.0.0.5:443":              false,
		"172.18.0.2:443":            false,
		"192.168.1.1:443":           false,
		"127.0.0.1:443":             false,
		"[::1]:443":                 false,
		"[fd00::1]:443":             false,
		"[fe80::1]:443":             false,
		"100.64.0.1:443":            false,
		"100.127.255.254:443":       false,
		"proxy.internal:443":        false,
		"":                          false,
	} {
		if _, got := trustedBearerSource(remote); got != want {
			t.Errorf("trustedBearerSource(%q)=%v, want %v", remote, got, want)
		}
	}
}

func TestBearerJunkIsChargedToTheDirectPeerAndIgnoresForwardingHeaders(t *testing.T) {
	// A window of five gives each source one unit. Malformed presentations are
	// refused before any database use, so this pool is never dialled.
	service, err := apitoken.NewServiceWithLimits(&pgxpool.Pool{}, apitoken.DefaultRateLimit, apitoken.RateLimit{Requests: 5, Window: apitoken.DefaultRateLimit.Window})
	if err != nil {
		t.Fatal(err)
	}
	handler := requireAPIToken(service, apitoken.FleetConfigExport, true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("junk reached the protected handler")
	}))
	present := func(remote, forwarded string) int {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/fleet-config/export", nil)
		request.RemoteAddr = remote
		request.Header.Set("Authorization", "Bearer junk")
		if forwarded != "" {
			request.Header.Set("X-Forwarded-For", forwarded)
			request.Header.Set("Forwarded", "for="+forwarded)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	if got := present("203.0.113.20:1000", ""); got != http.StatusUnauthorized {
		t.Fatalf("first junk from peer=%d", got)
	}
	if got := present("203.0.113.20:1001", "192.0.2.20"); got != http.StatusTooManyRequests {
		t.Fatalf("a forwarding header escaped the peer bucket: %d", got)
	}
	if got := present("198.51.100.20:1000", ""); got != http.StatusUnauthorized {
		t.Fatalf("another peer shared the bucket: %d", got)
	}
}

// The apply route admits its bearer twice (preflight, then apply); both must
// carry the direct peer so a refused guess is attributed to its source.
func TestFleetConfigApplyBearerJunkIsChargedToTheDirectPeer(t *testing.T) {
	tokens, err := apitoken.NewServiceWithLimits(&pgxpool.Pool{}, apitoken.DefaultRateLimit, apitoken.RateLimit{Requests: 5, Window: apitoken.DefaultRateLimit.Window})
	if err != nil {
		t.Fatal(err)
	}
	apply, err := fleetconfig.NewApplyService(&pgxpool.Pool{}, fleetconfig.Limits{MaximumTargets: 100}, tokens, &groups.Service{}, &brewfile.Service{}, &policy.Service{}, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	handler := fleetConfigApplyHandler(apply)
	present := func(remote, forwarded string) int {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/fleet-config/apply", strings.NewReader("{}"))
		request.RemoteAddr = remote
		request.Header.Set("Authorization", "Bearer junk")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", "0123456789abcdef0123456789abcdef")
		if forwarded != "" {
			request.Header.Set("X-Forwarded-For", forwarded)
			request.Header.Set("Forwarded", "for="+forwarded)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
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
