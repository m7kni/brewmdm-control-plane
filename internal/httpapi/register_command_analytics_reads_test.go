package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
)

const analyticsDeviceOne = "11111111-1111-4111-8111-111111111111"
const analyticsDeviceTwo = "22222222-2222-4222-8222-222222222222"

type commandAnalyticsReadSessionStub struct {
	capability authz.Capability
	err        error
}

func (stub *commandAnalyticsReadSessionStub) AuthorizeReportRequest(_ *http.Request, capability authz.Capability) (auth.Session, error) {
	stub.capability = capability
	return auth.Session{}, stub.err
}

type commandAnalyticsReadStub struct {
	exists     map[string]bool
	windows    map[string][]commandanalytics.Window
	fleet      []commandanalytics.FleetDevice
	userOrigin map[string]commandanalytics.UserOriginAvailability
}

func (stub *commandAnalyticsReadStub) DeviceExists(_ context.Context, deviceID string) (bool, error) {
	return stub.exists[deviceID], nil
}
func (stub *commandAnalyticsReadStub) Windows(_ context.Context, deviceID string) ([]commandanalytics.Window, error) {
	return stub.windows[deviceID], nil
}
func (stub *commandAnalyticsReadStub) UserOrigin(_ context.Context, deviceID string) (commandanalytics.UserOriginAvailability, error) {
	return stub.userOrigin[deviceID], nil
}
func (stub *commandAnalyticsReadStub) Fleet(_ context.Context, _ string, _ uint64) ([]commandanalytics.FleetDevice, error) {
	return stub.fleet, nil
}

func TestCommandAnalyticsDeviceReadRequiresCommandsReadAndScopesResponse(t *testing.T) {
	t.Parallel()
	sessions := &commandAnalyticsReadSessionStub{}
	reads := &commandAnalyticsReadStub{exists: map[string]bool{analyticsDeviceOne: true, analyticsDeviceTwo: true}, windows: map[string][]commandanalytics.Window{
		analyticsDeviceOne: {{StartedAt: time.Date(2026, 8, 14, 10, 0, 0, 0, time.UTC), EndedAt: time.Date(2026, 8, 14, 11, 0, 0, 0, time.UTC), Truncated: true, Counters: []commandanalytics.Counter{{Subcommand: "install", ArgumentShape: "single-package", InvocationCount: 3, LastRunAt: time.Date(2026, 8, 14, 10, 59, 0, 0, time.UTC)}}}},
		analyticsDeviceTwo: {{StartedAt: time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC), EndedAt: time.Date(2026, 8, 14, 13, 0, 0, 0, time.UTC), Counters: []commandanalytics.Counter{{Subcommand: "upgrade", ArgumentShape: "none", InvocationCount: 99, LastRunAt: time.Date(2026, 8, 14, 12, 59, 0, 0, time.UTC)}}}},
	}, userOrigin: map[string]commandanalytics.UserOriginAvailability{analyticsDeviceOne: {Status: commandanalytics.UserOriginNoCurrentWindow}}}
	router := commandAnalyticsReadTestRouter(t, sessions, reads)
	response := serveAnalyticsRead(router, "/api/v1/command-analytics/devices/"+analyticsDeviceOne)
	if response.Code != http.StatusOK || sessions.capability != authz.CommandsRead {
		t.Fatalf("status=%d capability=%q body=%s", response.Code, sessions.capability, response.Body.String())
	}
	if got := response.Body.String(); !strings.Contains(got, `"deviceId":"`+analyticsDeviceOne+`"`) || !strings.Contains(got, `"truncated":true`) || strings.Contains(got, analyticsDeviceTwo) || strings.Contains(got, `"upgrade"`) {
		t.Fatalf("device response was not scoped: %s", got)
	}

	sessions.err = auth.ErrSessionUnavailable
	refused := serveAnalyticsRead(router, "/api/v1/command-analytics/devices/"+analyticsDeviceOne)
	if refused.Code != http.StatusUnauthorized {
		t.Fatalf("missing commands.read status=%d body=%s", refused.Code, refused.Body.String())
	}
}

func TestCommandAnalyticsDeviceReadReturnsEmptyWindowsForExistingDevice(t *testing.T) {
	t.Parallel()
	router := commandAnalyticsReadTestRouter(t, &commandAnalyticsReadSessionStub{}, &commandAnalyticsReadStub{exists: map[string]bool{analyticsDeviceOne: true}, windows: map[string][]commandanalytics.Window{}, userOrigin: map[string]commandanalytics.UserOriginAvailability{analyticsDeviceOne: {Status: commandanalytics.UserOriginHandoffUnavailable}}})
	response := serveAnalyticsRead(router, "/api/v1/command-analytics/devices/"+analyticsDeviceOne)
	if response.Code != http.StatusOK || response.Body.String() != `{"deviceId":"`+analyticsDeviceOne+`","windows":[],"userOrigin":{"status":"handoff-unavailable","statusAcceptedAt":null,"windowAcceptedAt":null,"window":null}}`+"\n" {
		t.Fatalf("no-analytics response=%d %s", response.Code, response.Body.String())
	}
}

func TestCommandAnalyticsFleetReadDisclosesTruncation(t *testing.T) {
	t.Parallel()
	router := commandAnalyticsReadTestRouter(t, &commandAnalyticsReadSessionStub{}, &commandAnalyticsReadStub{fleet: []commandanalytics.FleetDevice{{DeviceID: analyticsDeviceOne, Truncated: true, Counters: []commandanalytics.Counter{{Subcommand: "install", ArgumentShape: "single-package", InvocationCount: 2, LastRunAt: time.Date(2026, 8, 14, 10, 0, 0, 0, time.UTC)}}}}})
	response := serveAnalyticsRead(router, "/api/v1/command-analytics/fleet?deviceId="+analyticsDeviceOne)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"truncated":true`) || !strings.Contains(response.Body.String(), `"argumentShape":"single-package"`) {
		t.Fatalf("fleet response=%d %s", response.Code, response.Body.String())
	}
}

func commandAnalyticsReadTestRouter(t *testing.T, sessions AuditExportSessions, reads CommandAnalyticsReads) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := registerCommandAnalyticsReadRoutes(router, &CommandAnalyticsReadRoutesConfig{Sessions: sessions, Reads: reads, FleetLimit: 1}); err != nil {
		t.Fatal(err)
	}
	return router
}

func serveAnalyticsRead(router chi.Router, target string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}
