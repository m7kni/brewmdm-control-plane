package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	browserauth "github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type mdmDeviceRouteSessions struct{}

func (mdmDeviceRouteSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: authz.GeneralSession}, nil
}

type mdmDeviceRouteService struct {
	deviceCalls, uncorrelatedCalls int
}

const mdmDeviceFixtureUpdateEnv = "UPDATE_MDM_DEVICE_READ_FIXTURES"

type mdmDeviceFixtureService struct {
	result deviceread.Device
	err    error
}

func (service mdmDeviceFixtureService) Device(context.Context, auth.Session, string) (deviceread.Device, error) {
	return service.result, service.err
}

func (mdmDeviceFixtureService) Uncorrelated(context.Context, auth.Session) ([]deviceread.UncorrelatedEnrolment, error) {
	return []deviceread.UncorrelatedEnrolment{}, nil
}

func (service *mdmDeviceRouteService) Device(_ context.Context, _ auth.Session, deviceID string) (deviceread.Device, error) {
	service.deviceCalls++
	return deviceread.Device{DeviceID: deviceID, MDM: deviceread.MDMSource{Status: "observed", Correlation: &deviceread.Correlation{
		Status: "high", Confidence: "high", Evidence: deviceread.CorrelationEvidence{Basis: "complete-current-tuple", Tuple: "complete"}, EvaluatedAt: time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC),
	}}}, nil
}

func (service *mdmDeviceRouteService) Uncorrelated(context.Context, auth.Session) ([]deviceread.UncorrelatedEnrolment, error) {
	service.uncorrelatedCalls++
	return []deviceread.UncorrelatedEnrolment{}, nil
}

func TestMDMDeviceRoutesReadAuthenticatedBoundedViews(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	service := &mdmDeviceRouteService{}
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	deviceID := uuid.NewString()
	request := mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/mdm")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || service.deviceCalls != 1 || service.uncorrelatedCalls != 0 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("device route = status %d calls %d/%d headers %#v", response.Code, service.deviceCalls, service.uncorrelatedCalls, response.Header())
	}
	if !bytes.Contains(response.Body.Bytes(), []byte(`"evidence":{"basis":"complete-current-tuple","tuple":"complete"}`)) {
		t.Fatalf("response omitted safe evidence summary: %s", response.Body.String())
	}

	request = mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/uncorrelated-enrolments")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || service.uncorrelatedCalls != 1 || response.Body.String() != `{"enrolments":[]}` {
		t.Fatalf("uncorrelated route = status %d calls %d body %q", response.Code, service.uncorrelatedCalls, response.Body.String())
	}
}

func TestMDMDeviceRoutesRejectQueryBeforeBrowserAuthentication(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	service := &mdmDeviceRouteService{}
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/mdm/uncorrelated-enrolments?status=conflict", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || service.uncorrelatedCalls != 0 {
		t.Fatalf("query route = status %d calls %d", response.Code, service.uncorrelatedCalls)
	}
}

// TestMDMDeviceReadResponseFixtures captures the strict console fixtures from
// the mounted handler. Set UPDATE_MDM_DEVICE_READ_FIXTURES=1 to regenerate them.
func TestMDMDeviceReadResponseFixtures(t *testing.T) {
	t.Parallel()
	deviceID := "11111111-1111-4111-8111-111111111111"
	reasons := []string{"not-enabled", "unsupported-target", "checked-out", "manifest-unavailable"}
	cases := []struct {
		name    string
		service mdmDeviceFixtureService
		status  int
	}{
		{name: "all-states-200.json", service: mdmDeviceFixtureService{result: declarativeFixtureDevice(deviceID, nil)}, status: http.StatusOK},
		{name: "unavailable-503.json", service: mdmDeviceFixtureService{err: deviceread.ErrUnavailable}, status: http.StatusServiceUnavailable},
	}
	for _, reason := range reasons {
		reason := reason
		cases = append(cases, struct {
			name    string
			service mdmDeviceFixtureService
			status  int
		}{name: "refusal-" + reason + ".json", service: mdmDeviceFixtureService{result: declarativeFixtureDevice(deviceID, &reason)}, status: http.StatusOK})
	}
	for _, fixture := range cases {
		fixture := fixture
		t.Run(fixture.name, func(t *testing.T) {
			router := chi.NewRouter()
			if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: fixture.service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20}); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			response.Header().Set(requestIDHeader, "mdm-device-fixture-request")
			router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/mdm"))
			if response.Code != fixture.status {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body, fixture.status)
			}
			path := filepath.Join("testdata", "device-mdm-read", fixture.name)
			if os.Getenv(mdmDeviceFixtureUpdateEnv) == "1" {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, response.Body.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path) // #nosec G304 -- fixture name is from a closed table.
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(response.Body.Bytes(), want) {
				t.Fatalf("fixture %s drifted; regenerate with %s=1", fixture.name, mdmDeviceFixtureUpdateEnv)
			}
		})
	}
}

func declarativeFixtureDevice(deviceID string, refusal *string) deviceread.Device {
	at := time.Date(2026, 9, 21, 9, 0, 0, 0, time.UTC)
	trueValue, falseValue, token, valid := true, false, "declarations-token", "valid"
	channel := func(id, kind string) deviceread.MDMDeclarativeChannel {
		return deviceread.MDMDeclarativeChannel{AgentPackages: []appinstall.AgentPackageStatus{}, EnrolmentID: id, Channel: kind, Enabled: true, EnabledAt: &at, EnabledBy: &token, SupervisionKnown: true, Supervised: &trueValue, PreSyncRefusal: deviceread.MDMPreSyncRefusal{Refused: refusal != nil, Reason: refusal}, Capabilities: "advertised", AssignedCount: 6, LastReportAt: &at, LastFullReportAt: &at, Drift: "drifting", Declarations: []deviceread.MDMDeclarationState{
			{Identifier: "matched", Class: "configuration", State: "matched", Active: &trueValue, Valid: &valid},
			{Identifier: "pending", Class: "asset", State: "pending", Active: nil, Valid: nil},
			{Identifier: "stale", Class: "management", State: "stale-token", Active: &trueValue, Valid: &valid, ReasonCodes: []string{"server-token-mismatch"}},
			{Identifier: "invalid", Class: "activation", State: "invalid", Active: &falseValue, Valid: fixtureStringPointer("invalid"), ReasonCodes: []string{"invalid-payload"}},
			{Identifier: "inactive", Class: "activation", State: "inactive", Active: &falseValue, Valid: &valid},
			{Identifier: "unexpected", Class: "configuration", State: "unexpected", Active: &trueValue, Valid: &valid, ReasonCodes: []string{"not-assigned"}},
		}, StatusFacts: []deviceread.MDMDeclarativeFact{{Path: "management.declarations", Value: []byte(`{"active":true}`), Source: "status", ObservedAt: at}}, InventoryFacts: []deviceread.MDMDeclarativeFact{{Path: "Declarations/Token", Value: []byte(`"declarations-token"`), Source: "inventory", ObservedAt: at}}, DeviceFacts: statusfacts.Unreported()}
	}
	device := channel("22222222-2222-4222-8222-222222222222", "device")
	// Constructed from https://raw.githubusercontent.com/apple/device-management/09f249a06e7e3289930bf6d05f38fb562f748ebf/declarative/status/app.managed.list.yaml
	// and sibling scalar/account/package YAML. Not device-recorded evidence.
	// Software-update witnesses are constructed from pinned Apple schema, not recorded.
	facts, err := statusfacts.Apply(statusfacts.Unreported(), []statusfacts.ItemValue{
		{Name: "softwareupdate.device-id", Value: json.RawMessage(`"ConstructedModel"`)},
		{Name: "softwareupdate.install-state", Value: json.RawMessage(`"prepared"`)},
		{Name: "softwareupdate.install-reason", Value: json.RawMessage(`{"reason":["declaration"],"declaration-id":"constructed-update"}`)},
		{Name: "softwareupdate.pending-version", Value: json.RawMessage(`{"os-version":"26.1","build-version":"25B","target-local-date-time":"2026-11-01T18:30:00"}`)},
		{Name: "softwareupdate.failure-reason"},
		{Name: "device.operating-system.version", Value: json.RawMessage(`"27.0"`)},
		{Name: "device.power.battery-health", Value: json.RawMessage(`"normal"`)},
		{Name: "diskmanagement.filevault.enabled", Value: json.RawMessage(`true`)},
		{Name: "security.lockdown-mode", Value: json.RawMessage(`false`)},
		{Name: "mdm.enrollment-type", Value: json.RawMessage(`"supervised"`)},
		{Name: "mdm.is-awaiting-configuration", Value: json.RawMessage(`true`)},
		{Name: "account.list.caldav", Value: json.RawMessage(`[{"identifier":"calendar-account","visible-name":"Managed calendar","username":"fixture-user","hostname":"calendar.example.test","port":443,"are-calendars-enabled":true}]`)},
		{Name: "app.managed.list", Value: json.RawMessage(`[{"identifier":"com.example.editor","name":"Managed editor","version":"1","state":"managed","update-state":"available"}]`)},
		{Name: "package.list", Value: json.RawMessage(`[{"identifier":"com.example.toolkit","name":"Declarative toolkit","version":"1","state":"installed"}]`)},
		{Name: "security.certificate.list", Value: json.RawMessage(`[]`)},
	}, true, uuid.MustParse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), at, declarative.StatusItemsForTarget(schema.Target{OS: "macOS", Platform: "macos"}))
	if err != nil {
		panic(err)
	}
	device.DeviceFacts = facts
	device.Receipts = []deviceread.MDMDeclarativeReceipt{{CommandUUID: "33333333-3333-4333-8333-333333333333", QueueID: "44444444-4444-4444-8444-444444444444", RequestedAt: at, QueueStage: "queued"}, {CommandUUID: "55555555-5555-4555-8555-555555555555", QueueID: "66666666-6666-4666-8666-666666666666", RequestedAt: at, QueueStage: "in_flight"}, {CommandUUID: "77777777-7777-4777-8777-777777777777", QueueID: "88888888-8888-4888-8888-888888888888", RequestedAt: at, QueueStage: "acknowledged", ResultStage: fixtureStringPointer("Acknowledged"), ReceivedAt: &at}, {CommandUUID: "99999999-9999-4999-8999-999999999999", QueueID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RequestedAt: at, QueueStage: "failed", FailureStage: fixtureStringPointer("routing")}, {CommandUUID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", QueueID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", RequestedAt: at, QueueStage: "parked", FailureStage: fixtureStringPointer("certificate")}}
	user := channel("dddddddd-dddd-4ddd-8ddd-dddddddddddd", "user")
	user.Drift, user.Receipts = "unreported", []deviceread.MDMDeclarativeReceipt{}
	return deviceread.Device{DeviceID: deviceID, MDM: deviceread.MDMSource{
		Status:       "observed",
		SupportFlags: []deviceread.EnrolmentSupportFlag{},
		Profiles:     deviceread.MDMProfiles{Status: "observed", Items: []deviceread.MDMProfile{}},
		Declarative:  deviceread.MDMDeclarative{Status: "observed", Channels: []deviceread.MDMDeclarativeChannel{device, user}},
		FileVault:    &filevault.Verdict{State: "not_targeted", Recoverable: false},
	}}
}

func fixtureStringPointer(value string) *string { return &value }

func mdmDeviceRouteRequest(method, target string) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	return request
}
