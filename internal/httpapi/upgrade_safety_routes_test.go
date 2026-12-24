package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/upgradesafety"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

const upgradeSafetyRouteDeviceID = "11111111-1111-4111-8111-111111111111"

func TestUpgradeSafetyStatusRouteAuthenticatesThenPassesBoundedBodyToReporter(t *testing.T) {
	t.Parallel()
	reporter := &upgradeSafetyRouteReporter{result: upgradesafety.ReportResult{Receipt: validUpgradeSafetyRouteReceipt(t)}}
	router := newUpgradeSafetyRoute(t, upgradeSafetyRouteAuthority{deviceID: upgradeSafetyRouteDeviceID}, reporter)
	request := upgradeSafetyRouteRequest(`{"status":"fixture"}`)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if reporter.deviceID != upgradeSafetyRouteDeviceID || string(reporter.raw) != `{"status":"fixture"}` {
		t.Fatalf("reporter input device=%q raw=%q", reporter.deviceID, reporter.raw)
	}
	var body struct {
		Status  string             `json:"status"`
		Receipt protocol.ReceiptV1 `json:"receipt"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Status != "committed" || !protocol.ValidReceiptV1(body.Receipt) {
		t.Fatalf("response=%s error=%v", response.Body.String(), err)
	}
}

func TestUpgradeSafetyStatusRouteRejectsMalformedHeadersAndExpiredReplay(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*http.Request)
		err    error
		want   int
	}{
		{name: "missing content type", want: http.StatusBadRequest},
		{name: "idempotency key", mutate: func(r *http.Request) { r.Header.Set("Idempotency-Key", "unexpected") }, want: http.StatusBadRequest},
		{name: "expired replay", err: upgradesafety.ErrExpired, want: http.StatusGone},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reporter := &upgradeSafetyRouteReporter{err: test.err}
			router := newUpgradeSafetyRoute(t, upgradeSafetyRouteAuthority{deviceID: upgradeSafetyRouteDeviceID}, reporter)
			request := upgradeSafetyRouteRequest(`{}`)
			if test.name == "missing content type" {
				request.Header.Del("Content-Type")
			}
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func TestUpgradeSafetyStatusRouteDoesNotReadBodyBeforeAuthentication(t *testing.T) {
	t.Parallel()
	reporter := &upgradeSafetyRouteReporter{}
	router := newUpgradeSafetyRoute(t, upgradeSafetyRouteAuthority{err: ErrAgentSessionUnauthorized}, reporter)
	body := &upgradeSafetyReadTrap{}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/upgrade-safety/status", body)
	token := bytes.Repeat([]byte{0x5a}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || body.read || reporter.deviceID != "" {
		t.Fatalf("status=%d body-read=%t reporter=%q", response.Code, body.read, reporter.deviceID)
	}
}

func TestUpgradeSafetyStatusRouteRejectsOversizedBodyBeforeReporter(t *testing.T) {
	t.Parallel()
	reporter := &upgradeSafetyRouteReporter{}
	router := newUpgradeSafetyRoute(t, upgradeSafetyRouteAuthority{deviceID: upgradeSafetyRouteDeviceID}, reporter)
	raw := bytes.Repeat([]byte{'x'}, int(protocol.StatusIngressBytes)+1)
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/upgrade-safety/status", bytes.NewReader(raw))
	token := bytes.Repeat([]byte{0x5a}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || reporter.deviceID != "" {
		t.Fatalf("status=%d reporter=%q", response.Code, reporter.deviceID)
	}
}

func newUpgradeSafetyRoute(t *testing.T, authority AgentSessionAuthorizer, reporter UpgradeSafetyStatusReporter) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountUpgradeSafetyRoutes(router, UpgradeSafetyRoutesConfig{Authority: authority, Reporter: reporter}); err != nil {
		t.Fatal(err)
	}
	return router
}

func upgradeSafetyRouteRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/upgrade-safety/status", bytes.NewBufferString(body))
	token := bytes.Repeat([]byte{0x5a}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	return request
}

type upgradeSafetyRouteAuthority struct {
	deviceID string
	err      error
}

func (value upgradeSafetyRouteAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return value.deviceID, value.err
}

type upgradeSafetyRouteReporter struct {
	deviceID string
	raw      []byte
	result   upgradesafety.ReportResult
	err      error
}

type upgradeSafetyReadTrap struct{ read bool }

func (value *upgradeSafetyReadTrap) Read([]byte) (int, error) {
	value.read = true
	return 0, io.EOF
}

func (value *upgradeSafetyRouteReporter) Report(_ context.Context, deviceID string, raw []byte) (upgradesafety.ReportResult, error) {
	value.deviceID = deviceID
	value.raw = append([]byte(nil), raw...)
	if value.err != nil {
		return upgradesafety.ReportResult{}, value.err
	}
	return value.result, nil
}

func validUpgradeSafetyRouteReceipt(t *testing.T) protocol.ReceiptV1 {
	t.Helper()
	digest := sha256.Sum256([]byte("upgrade-safety-status"))
	receipt := protocol.ReceiptV1{
		SchemaID: protocol.ReceiptSchemaIDV1, ProtocolVersion: protocol.ProtocolVersion,
		DeferralID: "22222222-2222-4222-8222-222222222222", Sequence: 3,
		StatusDigest: base64.RawURLEncoding.EncodeToString(digest[:]), AcceptedState: protocol.StateV1Ready,
		AcceptedAt: 1_700_000_000,
	}
	_, calculated, err := protocol.ReceiptDigestV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptDigest = calculated
	if !protocol.ValidReceiptV1(receipt) {
		t.Fatalf("invalid receipt %#v", receipt)
	}
	return receipt
}

// TestUpgradeSafetyStatusRouteMountedInProductionRouter pins the status route
// into the production router (#1088): NewRouter mounts it, behind device-session
// authentication, exactly when the composition supplies UpgradeSafety, and the
// OpenAPI document then advertises it. A router composed without the route still
// answers 404 and does not advertise it. Effective-policy selection (#1087)
// decides which endpoints receive an upgradeSafety member; this route only
// ingests status, bound to an ordinary offer by the service.
func TestUpgradeSafetyStatusRouteMountedInProductionRouter(t *testing.T) {
	t.Parallel()
	agent, rotation, _, _ := waveOneRouteConfigs()
	ready := waveOneReadinessFunc(func(context.Context) error { return nil })
	serve := func(t *testing.T, config RouterConfig, request *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		router, err := NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	advertised := func(t *testing.T, config RouterConfig) bool {
		t.Helper()
		response := serve(t, config, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("openapi status=%d", response.Code)
		}
		return bytes.Contains(response.Body.Bytes(), []byte("/agent/v1/upgrade-safety/status"))
	}
	t.Run("mounted", func(t *testing.T) {
		reporter := &upgradeSafetyRouteReporter{result: upgradesafety.ReportResult{Receipt: validUpgradeSafetyRouteReceipt(t)}}
		config := RouterConfig{ReleaseVersion: "upgrade-safety-test", Ready: ready, Agent: &agent, AgentRotation: &rotation,
			UpgradeSafety: &UpgradeSafetyRoutesConfig{Authority: upgradeSafetyRouteAuthority{deviceID: upgradeSafetyRouteDeviceID}, Reporter: reporter}}
		response := serve(t, config, upgradeSafetyRouteRequest(`{"status":"fixture"}`))
		if response.Code != http.StatusOK || reporter.deviceID != upgradeSafetyRouteDeviceID {
			t.Fatalf("production router POST /agent/v1/upgrade-safety/status: status=%d reporter=%q body=%q", response.Code, reporter.deviceID, response.Body.String())
		}
		if !advertised(t, config) {
			t.Fatal("production OpenAPI does not advertise the mounted upgrade-safety status route")
		}
	})
	t.Run("mounted refuses an unauthenticated session before the reporter", func(t *testing.T) {
		reporter := &upgradeSafetyRouteReporter{}
		config := RouterConfig{ReleaseVersion: "upgrade-safety-test", Ready: ready,
			UpgradeSafety: &UpgradeSafetyRoutesConfig{Authority: upgradeSafetyRouteAuthority{err: ErrAgentSessionUnauthorized}, Reporter: reporter}}
		response := serve(t, config, upgradeSafetyRouteRequest(`{"status":"fixture"}`))
		if response.Code != http.StatusUnauthorized || reporter.deviceID != "" {
			t.Fatalf("unauthenticated report: status=%d reporter=%q", response.Code, reporter.deviceID)
		}
	})
	for _, test := range []struct {
		name   string
		config RouterConfig
	}{
		{name: "not composed, minimal", config: RouterConfig{ReleaseVersion: "upgrade-safety-test", Ready: ready}},
		{name: "not composed, agent-enabled", config: RouterConfig{ReleaseVersion: "upgrade-safety-test", Ready: ready, Agent: &agent, AgentRotation: &rotation}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if response := serve(t, test.config, upgradeSafetyRouteRequest(`{"status":"fixture"}`)); response.Code != http.StatusNotFound {
				t.Fatalf("router without UpgradeSafety exposed POST /agent/v1/upgrade-safety/status: status=%d body=%q", response.Code, response.Body.String())
			}
			if advertised(t, test.config) {
				t.Fatal("OpenAPI advertises the upgrade-safety status route without its composition")
			}
		})
	}
}
