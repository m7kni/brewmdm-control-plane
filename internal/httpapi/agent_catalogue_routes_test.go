package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestAgentCatalogueSelfInstallDerivesAuthorityOnlyFromBearerSession(t *testing.T) {
	t.Parallel()
	authority := &agentCatalogueAuthorityFake{}
	service := &agentCatalogueServiceFake{}
	router := chi.NewRouter()
	if err := MountAgentCatalogueRoutes(router, AgentCatalogueRoutesConfig{Authority: authority, Service: service, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"schemaVersion":1,"package":{"kind":"formula","identity":"homebrew/core/ripgrep"},"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}}`)
	request, token := agentCatalogueRequest(http.MethodPost, "/agent/v1/catalogue/self-installs", body)
	request.Header.Set("Idempotency-Key", "1234567890abcdef")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if authority.calls != 1 || service.selfInstallCalls != 1 {
		t.Fatalf("authority calls=%d service calls=%d", authority.calls, service.selfInstallCalls)
	}
	if !bytes.Equal(authority.digest, service.digest) || !bytes.Equal(service.digest, token) {
		t.Fatal("service did not receive only the bearer-derived session digest")
	}
	if service.selfInstall.Package != (catalogue.AgentPackage{Kind: "formula", Identity: "homebrew/core/ripgrep"}) || service.selfInstall.LocalUser != (catalogue.AgentLocalUser{UID: 501, AuditSessionID: 7}) {
		t.Fatalf("self-install input=%#v", service.selfInstall)
	}
}

func TestAgentCatalogueRoutesRejectCallerSuppliedAuthority(t *testing.T) {
	t.Parallel()
	service := &agentCatalogueServiceFake{}
	router := chi.NewRouter()
	if err := MountAgentCatalogueRoutes(router, AgentCatalogueRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"schemaVersion":1,"deviceId":"11111111-1111-4111-8111-111111111111","package":{"kind":"formula","identity":"homebrew/core/ripgrep"},"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}}`)
	request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/catalogue/self-installs", body)
	request.Header.Set("Idempotency-Key", "1234567890abcdef")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest || service.selfInstallCalls != 0 {
		t.Fatalf("status=%d service calls=%d body=%s", response.Code, service.selfInstallCalls, response.Body.String())
	}
}

func TestAgentCatalogueQueryReturnsOnlyTheRequestedLocalAuditSessionProjection(t *testing.T) {
	t.Parallel()
	deviceID := "11111111-1111-4111-8111-111111111111"
	uid := uint64(501)
	auditSessionID := int64(7)
	now := time.Unix(10, 0).UTC()
	service := &agentCatalogueServiceFake{catalogueResult: catalogue.AgentCatalogue{
		Entries: []catalogue.Entry{{Presentation: &catalogue.Presentation{Description: "Search text", Category: "Tools", IconPNG: []byte("icon")}, Kind: "formula", Identity: "homebrew/core/ripgrep", DisplayName: "ripgrep", SelfInstallable: true}},
		Requests: []catalogue.Request{{
			ID: "33333333-3333-4333-8333-333333333333", Kind: "cask", Identity: "homebrew/cask/firefox", Justification: "needed",
			Creator: catalogue.Creator{Kind: "device-self-service", DeviceID: &deviceID, LocalUID: &uid, AuditSessionID: &auditSessionID},
			State:   catalogue.RequestPending, CreatedAt: now, StateChangedAt: now,
		}},
	}}
	router := chi.NewRouter()
	if err := MountAgentCatalogueRoutes(router, AgentCatalogueRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/catalogue/query", []byte(`{"schemaVersion":1,"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}}`))
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK || service.catalogueCalls != 1 || service.localUser != (catalogue.AgentLocalUser{UID: 501, AuditSessionID: 7}) {
		t.Fatalf("status=%d calls=%d localUser=%#v body=%s", response.Code, service.catalogueCalls, service.localUser, response.Body.String())
	}
	var payload struct {
		SchemaVersion uint64 `json:"schemaVersion"`
		Entries       []struct {
			Identity string `json:"identity"`
		} `json:"entries"`
		Requests []struct {
			RequestID string `json:"requestId"`
		} `json:"requests"`
		Limits map[string]uint64 `json:"limits"`
	}
	if json.Unmarshal(response.Body.Bytes(), &payload) != nil || payload.SchemaVersion != 1 || len(payload.Entries) != 1 || payload.Entries[0].Identity != "homebrew/core/ripgrep" || len(payload.Requests) != 1 || payload.Requests[0].RequestID != "33333333-3333-4333-8333-333333333333" || payload.Limits["justificationUtf8BytesMaximum"] == 0 {
		t.Fatalf("query response=%s", response.Body.String())
	}
	var exact struct {
		Entries  []map[string]any `json:"entries"`
		Requests []map[string]any `json:"requests"`
	}
	if json.Unmarshal(response.Body.Bytes(), &exact) != nil || len(exact.Entries) != 1 || len(exact.Requests) != 1 {
		t.Fatalf("exact query response=%s", response.Body.String())
	}
	assertAgentCatalogueJSONKeys(t, exact.Entries[0], "identity", "kind", "displayName", "description", "homepage", "availableVersion", "required", "selfInstallable", "selfInstallUnavailableReason")
	assertAgentCatalogueJSONKeys(t, exact.Requests[0], "requestId", "kind", "identity", "creator", "justification", "state", "createdAt", "stateChangedAt", "stateChangedByUserId", "rejectionReason", "proposedPolicyRevisionId")
	creator, ok := exact.Requests[0]["creator"].(map[string]any)
	if !ok {
		t.Fatalf("creator=%#v", exact.Requests[0]["creator"])
	}
	assertAgentCatalogueJSONKeys(t, creator, "kind", "deviceId", "localUser")
	localUser, ok := creator["localUser"].(map[string]any)
	if !ok {
		t.Fatalf("localUser=%#v", creator["localUser"])
	}
	assertAgentCatalogueJSONKeys(t, localUser, "kind", "uid", "auditSessionId")
	if exact.Entries[0]["description"] != "Search text" {
		t.Fatalf("description: %v", exact.Entries[0])
	}
	request, _ = agentCatalogueRequest(http.MethodPost, "/agent/v1/catalogue/query", []byte(`{"schemaVersion":1,"includePresentation":true,"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}}`))
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &exact) != nil || len(exact.Entries) != 1 {
		t.Fatalf("query with presentation: %s", response.Body)
	}
	presentation, ok := exact.Entries[0]["presentation"].(map[string]any)
	if !ok || presentation["category"] != "Tools" || presentation["description"] != "Search text" || presentation["iconPNG"] != "aWNvbg==" {
		t.Fatalf("presentation: %#v", presentation)
	}
}

func TestAgentCatalogueQueryRecordsOnlyTheClosedUnavailableStage(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	service := &agentCatalogueServiceFake{catalogueErr: catalogue.AgentUnavailable(catalogue.AgentFailurePolicyLoad)}
	router := chi.NewRouter()
	router.Use(RequestLoggingMiddleware(slog.New(slog.NewJSONHandler(&output, nil))))
	if err := MountAgentCatalogueRoutes(router, AgentCatalogueRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/catalogue/query", []byte(`{"schemaVersion":1,"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}}`))
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	event := decodeRequestLog(t, output.Bytes())
	if got := event["brewmdm.failure.reason"]; got != string(catalogue.AgentFailurePolicyLoad) {
		t.Fatalf("brewmdm.failure.reason = %#v, want %q; event=%v", got, catalogue.AgentFailurePolicyLoad, event)
	}
}

func TestAgentCatalogueRequestCarriesOnlyDaemonLocalUserAndPackageFacts(t *testing.T) {
	t.Parallel()
	deviceID := "11111111-1111-4111-8111-111111111111"
	uid := uint64(501)
	auditSessionID := int64(7)
	now := time.Unix(10, 0).UTC()
	service := &agentCatalogueServiceFake{requestResult: catalogue.Request{
		ID: "33333333-3333-4333-8333-333333333333", Kind: "cask", Identity: "homebrew/cask/firefox", Justification: "needed for testing",
		Creator: catalogue.Creator{Kind: "device-self-service", DeviceID: &deviceID, LocalUID: &uid, AuditSessionID: &auditSessionID},
		State:   catalogue.RequestPending, CreatedAt: now, StateChangedAt: now,
	}}
	router := chi.NewRouter()
	if err := MountAgentCatalogueRoutes(router, AgentCatalogueRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/catalogue/requests", []byte(`{"schemaVersion":1,"package":{"kind":"cask","identity":"homebrew/cask/firefox"},"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7},"justification":"needed for testing"}`))
	request.Header.Set("Idempotency-Key", "1234567890abcdef")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusCreated || service.requestCalls != 1 || service.requestInput.Package != (catalogue.AgentPackage{Kind: "cask", Identity: "homebrew/cask/firefox"}) || service.requestInput.LocalUser != (catalogue.AgentLocalUser{UID: 501, AuditSessionID: 7}) || service.requestInput.Justification != "needed for testing" {
		t.Fatalf("status=%d calls=%d input=%#v body=%s", response.Code, service.requestCalls, service.requestInput, response.Body.String())
	}
	var exact struct {
		SchemaVersion uint64         `json:"schemaVersion"`
		Request       map[string]any `json:"request"`
	}
	if json.Unmarshal(response.Body.Bytes(), &exact) != nil || exact.SchemaVersion != 1 {
		t.Fatalf("request response=%s", response.Body.String())
	}
	assertAgentCatalogueJSONKeys(t, exact.Request, "requestId", "kind", "identity", "creator", "justification", "state", "createdAt", "stateChangedAt", "stateChangedByUserId", "rejectionReason", "proposedPolicyRevisionId")
}

func TestAgentCatalogueRoutesRejectMissingBearerBeforeService(t *testing.T) {
	t.Parallel()
	service := &agentCatalogueServiceFake{}
	router := chi.NewRouter()
	if err := MountAgentCatalogueRoutes(router, AgentCatalogueRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/catalogue/query", bytes.NewReader([]byte(`{"schemaVersion":1,"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}}`)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized || service.catalogueCalls != 0 {
		t.Fatalf("status=%d service calls=%d body=%s", response.Code, service.catalogueCalls, response.Body.String())
	}
}

func TestAgentCatalogueRouteKeepsSessionAuthorityFailuresDistinct(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name       string
		serviceErr error
		status     int
		code       string
	}{
		{name: "invalid or revoked session", serviceErr: catalogue.ErrDeviceUnauthorized, status: http.StatusUnauthorized, code: "unauthorized"},
		{name: "retriable session transaction", serviceErr: catalogue.ErrDeviceRetriable, status: http.StatusServiceUnavailable, code: "unavailable"},
		{name: "raw PostgreSQL error", serviceErr: fmt.Errorf("commit transaction: %w", &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}), status: http.StatusServiceUnavailable, code: "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &agentCatalogueServiceFake{catalogueErr: test.serviceErr}
			router := chi.NewRouter()
			if err := MountAgentCatalogueRoutes(router, AgentCatalogueRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service, IngressBytes: 4096}); err != nil {
				t.Fatal(err)
			}
			request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/catalogue/query", []byte(`{"schemaVersion":1,"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}}`))
			response := httptest.NewRecorder()

			router.ServeHTTP(response, request)

			assertPublicFailure(t, response, test.status, test.code)
			if bytes.Contains(response.Body.Bytes(), []byte(test.serviceErr.Error())) {
				t.Fatalf("response leaked internal error: %s", response.Body.String())
			}
		})
	}
}

type agentCatalogueAuthorityFake struct {
	calls  int
	digest endpoint.SessionTokenDigest
	err    error
}

func (fake *agentCatalogueAuthorityFake) Authorize(_ context.Context, digest endpoint.SessionTokenDigest) (string, error) {
	fake.calls++
	fake.digest = append([]byte(nil), digest...)
	return "11111111-1111-4111-8111-111111111111", fake.err
}

type agentCatalogueServiceFake struct {
	selfInstallCalls int
	catalogueCalls   int
	digest           endpoint.SessionTokenDigest
	localUser        catalogue.AgentLocalUser
	selfInstall      catalogue.AgentSelfInstallInput
	catalogueResult  catalogue.AgentCatalogue
	catalogueErr     error
	requestCalls     int
	requestInput     catalogue.AgentRequestInput
	requestResult    catalogue.Request
}

func (fake *agentCatalogueServiceFake) Catalogue(_ context.Context, digest endpoint.SessionTokenDigest, localUser catalogue.AgentLocalUser) (catalogue.AgentCatalogue, error) {
	fake.catalogueCalls++
	fake.digest = append([]byte(nil), digest...)
	fake.localUser = localUser
	return fake.catalogueResult, fake.catalogueErr
}
func (fake *agentCatalogueServiceFake) SelfInstall(_ context.Context, digest endpoint.SessionTokenDigest, input catalogue.AgentSelfInstallInput) (catalogue.DeviceSelfInstallCreateResult, error) {
	fake.selfInstallCalls++
	fake.digest = append([]byte(nil), digest...)
	fake.selfInstall = input
	return catalogue.DeviceSelfInstallCreateResult{OperationID: "22222222-2222-4222-8222-222222222222"}, nil
}
func (fake *agentCatalogueServiceFake) CreateRequest(_ context.Context, digest endpoint.SessionTokenDigest, input catalogue.AgentRequestInput) (catalogue.Request, error) {
	fake.requestCalls++
	fake.digest = append([]byte(nil), digest...)
	fake.requestInput = input
	return fake.requestResult, nil
}

func agentCatalogueRequest(method, target string, body []byte) (*http.Request, endpoint.SessionTokenDigest) {
	token := bytes.Repeat([]byte{0x41}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	request := httptest.NewRequest(method, target, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	digest, _, _ := agentBearerDigests(request)
	return request, endpoint.SessionTokenDigest(digest)
}

func assertAgentCatalogueJSONKeys(t *testing.T, value map[string]any, expected ...string) {
	t.Helper()
	if len(value) != len(expected) {
		t.Fatalf("keys=%v want=%v", value, expected)
	}
	for _, key := range expected {
		if _, ok := value[key]; !ok {
			t.Fatalf("missing key %q in %v", key, value)
		}
	}
}
