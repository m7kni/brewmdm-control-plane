package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func testStringPointer(value string) *string { return &value }

type ownerWaveTwoSessionsStub struct{ session auth.Session }

func (stub ownerWaveTwoSessionsStub) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return stub.session, nil
}

type ownerWaveTwoServiceStub struct {
	devices    func(context.Context, auth.Session, string) (ownerread.DevicePage, error)
	deviceList func(context.Context, auth.Session, ownerread.ListQuery) (ownerread.DevicePage, error)
	device     func(context.Context, auth.Session, string) (ownerread.Device, error)
	inventory  func(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.InventoryPage, error)
	policy     func(context.Context, auth.Session) (ownerread.PolicyResponse, error)
	activate   func(context.Context, policy.ActivationRequest) (policy.ActivationReceipt, error)
	compliance func(context.Context, auth.Session, string) (compliance.DeviceCompliance, error)
}

func (stub ownerWaveTwoServiceStub) ListDevicesQuery(ctx context.Context, session auth.Session, query ownerread.ListQuery) (ownerread.DevicePage, error) {
	return stub.deviceList(ctx, session, query)
}

func (stub ownerWaveTwoServiceStub) ListDevices(ctx context.Context, session auth.Session, cursor string) (ownerread.DevicePage, error) {
	return stub.devices(ctx, session, cursor)
}
func (stub ownerWaveTwoServiceStub) Device(ctx context.Context, session auth.Session, id string) (ownerread.Device, error) {
	return stub.device(ctx, session, id)
}
func (stub ownerWaveTwoServiceStub) InventoryQuery(ctx context.Context, session auth.Session, id string, query ownerread.DepthQuery) (ownerread.InventoryPage, error) {
	return stub.inventory(ctx, session, id, query)
}
func (stub ownerWaveTwoServiceStub) Policy(ctx context.Context, session auth.Session) (ownerread.PolicyResponse, error) {
	return stub.policy(ctx, session)
}
func (stub ownerWaveTwoServiceStub) Activate(ctx context.Context, request policy.ActivationRequest) (policy.ActivationReceipt, error) {
	return stub.activate(ctx, request)
}
func (stub ownerWaveTwoServiceStub) Read(ctx context.Context, session auth.Session, id string) (compliance.DeviceCompliance, error) {
	return stub.compliance(ctx, session, id)
}

func TestOwnerWaveTwoGETAllowsMissingOriginAndReturnsClosedDevicePage(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	router := chi.NewRouter()
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.deviceList = func(_ context.Context, got auth.Session, query ownerread.ListQuery) (ownerread.DevicePage, error) {
		if got != session || query.Cursor != "next" {
			t.Fatalf("ListDevicesQuery session=%#v query=%#v", got, query)
		}
		return ownerread.DevicePage{Items: []ownerread.Device{{ID: "123e4567-e89b-42d3-a456-426614174022", Name: "Mac", AuthorityStatus: "active", CreatedAt: time.Date(2026, time.August, 4, 20, 0, 0, 0, time.UTC), ApprovingOwnerUserID: testStringPointer(session.UserID)}}}, nil
	}
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatalf("MountOwnerWaveTwoRoutes() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices?cursor=next", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !bytes.Contains(response.Body.Bytes(), []byte(`"name":"Mac"`)) {
		t.Fatalf("response=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestOwnerWaveTwoDeviceRoutesReturnStoredPlatformWithPairedCSRF(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	deviceID := "123e4567-e89b-42d3-a456-426614174022"
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.deviceList = func(_ context.Context, got auth.Session, _ ownerread.ListQuery) (ownerread.DevicePage, error) {
		if got != session {
			t.Fatalf("ListDevicesQuery session=%#v", got)
		}
		return ownerread.DevicePage{Items: []ownerread.Device{{ID: deviceID, Name: "Linux", Platform: "linux", AuthorityStatus: "active", CreatedAt: time.Date(2026, time.August, 4, 20, 0, 0, 0, time.UTC), ApprovingOwnerUserID: testStringPointer(session.UserID)}}}, nil
	}
	config.Service.device = func(_ context.Context, got auth.Session, gotDeviceID string) (ownerread.Device, error) {
		if got != session || gotDeviceID != deviceID {
			t.Fatalf("Device input session=%#v id=%q", got, gotDeviceID)
		}
		return ownerread.Device{ID: deviceID, Name: "Mac", Platform: "macos", AuthorityStatus: "active", CreatedAt: time.Date(2026, time.August, 4, 20, 0, 0, 0, time.UTC), ApprovingOwnerUserID: testStringPointer(session.UserID)}, nil
	}
	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatalf("MountOwnerWaveTwoRoutes() error = %v", err)
	}

	for _, testCase := range []struct {
		path     string
		platform string
	}{
		{path: "/api/v1/devices", platform: "linux"},
		{path: "/api/v1/devices/" + deviceID, platform: "macos"},
	} {
		request := httptest.NewRequest(http.MethodGet, testCase.path, nil)
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"platform":"`+testCase.platform+`"`)) {
			t.Fatalf("%s response=%d body=%s", testCase.path, response.Code, response.Body.String())
		}
	}

	for _, path := range []string{"/api/v1/devices", "/api/v1/devices/" + deviceID} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		addOwnerWaveTwoCredentials(request)
		request.Header.Set("X-CSRF-Token", "mismatched")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s mismatched CSRF response=%d body=%s", path, response.Code, response.Body.String())
		}
	}
}

func TestPolicyActivationAdministratorContactIsClosedNullableAndProtocolValidated(t *testing.T) {
	t.Parallel()
	base := `{"expectedRevision":0,"formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]}`
	for _, body := range []string{
		base + `}`,
		base + `,"administratorContact":null}`,
		base + `,"administratorContact":{"email":"it-support@example.com"}}`,
	} {
		if _, _, err := decodePolicyActivation([]byte(body)); err != nil {
			t.Fatalf("valid activation %s: %v", body, err)
		}
	}
	for _, body := range []string{
		base + `,"administratorContact":{"email":"invalid@example"}}`,
		base + `,"administratorContact":{"email":"it-support@example.com","name":"IT"}}`,
		base + `,"administratorContact":[]}`,
	} {
		if _, _, err := decodePolicyActivation([]byte(body)); err == nil {
			t.Fatalf("invalid activation accepted: %s", body)
		}
	}
}

func TestCurrentPolicyReturnsAdministratorContactOrNull(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.policy = func(context.Context, auth.Session) (ownerread.PolicyResponse, error) {
		return ownerread.PolicyResponse{Policy: ownerread.Policy{Formulae: ownerread.PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}, Casks: ownerread.PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}, AdministratorContact: &ownerread.AdministratorContact{Email: "it-support@example.com"}, ForbiddenLicences: []string{"GPL-3.0-only"}, ForbiddenPackages: []ownerread.PolicyPackageReference{{Kind: "formula", Identity: "homebrew/core/example"}}, AllowedTaps: []string{"homebrew/core"}}}, nil
	}
	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/policy", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"administratorContact":{"email":"it-support@example.com"}`)) || !bytes.Contains(response.Body.Bytes(), []byte(`"forbiddenLicences":["GPL-3.0-only"]`)) || !bytes.Contains(response.Body.Bytes(), []byte(`"forbiddenPackages":[{"kind":"formula","identity":"homebrew/core/example"}]`)) || !bytes.Contains(response.Body.Bytes(), []byte(`"allowedTaps":["homebrew/core"]`)) {
		t.Fatalf("set current policy response=%d %s", response.Code, response.Body.String())
	}
	config.Service.policy = func(context.Context, auth.Session) (ownerread.PolicyResponse, error) {
		return ownerread.PolicyResponse{Policy: ownerread.Policy{Formulae: ownerread.PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}, Casks: ownerread.PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}}}, nil
	}
	router = chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"administratorContact":null`)) {
		t.Fatalf("absent current policy response=%d %s", response.Code, response.Body.String())
	}
}

func TestOwnerWaveTwoDeviceListPassesClosedQueryBeforeAuthentication(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	config := ownerWaveTwoRouteConfigForTest(session)
	called := false
	config.Service.deviceList = func(_ context.Context, got auth.Session, query ownerread.ListQuery) (ownerread.DevicePage, error) {
		called = true
		if got != session || query.Search != "Lab" || query.Sort != "name" || query.Direction != "asc" || query.Filters["status"] != "active" || query.Filters["placement"] != "office" || query.Filters["platform"] != "macos" || query.Filters["ring"] != "early" || query.Filters["liveness"] != "stale" || query.Filters["agentReleaseMismatch"] != "true" || query.Filters["policyDeviation"] != "true" || query.Filters["retired"] != "true" || query.Filters["vulnerabilityKind"] != "formula" || query.Filters["vulnerabilityIdentity"] != "homebrew/core/zsh" || query.Filters["vulnerabilityAdvisoryId"] != "OSV-TEST" {
			t.Fatalf("ListDevicesQuery input = %#v %#v", got, query)
		}
		return ownerread.DevicePage{Items: []ownerread.Device{}}, nil
	}
	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices?search=Lab&sort=name&direction=asc&status=active&placement=office&platform=macos&ring=early&liveness=stale&agentReleaseMismatch=true&policyDeviation=true&retired=true&vulnerabilityKind=formula&vulnerabilityIdentity=homebrew%2Fcore%2Fzsh&vulnerabilityAdvisoryId=OSV-TEST", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("closed query response=%d called=%t body=%s", response.Code, called, response.Body.String())
	}

	called = false
	request = httptest.NewRequest(http.MethodGet, "/api/v1/devices?sort=name", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called {
		t.Fatalf("unpaired sort response=%d called=%t", response.Code, called)
	}
	assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
	var failure struct {
		Parameter string `json:"parameter"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
		t.Fatalf("decode unpaired sort response: %v", err)
	}
	if failure.Parameter != "direction" {
		t.Fatalf("unpaired sort parameter=%q, want direction", failure.Parameter)
	}

	called = false
	request = httptest.NewRequest(http.MethodGet, "/api/v1/devices?direction=asc", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called {
		t.Fatalf("unpaired direction response=%d called=%t", response.Code, called)
	}
	assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
	if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
		t.Fatalf("decode unpaired direction response: %v", err)
	}
	if failure.Parameter != "sort" {
		t.Fatalf("unpaired direction parameter=%q, want sort", failure.Parameter)
	}

	called = false
	request = httptest.NewRequest(http.MethodGet, "/api/v1/devices?liveness=unknown", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called {
		t.Fatalf("invalid liveness response=%d called=%t", response.Code, called)
	}

	for _, path := range []string{"/api/v1/devices?agentReleaseMismatch=unknown", "/api/v1/devices?policyDeviation=unknown", "/api/v1/devices?retired=unknown", "/api/v1/devices?platform=ios"} {
		called = false
		request = httptest.NewRequest(http.MethodGet, path, nil)
		addOwnerWaveTwoCredentials(request)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || called {
			t.Fatalf("invalid dashboard filter %s response=%d called=%t", path, response.Code, called)
		}
	}

	for _, path := range []string{
		"/api/v1/devices?vulnerabilityKind=formula",
		"/api/v1/devices?vulnerabilityIdentity=homebrew%2Fcore%2Fzsh",
		"/api/v1/devices?vulnerabilityAdvisoryId=OSV-TEST",
		"/api/v1/devices?vulnerabilityKind=cask&vulnerabilityIdentity=homebrew%2Fcask%2Fexample",
	} {
		called = false
		request = httptest.NewRequest(http.MethodGet, path, nil)
		addOwnerWaveTwoCredentials(request)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || called {
			t.Fatalf("invalid vulnerability filter %s response=%d called=%t", path, response.Code, called)
		}
	}

	for _, mutableSort := range []string{"status", "ring"} {
		called = false
		request = httptest.NewRequest(http.MethodGet, "/api/v1/devices?sort="+mutableSort+"&direction=asc", nil)
		addOwnerWaveTwoCredentials(request)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || called {
			t.Fatalf("mutable sort %q response=%d called=%t", mutableSort, response.Code, called)
		}
	}
}

func TestOwnerWaveTwoInventoryReturnsExplicitProjectionCompleteness(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	deviceID := "123e4567-e89b-42d3-a456-426614174022"
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.inventory = func(_ context.Context, got auth.Session, gotDeviceID string, query ownerread.DepthQuery) (ownerread.InventoryPage, error) {
		if got != session || gotDeviceID != deviceID || query.Cursor != "" || len(query.Filters) != 0 {
			t.Fatalf("InventoryQuery input = %#v %q %#v", got, gotDeviceID, query)
		}
		return ownerread.InventoryPage{
			DeviceID: deviceID, CollectedAt: time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC), AcceptedAt: time.Date(2026, time.August, 8, 12, 0, 1, 0, time.UTC),
			CatalogueMetadata: []protocol.HomebrewInventoryCatalogueMetadataEntryV2{}, CatalogueMetadataComplete: true,
			Items: []ownerread.InventoryItem{}, ItemsComplete: true,
		}, nil
	}
	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/inventory/homebrew", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"catalogueMetadataComplete":true`)) || !bytes.Contains(response.Body.Bytes(), []byte(`"itemsComplete":true`)) {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOwnerWaveTwoResponseBoundIncludesEmittedNewline(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	page := ownerread.DevicePage{Items: []ownerread.Device{{
		ID: "123e4567-e89b-42d3-a456-426614174022", Name: "Mac", AuthorityStatus: "active",
		CreatedAt: time.Date(2026, time.August, 4, 20, 0, 0, 0, time.UTC), ApprovingOwnerUserID: testStringPointer(session.UserID),
	}}}
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	emitted := append(append([]byte(nil), encoded...), '\n')
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.deviceList = func(context.Context, auth.Session, ownerread.ListQuery) (ownerread.DevicePage, error) {
		return page, nil
	}
	configured := config.Config()
	configured.ResponseBytes = uint64(len(encoded))

	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, configured); err != nil {
		t.Fatalf("MountOwnerWaveTwoRoutes() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)
	addOwnerWaveTwoCredentials(request)
	overBound := httptest.NewRecorder()
	router.ServeHTTP(overBound, request)
	if overBound.Code != http.StatusServiceUnavailable {
		t.Fatalf("response with only JSON bytes budget = %d, want dependency failure", overBound.Code)
	}

	configured.ResponseBytes = uint64(len(emitted))
	router = chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, configured); err != nil {
		t.Fatalf("MountOwnerWaveTwoRoutes() at exact emitted budget error = %v", err)
	}
	exactBound := httptest.NewRecorder()
	router.ServeHTTP(exactBound, request)
	if exactBound.Code != http.StatusOK || !bytes.Equal(exactBound.Body.Bytes(), emitted) {
		t.Fatalf("exact-bound response code=%d bytes=%q length=%d bound=%d", exactBound.Code, exactBound.Body.Bytes(), exactBound.Body.Len(), configured.ResponseBytes)
	}
}

func TestOwnerWaveTwoResponseBudgetUsesTheServiceNonHTMLEncoding(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	page := ownerread.DevicePage{Items: []ownerread.Device{{
		ID: "123e4567-e89b-42d3-a456-426614174022", Name: "Mac <lab>", AuthorityStatus: "active",
		CreatedAt: time.Date(2026, time.August, 4, 20, 0, 0, 0, time.UTC), ApprovingOwnerUserID: testStringPointer(session.UserID),
	}}}
	var emitted bytes.Buffer
	encoder := json.NewEncoder(&emitted)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(page); err != nil {
		t.Fatal(err)
	}
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.deviceList = func(context.Context, auth.Session, ownerread.ListQuery) (ownerread.DevicePage, error) {
		return page, nil
	}
	configured := config.Config()
	configured.ResponseBytes = uint64(emitted.Len()) // #nosec G115 -- bytes.Buffer length is non-negative.
	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, configured); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), emitted.Bytes()) || bytes.Contains(response.Body.Bytes(), []byte(`\u003c`)) {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOwnerWaveTwoActivationUsesAuthorizedSessionAndExactRequest(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	router := chi.NewRouter()
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.activate = func(_ context.Context, _ policy.ActivationRequest) (policy.ActivationReceipt, error) {
		return policy.ActivationReceipt{Status: policy.ActivationStatusActivated, PolicyID: "123e4567-e89b-42d3-a456-426614174023", Revision: 1, ActivatedAt: time.Date(2026, time.August, 4, 20, 1, 0, 0, time.UTC), ActivatedByOwnerUserID: session.UserID}, nil
	}
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatalf("MountOwnerWaveTwoRoutes() error = %v", err)
	}
	body := `{"expectedRevision":0,"formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]}}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/policy/activate", bytes.NewBufferString(body))
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Origin", "https://control.example.test")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "activation-key-00001")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"status":"activated"`)) {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOwnerWaveTwoComplianceReturnsClosedProjection(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	deviceID := "123e4567-e89b-42d3-a456-426614174022"
	executionID := "123e4567-e89b-42d3-a456-426614174023"
	config := ownerWaveTwoRouteConfigForTest(session)
	config.Service.compliance = func(_ context.Context, got auth.Session, gotDeviceID string) (compliance.DeviceCompliance, error) {
		if got != session || gotDeviceID != deviceID {
			t.Fatalf("Read compliance session=%#v device=%q", got, gotDeviceID)
		}
		outcome := "containment-breach"
		return compliance.DeviceCompliance{DeviceID: deviceID, Status: "non-compliant", LatestExecutionID: &executionID, LatestOutcome: &outcome}, nil
	}
	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, config.Config()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/compliance/homebrew", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"status":"non-compliant"`)) || bytes.Contains(response.Body.Bytes(), []byte("packages")) {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}

type ownerWaveTwoTestConfig struct {
	Sessions ownerWaveTwoSessionsStub
	Service  ownerWaveTwoServiceStub
}

func (config ownerWaveTwoTestConfig) Config() OwnerWaveTwoRoutesConfig {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	return OwnerWaveTwoRoutesConfig{Sessions: config.Sessions, Reads: config.Service, Activation: config.Service, Compliance: config.Service, ExpectedOrigin: "https://control.example.test", CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes}
}

func ownerWaveTwoRouteConfigForTest(session auth.Session) ownerWaveTwoTestConfig {
	unavailable := ownerWaveTwoServiceStub{
		devices: func(context.Context, auth.Session, string) (ownerread.DevicePage, error) {
			return ownerread.DevicePage{}, ownerread.ErrUnavailable
		},
		deviceList: func(context.Context, auth.Session, ownerread.ListQuery) (ownerread.DevicePage, error) {
			return ownerread.DevicePage{}, ownerread.ErrUnavailable
		},
		device: func(context.Context, auth.Session, string) (ownerread.Device, error) {
			return ownerread.Device{}, ownerread.ErrUnavailable
		},
		inventory: func(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.InventoryPage, error) {
			return ownerread.InventoryPage{}, ownerread.ErrUnavailable
		},
		policy: func(context.Context, auth.Session) (ownerread.PolicyResponse, error) {
			return ownerread.PolicyResponse{}, ownerread.ErrUnavailable
		},
		activate: func(context.Context, policy.ActivationRequest) (policy.ActivationReceipt, error) {
			return policy.ActivationReceipt{}, policy.ErrPolicyUnavailable
		},
		compliance: func(context.Context, auth.Session, string) (compliance.DeviceCompliance, error) {
			return compliance.DeviceCompliance{}, compliance.ErrUnavailable
		},
	}
	return ownerWaveTwoTestConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Service: unavailable}
}

func addOwnerWaveTwoCredentials(request *http.Request) {
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x31}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.Header.Add("Cookie", "__Host-brewmdm-session="+session+"; __Host-brewmdm-csrf="+csrf)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
}

func TestOwnerWaveTwoComplianceRosterControls(t *testing.T) {
	t.Parallel()
	routes := ownerWaveTwoRoutes{config: OwnerWaveTwoRoutesConfig{CursorUTF8Bytes: 4096}}
	for _, raw := range []string{"view=compliance&sort=createdAt&direction=desc", "view=compliance&sort=createdAt&direction=desc&policyDeviation=true&cursor=next"} {
		values := httptest.NewRequest(http.MethodGet, "/api/v1/devices?"+raw, nil).URL.Query()
		if q, _, ok := routes.deviceListQuery(values, false); !ok || q.Filters["view"] != "compliance" || q.Filters["policyDeviation"] != values.Get("policyDeviation") || q.Cursor != values.Get("cursor") {
			t.Fatalf("roster query rejected or changed: %s", raw)
		}
		if _, _, ok := routes.deviceListQuery(values, true); ok {
			t.Fatal("roster accepted for export")
		}
	}
	for _, raw := range []string{"view=other", "view=compliance&view=compliance", "view=compliance&sort=name&direction=desc", "view=compliance&search=test", "view=compliance&group=bad", "view=compliance&status=active"} {
		if _, _, ok := routes.deviceListQuery(httptest.NewRequest(http.MethodGet, "/api/v1/devices?"+raw, nil).URL.Query(), false); ok {
			t.Fatalf("unexpected roster controls accepted: %s", raw)
		}
	}
}
