package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type runtimeSettingsServiceStub struct {
	reads      int
	updates    []runtimeSettingsUpdateCall
	resets     []runtimeSettingsUpdateCall
	histories  []string
	truncated  bool
	historyErr error
	readErr    error
	writeErr   error
}

type runtimeSettingsUpdateCall struct {
	session  auth.Session
	key      string
	value    string
	revision int64
}

func (stub *runtimeSettingsServiceStub) OwnerView(context.Context, auth.Session) (runtimesettings.OwnerView, error) {
	stub.reads++
	if stub.readErr != nil {
		return runtimesettings.OwnerView{}, stub.readErr
	}
	return runtimesettings.OwnerView{Settings: []runtimesettings.SettingView{{Key: "advisory.providersEnabled", Kind: runtimesettings.KindBoolean, Default: json.RawMessage("true"), Value: json.RawMessage("true"), IsDefault: true}}, WriteAvailable: true}, nil
}

func (stub *runtimeSettingsServiceStub) Update(_ context.Context, session auth.Session, key string, value json.RawMessage, revision int64) (runtimesettings.SettingView, error) {
	stub.updates = append(stub.updates, runtimeSettingsUpdateCall{session: session, key: key, value: string(value), revision: revision})
	if stub.writeErr != nil {
		return runtimesettings.SettingView{}, stub.writeErr
	}
	return runtimesettings.SettingView{Key: key, Kind: runtimesettings.KindBoolean, Default: json.RawMessage("true"), Value: value, Revision: revision + 1}, nil
}

func (stub *runtimeSettingsServiceStub) Reset(_ context.Context, session auth.Session, key string, revision int64) (runtimesettings.SettingView, error) {
	stub.resets = append(stub.resets, runtimeSettingsUpdateCall{session: session, key: key, revision: revision})
	if stub.writeErr != nil {
		return runtimesettings.SettingView{}, stub.writeErr
	}
	return runtimesettings.SettingView{Key: key, Kind: runtimesettings.KindBoolean, Default: json.RawMessage("true"), Value: json.RawMessage("true"), IsDefault: true, FollowsDefault: true, Revision: revision + 1}, nil
}

func (stub *runtimeSettingsServiceStub) History(_ context.Context, _ auth.Session, key string) (runtimesettings.SettingHistory, error) {
	stub.histories = append(stub.histories, key)
	if stub.historyErr != nil {
		return runtimesettings.SettingHistory{}, stub.historyErr
	}
	return runtimesettings.SettingHistory{Truncated: stub.truncated, Entries: []runtimesettings.HistoryEntry{{Revision: 1, ActorUserID: "22222222-2222-4222-8222-222222222222", Before: json.RawMessage("true"), After: json.RawMessage("false"), BeforeFollowsDefault: true}}}, nil
}

func mountRuntimeSettingsForTest(t *testing.T, service *runtimeSettingsServiceStub) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	issue := 340
	if err := MountRuntimeSettingsRoutes(router, RuntimeSettingsRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: "general"}},
		Service:  service,
		Features: func(context.Context) []runtimesettings.FeatureStatus {
			return []runtimesettings.FeatureStatus{{ID: "filevault-escrow", Name: "FileVault escrow", State: runtimesettings.FeatureUnavailable, Detail: "Refused in production.", Issue: &issue}}
		},
		ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

func runtimeSettingsUpdateRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPut, "/api/v1/settings/runtime/advisory.providersEnabled", strings.NewReader(body))
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Origin", "https://control.example.test")
	request.Header.Set("Content-Type", "application/json")
	return request
}

func TestRuntimeSettingsReadReturnsSettingsFeaturesAndWriteAvailability(t *testing.T) {
	t.Parallel()
	service := &runtimeSettingsServiceStub{}
	router := mountRuntimeSettingsForTest(t, service)
	read := httptest.NewRequest(http.MethodGet, "/api/v1/settings/runtime", nil)
	addOwnerWaveTwoCredentials(read)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, read)
	if response.Code != http.StatusOK || service.reads != 1 {
		t.Fatalf("read = %d, calls %d: %s", response.Code, service.reads, response.Body.String())
	}
	var body struct {
		Settings []map[string]any `json:"settings"`
		Features []map[string]any `json:"features"`
		Write    *bool            `json:"writeAvailable"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Settings) != 1 || len(body.Features) != 1 || body.Write == nil || !*body.Write {
		t.Fatalf("read body = %s (%v)", response.Body.String(), err)
	}
	if body.Features[0]["state"] != "unavailable" || body.Features[0]["issue"] != float64(340) {
		t.Fatalf("feature row = %v", body.Features[0])
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("runtime settings read must not be cached")
	}

	// A read carrying a body type or a query is not a console read.
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		func(r *http.Request) { r.URL.RawQuery = "x=1" },
		func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.test") },
	} {
		refused := httptest.NewRequest(http.MethodGet, "/api/v1/settings/runtime", nil)
		addOwnerWaveTwoCredentials(refused)
		mutate(refused)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, refused)
		if response.Code != http.StatusBadRequest {
			t.Errorf("refused read = %d", response.Code)
		}
	}
	if service.reads != 1 {
		t.Fatalf("refused reads reached the service: %d", service.reads)
	}
}

func TestRuntimeSettingsUpdatePassesTheTypedValueAndRevision(t *testing.T) {
	t.Parallel()
	service := &runtimeSettingsServiceStub{}
	router := mountRuntimeSettingsForTest(t, service)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":0}`))
	if response.Code != http.StatusOK || len(service.updates) != 1 {
		t.Fatalf("update = %d: %s", response.Code, response.Body.String())
	}
	call := service.updates[0]
	if call.key != "advisory.providersEnabled" || call.value != "false" || call.revision != 0 || call.session.UserID != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("service call = %+v", call)
	}
	var body struct {
		Setting map[string]any `json:"setting"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Setting["revision"] != float64(1) || body.Setting["value"] != false {
		t.Fatalf("update body = %s (%v)", response.Body.String(), err)
	}
}

func TestRuntimeSettingsUpdateRefusesMalformedRequestsBeforeTheService(t *testing.T) {
	t.Parallel()
	service := &runtimeSettingsServiceStub{}
	router := mountRuntimeSettingsForTest(t, service)
	cases := map[string]*http.Request{
		"missing revision":  runtimeSettingsUpdateRequest(`{"value":false}`),
		"negative revision": runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":-1}`),
		"missing value":     runtimeSettingsUpdateRequest(`{"expectedRevision":0}`),
		"value and reset":   runtimeSettingsUpdateRequest(`{"value":false,"reset":true,"expectedRevision":0}`),
		"reset false":       runtimeSettingsUpdateRequest(`{"reset":false,"expectedRevision":0}`),
		"null value":        runtimeSettingsUpdateRequest(`{"value":null,"expectedRevision":0}`),
		"unknown field":     runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":0,"reason":"x"}`),
		"trailing data":     runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":0}{}`),
	}
	withKey := runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":0}`)
	withKey.Header.Set("Idempotency-Key", "runtime-settings-0001")
	cases["idempotency key"] = withKey
	wrongType := runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":0}`)
	wrongType.Header.Set("Content-Type", "text/plain")
	cases["content type"] = wrongType
	crossSite := runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":0}`)
	crossSite.Header.Set("Origin", "https://evil.example.test")
	cases["cross origin"] = crossSite
	for name, request := range cases {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s = %d: %s", name, response.Code, response.Body.String())
		}
	}
	if len(service.updates) != 0 {
		t.Fatalf("malformed updates reached the service: %+v", service.updates)
	}
}

func TestRuntimeSettingsResetReachesTheServiceWithTheRevision(t *testing.T) {
	t.Parallel()
	service := &runtimeSettingsServiceStub{}
	router := mountRuntimeSettingsForTest(t, service)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, runtimeSettingsUpdateRequest(`{"reset":true,"expectedRevision":3}`))
	if response.Code != http.StatusOK || len(service.resets) != 1 || len(service.updates) != 0 || service.resets[0].revision != 3 || service.resets[0].key != "advisory.providersEnabled" {
		t.Fatalf("reset = %d, resets %+v, updates %+v: %s", response.Code, service.resets, service.updates, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"followsDefault":true`) {
		t.Fatalf("reset body = %s", response.Body.String())
	}
	service.writeErr = runtimesettings.ErrConflict
	response = httptest.NewRecorder()
	router.ServeHTTP(response, runtimeSettingsUpdateRequest(`{"reset":true,"expectedRevision":2}`))
	if response.Code != http.StatusConflict {
		t.Fatalf("stale reset = %d", response.Code)
	}
}

func TestRuntimeSettingsHistoryReadsOneSettingUnderAuditRead(t *testing.T) {
	t.Parallel()
	service := &runtimeSettingsServiceStub{}
	router := mountRuntimeSettingsForTest(t, service)
	get := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/settings/runtime/advisory.providersEnabled/history", nil)
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	response := get()
	if response.Code != http.StatusOK || len(service.histories) != 1 || service.histories[0] != "advisory.providersEnabled" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("history = %d, %v: %s", response.Code, service.histories, response.Body.String())
	}
	var body struct {
		Key       string           `json:"key"`
		Entries   []map[string]any `json:"entries"`
		Truncated *bool            `json:"truncated"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Key != "advisory.providersEnabled" || len(body.Entries) != 1 || body.Entries[0]["actorUserId"] == nil || body.Entries[0]["after"] != false || body.Truncated == nil || *body.Truncated {
		t.Fatalf("history body = %s (%v)", response.Body.String(), err)
	}
	service.truncated = true
	if response := get(); !strings.Contains(response.Body.String(), `"truncated":true`) {
		t.Fatalf("cut history body = %s", response.Body.String())
	}
	service.historyErr = runtimesettings.ErrForbidden
	if response := get(); response.Code != http.StatusForbidden {
		t.Fatalf("history without audit.read = %d", response.Code)
	}
	service.historyErr = runtimesettings.ErrUnknownSetting
	if response := get(); response.Code != http.StatusNotFound {
		t.Fatalf("history of an unknown key = %d", response.Code)
	}
}

func TestRuntimeSettingsUpdateMapsServiceRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{runtimesettings.ErrForbidden, http.StatusForbidden, "forbidden"},
		{runtimesettings.ErrUnknownSetting, http.StatusNotFound, "not-found"},
		{runtimesettings.ErrInvalidValue, http.StatusBadRequest, "invalid-value"},
		{runtimesettings.ErrOutOfOrder, http.StatusBadRequest, "invalid-combination"},
		{runtimesettings.ErrConflict, http.StatusConflict, "invalid-state"},
		{runtimesettings.ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
	} {
		router := mountRuntimeSettingsForTest(t, &runtimeSettingsServiceStub{writeErr: tc.err})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, runtimeSettingsUpdateRequest(`{"value":false,"expectedRevision":3}`))
		if response.Code != tc.status || !strings.Contains(response.Body.String(), `"error":"`+tc.code+`"`) {
			t.Errorf("%v = %d %s; want %d %s", tc.err, response.Code, response.Body.String(), tc.status, tc.code)
		}
	}
	router := mountRuntimeSettingsForTest(t, &runtimeSettingsServiceStub{readErr: runtimesettings.ErrForbidden})
	read := httptest.NewRequest(http.MethodGet, "/api/v1/settings/runtime", nil)
	addOwnerWaveTwoCredentials(read)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, read)
	if response.Code != http.StatusForbidden {
		t.Fatalf("forbidden read = %d", response.Code)
	}
}

func TestRuntimeSettingsOpenAPIStatesTheReadAndUpdate(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}}}
	addRuntimeSettingsOpenAPI(document)
	paths := document["paths"].(map[string]any)
	read, ok := paths["/api/v1/settings/runtime"].(map[string]any)
	if !ok || read["get"] == nil {
		t.Fatal("runtime settings read is not documented")
	}
	update, ok := paths["/api/v1/settings/runtime/{key}"].(map[string]any)
	if !ok || update["put"] == nil {
		t.Fatal("runtime settings update is not documented")
	}
	description, _ := update["put"].(map[string]any)["description"].(string)
	if !strings.Contains(description, "settings.runtime.changed") || !strings.Contains(description, "governance.mutate") {
		t.Fatalf("update description does not state its audit fact and authority: %s", description)
	}
}
