package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type ownerLogSessions struct{}

func (ownerLogSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: "00000000-0000-0000-0000-000000000001", UserID: "00000000-0000-0000-0000-000000000002", Scope: auth.GeneralSession}, nil
}

type ownerLogRejectingSessions struct{}

func (ownerLogRejectingSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{}, auth.ErrSessionUnavailable
}

type ownerLogUnreadBody struct {
	reads int
}

func (body *ownerLogUnreadBody) Read([]byte) (int, error) {
	body.reads++
	return 0, errors.New("request body was read")
}

func (body *ownerLogUnreadBody) Close() error { return nil }

var _ io.ReadCloser = (*ownerLogUnreadBody)(nil)

type ownerLogService struct {
	configureCalls, queryCalls int
	err                        error
	result                     endpointlogstream.QueryResult
	configuration              endpointlogstream.Configuration
}

func (s *ownerLogService) Configure(context.Context, auth.Session, endpointlogstream.Configuration) error {
	s.configureCalls++
	return s.err
}

func (s *ownerLogService) ConfigureResult(_ context.Context, _ auth.Session, input endpointlogstream.Configuration) (endpointlogstream.Configuration, error) {
	s.configureCalls++
	if s.err != nil {
		return endpointlogstream.Configuration{}, s.err
	}
	if s.configuration.DeviceID != "" {
		return s.configuration, nil
	}
	expiresIn, err := time.ParseDuration(strconv.FormatUint(input.ExpiresInSeconds, 10) + "s")
	if err != nil {
		return endpointlogstream.Configuration{}, err
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	return endpointlogstream.Configuration{DeviceID: input.DeviceID, State: input.State, RetentionClass: "diagnostic", IssuedAt: now, ExpiresAt: now.Add(expiresIn), Revision: input.ExpectedRevision + 1}, nil
}

func (s *ownerLogService) OwnerConfiguration(context.Context, auth.Session, string) (endpointlogstream.Configuration, error) {
	if s.err != nil {
		return endpointlogstream.Configuration{}, s.err
	}
	return s.configuration, nil
}

func (s *ownerLogService) Query(context.Context, auth.Session, endpointlogstream.Query) (endpointlogstream.QueryResult, error) {
	s.queryCalls++
	return s.result, s.err
}

func TestOwnerEndpointLogStreamMountRequiresCompleteDependencies(t *testing.T) {
	t.Parallel()
	if e := MountOwnerEndpointLogStreamRoutes(chi.NewRouter(), OwnerEndpointLogStreamRoutesConfig{Service: &ownerLogService{}, ExpectedOrigin: "https://example.test"}); e == nil {
		t.Fatal("mount accepted missing sessions")
	}
}

func TestOwnerEndpointLogStreamConfigureAuthenticatesBeforeReadingBody(t *testing.T) {
	t.Parallel()
	service := &ownerLogService{}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{
		Sessions:       ownerLogRejectingSessions{},
		Service:        service,
		ExpectedOrigin: "https://example.test",
	}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodPut, "/api/v1/devices/00000000-0000-0000-0000-000000000003/endpoint-log-stream", bytes.NewBufferString(`{"state":"enabled","expiresInSeconds":1,"expectedRevision":0}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	body := &ownerLogUnreadBody{}
	request.Body = body
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("configure status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusUnauthorized)
	}
	if body.reads != 0 {
		t.Fatalf("configure read request body %d times before authentication", body.reads)
	}
	if service.configureCalls != 0 {
		t.Fatalf("configure mutated through rejected session %d times", service.configureCalls)
	}
}

func TestOwnerEndpointLogStreamRoutesRefuseNonEntitledConfigureAndQuery(t *testing.T) {
	t.Parallel()
	service := &ownerLogService{err: endpointlogstream.ErrRefused}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	deviceID := "00000000-0000-0000-0000-000000000003"
	configure := ownerLogRequest(http.MethodPut, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", bytes.NewBufferString(`{"state":"enabled","expiresInSeconds":1,"expectedRevision":0}`))
	configure.Header.Set("Content-Type", "application/json")
	configure.Header.Set("Origin", "https://example.test")
	configure.Header.Set("Sec-Fetch-Site", "same-origin")
	configure.Header.Set("Sec-Fetch-Mode", "cors")
	configureResponse := httptest.NewRecorder()
	router.ServeHTTP(configureResponse, configure)
	if configureResponse.Code != http.StatusForbidden || service.configureCalls != 1 {
		t.Fatalf("configure status=%d calls=%d body=%s", configureResponse.Code, service.configureCalls, configureResponse.Body.String())
	}
	query := ownerLogRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/endpoint-log-stream/records?from=2026-08-01T00:00:00Z&to=2026-08-01T01:00:00Z", nil)
	queryResponse := httptest.NewRecorder()
	router.ServeHTTP(queryResponse, query)
	if queryResponse.Code != http.StatusForbidden || service.queryCalls != 1 {
		t.Fatalf("query status=%d calls=%d body=%s", queryResponse.Code, service.queryCalls, queryResponse.Body.String())
	}
}

func TestOwnerEndpointLogStreamQueryResponseIncludesTruncationState(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	service := &ownerLogService{}
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{
		Sessions:       ownerLogSessions{},
		Service:        service,
		ExpectedOrigin: "https://example.test",
	}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodGet, "/api/v1/devices/00000000-0000-0000-0000-000000000003/endpoint-log-stream/records?from=2026-08-01T00:00:00Z&to=2026-08-01T01:00:00Z", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("query status=%d body=%s", response.Code, response.Body.String())
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode query response: %v", err)
	}
	rawTruncated, ok := body["truncated"]
	if !ok {
		t.Fatal("query response omitted truncation state")
	}
	if got := string(body["records"]); got != "[]" {
		t.Fatalf("empty query records=%s, want []", got)
	}
	var truncated bool
	if err := json.Unmarshal(rawTruncated, &truncated); err != nil {
		t.Fatalf("decode truncation state: %v", err)
	}
	if truncated {
		t.Fatal("empty query response was marked truncated")
	}
}

func TestOwnerEndpointLogStreamQueryResponseUsesLowerCamelAndOmitsAbsentOptionals(t *testing.T) {
	t.Parallel()
	deviceID := "00000000-0000-0000-0000-000000000003"
	service := &ownerLogService{result: endpointlogstream.QueryResult{Records: []endpointlogstream.Record{{
		DeviceID: deviceID, OccurredAt: time.Date(2026, time.August, 1, 0, 0, 0, 0, time.UTC), Component: "daemon", Event: "daemon-started",
	}}}}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{
		Sessions:       ownerLogSessions{},
		Service:        service,
		ExpectedOrigin: "https://example.test",
	}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/endpoint-log-stream/records?from=2026-08-01T00:00:00Z&to=2026-08-01T01:00:00Z", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("query status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Records []map[string]json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode query response: %v", err)
	}
	if len(body.Records) != 1 {
		t.Fatalf("query records=%d, want 1", len(body.Records))
	}
	record := body.Records[0]
	if len(record) != 4 {
		t.Fatalf("query record keys=%v, want only required fields", record)
	}
	for _, name := range []string{"deviceId", "occurredAt", "component", "event"} {
		if _, ok := record[name]; !ok {
			t.Fatalf("query record omitted required %q: %#v", name, record)
		}
	}
	for _, name := range []string{"stage", "cause", "disposition", "DeviceID", "OccurredAt", "Component", "Event"} {
		if _, ok := record[name]; ok {
			t.Fatalf("query record unexpectedly contains %q: %#v", name, record)
		}
	}
	if got := string(record["deviceId"]); got != `"`+deviceID+`"` {
		t.Fatalf("query record deviceId=%s, want %q", got, deviceID)
	}
	if got := string(record["occurredAt"]); got != `"2026-08-01T00:00:00Z"` {
		t.Fatalf("query record occurredAt=%s, want 2026-08-01T00:00:00Z", got)
	}
	if got := string(record["component"]); got != `"daemon"` {
		t.Fatalf("query record component=%s, want daemon", got)
	}
	if got := string(record["event"]); got != `"daemon-started"` {
		t.Fatalf("query record event=%s, want daemon-started", got)
	}
}

func TestOwnerEndpointLogStreamQueryResponsePropagatesTruncation(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	service := &ownerLogService{result: endpointlogstream.QueryResult{Truncated: true}}
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{
		Sessions:       ownerLogSessions{},
		Service:        service,
		ExpectedOrigin: "https://example.test",
	}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodGet, "/api/v1/devices/00000000-0000-0000-0000-000000000003/endpoint-log-stream/records?from=2026-08-01T00:00:00Z&to=2026-08-01T01:00:00Z", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("query status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode query response: %v", err)
	}
	if !body.Truncated {
		t.Fatal("query response lost the truncation state")
	}
}

func TestOwnerEndpointLogStreamConfigurationGETReturnsRevisionAndNoStore(t *testing.T) {
	t.Parallel()
	deviceID := "00000000-0000-0000-0000-000000000003"
	now := time.Unix(1_700_000_000, 0).UTC()
	service := &ownerLogService{configuration: endpointlogstream.Configuration{
		DeviceID: deviceID, State: "disabled", RetentionClass: "diagnostic",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), Revision: 4,
	}}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("configuration GET status=%d cache-control=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var body struct {
		Configuration map[string]any `json:"configuration"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode configuration GET: %v", err)
	}
	if len(body.Configuration) != 4 || body.Configuration["state"] != "disabled" || body.Configuration["revision"] != float64(4) || body.Configuration["issuedAt"] != now.Format(time.RFC3339Nano) || body.Configuration["expiresAt"] != now.Add(time.Hour).Format(time.RFC3339Nano) {
		t.Fatalf("configuration GET body=%#v", body)
	}
}

func TestOwnerEndpointLogStreamConfigurationGETProjectsVirtualDisabledRevisionZero(t *testing.T) {
	t.Parallel()
	deviceID := "00000000-0000-0000-0000-000000000003"
	service := &ownerLogService{configuration: endpointlogstream.Configuration{
		DeviceID: deviceID, State: "disabled", RetentionClass: "diagnostic",
		Revision: 0,
	}}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("virtual configuration GET status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Configuration map[string]any `json:"configuration"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode virtual configuration GET: %v", err)
	}
	if len(body.Configuration) != 2 || body.Configuration["state"] != "disabled" || body.Configuration["revision"] != float64(0) {
		t.Fatalf("virtual configuration=%#v, want disabled/0 without timestamps", body.Configuration)
	}
}

func TestOwnerEndpointLogStreamConfigureReturnsPersistedConfiguration(t *testing.T) {
	t.Parallel()
	deviceID := "00000000-0000-0000-0000-000000000003"
	now := time.Unix(1_700_000_000, 0).UTC()
	service := &ownerLogService{configuration: endpointlogstream.Configuration{
		DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic",
		IssuedAt: now, ExpiresAt: now.Add(time.Minute), Revision: 1,
	}}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodPut, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", bytes.NewBufferString(`{"state":"enabled","expiresInSeconds":60,"expectedRevision":0}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("configure status=%d cache-control=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var body struct {
		Configuration map[string]any `json:"configuration"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode configure response: %v", err)
	}
	if len(body.Configuration) != 4 || body.Configuration["state"] != "enabled" || body.Configuration["revision"] != float64(1) || body.Configuration["issuedAt"] != now.Format(time.RFC3339Nano) || body.Configuration["expiresAt"] != now.Add(time.Minute).Format(time.RFC3339Nano) {
		t.Fatalf("configure response=%#v, want persisted enabled/1 with RFC3339 timestamps", body.Configuration)
	}
}

func TestOwnerEndpointLogStreamConfigureRejectsMalformedExpectedRevisionAndMapsConflict(t *testing.T) {
	t.Parallel()
	deviceID := "00000000-0000-0000-0000-000000000003"
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "missing", body: `{"state":"enabled","expiresInSeconds":1}`, want: http.StatusBadRequest},
		{name: "fraction", body: `{"state":"enabled","expiresInSeconds":1,"expectedRevision":1.0}`, want: http.StatusBadRequest},
		{name: "overflow", body: `{"state":"enabled","expiresInSeconds":1,"expectedRevision":9223372036854775808}`, want: http.StatusBadRequest},
		{name: "duplicate", body: `{"state":"enabled","expiresInSeconds":1,"expectedRevision":0,"expectedRevision":0}`, want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &ownerLogService{}
			router := chi.NewRouter()
			if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
				t.Fatal(err)
			}
			request := ownerLogRequest(http.MethodPut, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", bytes.NewBufferString(test.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", "https://example.test")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want || service.configureCalls != 0 {
				t.Fatalf("malformed configure status=%d calls=%d body=%s", response.Code, service.configureCalls, response.Body.String())
			}
		})
	}

	service := &ownerLogService{err: endpointlogstream.ErrConflict}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodPut, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", bytes.NewBufferString(`{"state":"enabled","expiresInSeconds":1,"expectedRevision":0}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("conflict status=%d cache-control=%q body=%q", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	assertPublicFailure(t, response, http.StatusConflict, "conflict")
}

func TestOwnerEndpointLogStreamFailureClassifiesValidationAndUnexpectedErrors(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "invalid", err: endpointlogstream.ErrInvalid, want: http.StatusBadRequest},
		{name: "unexpected", err: errors.New("unexpected dependency failure"), want: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			(ownerEndpointLogStreamRoutes{}).failure(response, test.err)
			if response.Code != test.want {
				t.Fatalf("failure status=%d body=%s, want %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
}

func TestOwnerEndpointLogStreamGETRejectsIdempotencyKey(t *testing.T) {
	t.Parallel()
	deviceID := "00000000-0000-0000-0000-000000000003"
	service := &ownerLogService{configuration: endpointlogstream.Configuration{DeviceID: deviceID, State: "disabled", RetentionClass: "diagnostic", Revision: 0}}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", nil)
	request.Header.Set("Idempotency-Key", "not-accepted")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("GET with Idempotency-Key status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOwnerEndpointLogStreamPUTRejectsIdempotencyKey(t *testing.T) {
	t.Parallel()
	deviceID := "00000000-0000-0000-0000-000000000003"
	service := &ownerLogService{}
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequest(http.MethodPut, "/api/v1/devices/"+deviceID+"/endpoint-log-stream", bytes.NewBufferString(`{"state":"enabled","expiresInSeconds":1,"expectedRevision":0}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "not-accepted")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || service.configureCalls != 0 {
		t.Fatalf("PUT with Idempotency-Key status=%d calls=%d body=%s", response.Code, service.configureCalls, response.Body.String())
	}
}

func TestOwnerEndpointLogStreamConfigureRefusesNonEntitledThroughProductionHTTP(t *testing.T) {
	t.Parallel()
	router, credentials := productionOwnerEndpointLogStreamRouter(t)
	request := ownerLogRequestWithCredentials(
		http.MethodPut,
		"/api/v1/devices/"+credentials.deviceID+"/endpoint-log-stream",
		bytes.NewBufferString(`{"state":"enabled","expiresInSeconds":1,"expectedRevision":0}`),
		credentials.token,
		credentials.csrf,
	)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("configure status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusForbidden)
	}
	var configurations, audits int
	if err := credentials.harness.ApplicationPool().QueryRow(context.Background(), `SELECT
		(SELECT count(*) FROM endpoint_log_stream_configurations WHERE device_id=$1),
		(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1)`, credentials.deviceID).Scan(&configurations, &audits); err != nil {
		t.Fatalf("read refused configure effects: %v", err)
	}
	if configurations != 0 || audits != 0 {
		t.Fatalf("refused configure mutated configuration/audit rows=%d/%d", configurations, audits)
	}
}

func TestOwnerEndpointLogStreamQueryRefusesNonEntitledThroughProductionHTTP(t *testing.T) {
	t.Parallel()
	router, credentials := productionOwnerEndpointLogStreamRouter(t)
	request := ownerLogRequestWithCredentials(
		http.MethodGet,
		"/api/v1/devices/"+credentials.deviceID+"/endpoint-log-stream/records?from=2026-08-01T00:00:00Z&to=2026-08-01T01:00:00Z",
		nil,
		credentials.token,
		credentials.csrf,
	)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("query status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusForbidden)
	}
	var configurations, audits int
	if err := credentials.harness.ApplicationPool().QueryRow(context.Background(), `SELECT
		(SELECT count(*) FROM endpoint_log_stream_configurations WHERE device_id=$1),
		(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1)`, credentials.deviceID).Scan(&configurations, &audits); err != nil {
		t.Fatalf("read refused query effects: %v", err)
	}
	if configurations != 0 || audits != 0 {
		t.Fatalf("refused query mutated configuration/audit rows=%d/%d", configurations, audits)
	}
}

type ownerEndpointLogCredentials struct {
	token    []byte
	csrf     []byte
	deviceID string
	harness  *testdb.Harness
}

func productionOwnerEndpointLogStreamRouter(t *testing.T) (http.Handler, ownerEndpointLogCredentials) {
	t.Helper()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := ownerEndpointLogSecretDigest("brewmdm.session-token/v1", token)
	csrfDigest := ownerEndpointLogSecretDigest("brewmdm.session-csrf/v1", csrf)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, userID); err != nil {
		t.Fatalf("seed production browser user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed production browser session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	deviceID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(state) VALUES('active') RETURNING id),
owner AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id AS id)
INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) SELECT $1,'production endpoint log test','test','active',clock_timestamp(),owner.id,'macos','/opt/homebrew' FROM owner`, deviceID); err != nil {
		t.Fatalf("seed production endpoint: %v", err)
	}
	sessions := auth.NewStore(harness.ApplicationPool())
	repository := endpointlogstream.NewPostgresRepository(harness.ApplicationPool())
	service := endpointlogstream.New(repository, endpointlogstream.P1363Verifier{}, repository)
	router := chi.NewRouter()
	if err := MountOwnerEndpointLogStreamRoutes(router, OwnerEndpointLogStreamRoutesConfig{
		Sessions:       sessions,
		Service:        service,
		ExpectedOrigin: "https://example.test",
	}); err != nil {
		t.Fatalf("MountOwnerEndpointLogStreamRoutes() error = %v", err)
	}
	return router, ownerEndpointLogCredentials{token: token, csrf: csrf, deviceID: deviceID, harness: harness}
}

func ownerEndpointLogSecretDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}

func ownerLogRequest(method, target string, body *bytes.Buffer) *http.Request {
	sessionBytes := make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)
	sessionBytes[0] = 1
	csrf := make([]byte, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	return ownerLogRequestWithCredentials(method, target, body, sessionBytes, csrf)
}

func ownerLogRequestWithCredentials(method, target string, body *bytes.Buffer, sessionBytes, csrfBytes []byte) *http.Request {
	var request *http.Request
	if body == nil {
		request = httptest.NewRequest(method, target, nil)
	} else {
		request = httptest.NewRequest(method, target, body)
	}
	session := base64.RawURLEncoding.EncodeToString(sessionBytes)
	csrf := base64.RawURLEncoding.EncodeToString(csrfBytes)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	return request
}
