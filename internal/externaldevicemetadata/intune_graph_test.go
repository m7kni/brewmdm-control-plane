package externaldevicemetadata

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

const (
	testCustodyCoordinate        = "secret://external-device-metadata/provider"
	testPrivateCustodyCoordinate = "secret://external-device-metadata/private"
)

type testSecretResolver struct {
	value       string
	reference   string
	version     int64
	resolveCall int
}

func (resolver *testSecretResolver) Resolve(_ context.Context, reference string, version int64) (string, error) {
	resolver.resolveCall++
	resolver.reference, resolver.version = reference, version
	return resolver.value, nil
}

func TestMicrosoftIntuneGraphProviderUsesOnlyAllowlistedOutboundActions(t *testing.T) {
	tenantID, clientID, providerID := uuid.New(), uuid.New(), uuid.New()
	entraDeviceID, groupID := uuid.New(), uuid.New()
	managedDevicesPath := "/v1.0/deviceManagement/managedDevices"
	groupPath := "/v1.0/devices(deviceId='" + entraDeviceID.String() + "')/transitiveMemberOf/microsoft.graph.group"
	allowedActions := []struct {
		method string
		path   string
		query  url.Values
	}{
		{method: http.MethodPost, path: "/" + tenantID.String() + "/oauth2/v2.0/token"},
		{method: http.MethodGet, path: managedDevicesPath, query: url.Values{
			"$filter": {managedDevicesFilter},
			"$select": {managedDevicesSelect},
			"$top":    {"100"},
		}},
		{method: http.MethodGet, path: groupPath, query: url.Values{"$select": {"id"}}},
	}
	var observedActions []string
	var actionsMu sync.Mutex
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		action := request.Method + " " + request.URL.Path + "?" + request.URL.Query().Encode()
		actionsMu.Lock()
		observedActions = append(observedActions, action)
		actionsMu.Unlock()
		allowed := false
		for _, expected := range allowedActions {
			if request.Method == expected.method && request.URL.Path == expected.path && request.URL.Query().Encode() == expected.query.Encode() {
				allowed = true
				break
			}
		}
		if !allowed {
			http.Error(writer, "unexpected outbound action", http.StatusMethodNotAllowed)
			return
		}
		switch {
		case request.URL.Path == "/"+tenantID.String()+"/oauth2/v2.0/token":
			if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Fatalf("token request = %s %s content-type=%q", request.Method, request.URL.Path, request.Header.Get("Content-Type"))
			}
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Fatal(err)
			}
			form, err := url.ParseQuery(string(body))
			if err != nil || form.Get("client_id") != clientID.String() || form.Get("client_secret") != "secret-material" || form.Get("scope") != graphScope || form.Get("grant_type") != "client_credentials" {
				t.Fatalf("token form = %#v", form)
			}
			writeJSONTest(t, writer, map[string]string{"access_token": "access-token", "token_type": "Bearer"})
		case request.URL.Path == groupPath:
			if request.Method != http.MethodGet || request.URL.Query().Get("$select") != "id" {
				t.Fatalf("group request = %s %s query=%s", request.Method, request.URL.Path, request.URL.RawQuery)
			}
			writeJSONTest(t, writer, map[string]any{"value": []map[string]string{{"id": groupID.String()}}})
		case request.URL.Path == managedDevicesPath:
			if request.Method != http.MethodGet || request.URL.Query().Get("$select") != managedDevicesSelect || request.URL.Query().Get("$filter") != managedDevicesFilter {
				t.Fatalf("managed device request = %s %s query=%s", request.Method, request.URL.Path, request.URL.RawQuery)
			}
			writeJSONTest(t, writer, map[string]any{"value": []map[string]any{{
				"id": "managed-1", "deviceName": "Test Mac", "serialNumber": "serial-1", "model": "Mac15,6", "operatingSystem": "macOS", "osVersion": "15.6", "managedDeviceOwnerType": "company", "complianceState": "compliant", "enrolledDateTime": "2026-08-18T12:00:00Z", "lastSyncDateTime": "2026-08-19T12:00:00Z", "deviceEnrollmentType": "userEnrollment", "azureADDeviceId": entraDeviceID.String(), "deviceRegistrationState": "registered",
			}}})
		}
	}))
	defer server.Close()
	resolver := &testSecretResolver{value: "secret-material"}
	provider, err := NewMicrosoftIntuneGraphProvider(IntuneGraphConfig{
		ProviderConfigurationID: providerID, TenantID: tenantID, ClientID: clientID,
		SecretReference: testCustodyCoordinate, SecretVersion: 3,
		HTTPClient: nil, CollectGroupMembership: true,
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	provider.client = &http.Client{Transport: rewriteRoundTripper{target: server.URL, base: server.Client().Transport}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	retrievedAt := time.Date(2026, 8, 19, 12, 30, 0, 0, time.UTC)
	records, err := provider.Inventory(context.Background(), uuid.New(), uuid.New(), retrievedAt)
	if err != nil {
		t.Fatal(err)
	}
	if resolver.resolveCall != 1 || resolver.reference != testCustodyCoordinate || resolver.version != 3 || len(records) != 1 {
		t.Fatalf("resolver calls=%d ref=%q version=%d records=%d", resolver.resolveCall, resolver.reference, resolver.version, len(records))
	}
	record := records[0]
	if record.ExternalDeviceID != "managed-1" || *record.SerialNumber != "SERIAL-1" || *record.OperatingSystem != "macos" || len(record.TransitiveGroupIDs) != 1 || record.TransitiveGroupIDs[0] != groupID.String() || record.GroupMembershipState != GroupMembershipCollected {
		t.Fatalf("record = %#v", record)
	}
	actionsMu.Lock()
	observedActionsCopy := append([]string(nil), observedActions...)
	actionsMu.Unlock()
	if len(observedActionsCopy) != len(allowedActions) {
		t.Fatalf("outbound actions = %#v, want exactly %d allowlisted actions", observedActionsCopy, len(allowedActions))
	}
	for index, expected := range allowedActions {
		want := expected.method + " " + expected.path + "?" + expected.query.Encode()
		if observedActionsCopy[index] != want {
			t.Fatalf("outbound action %d = %q, want %q", index, observedActionsCopy[index], want)
		}
	}
}

func TestMicrosoftIntuneGraphProviderRejectsUntrustedPagination(t *testing.T) {
	tenantID := uuid.New()
	provider, err := NewMicrosoftIntuneGraphProvider(IntuneGraphConfig{ProviderConfigurationID: uuid.New(), TenantID: tenantID, ClientID: uuid.New(), SecretReference: testCustodyCoordinate, SecretVersion: 1}, &testSecretResolver{value: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	managedDevicesPath := "/v1.0/deviceManagement/managedDevices"
	tests := []struct {
		name string
		raw  string
	}{
		{name: "untrusted host", raw: "https://evil.example/v1.0/deviceManagement/managedDevices?$skiptoken=bad"},
		{name: "cross endpoint family", raw: "https://graph.microsoft.com/v1.0/devices(deviceId='bad')/transitiveMemberOf/microsoft.graph.group?$skiptoken=bad"},
		{name: "device action route", raw: "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/device-1/syncDevice?$skiptoken=bad"},
		{name: "batch route", raw: "https://graph.microsoft.com/v1.0/$batch?$skiptoken=bad"},
		{name: "beta route", raw: "https://graph.microsoft.com/beta/deviceManagement/managedDevices?$skiptoken=bad"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := provider.validatePaginationURL(test.raw, managedDevicesPath); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("validatePaginationURL(%q) error = %v, want unavailable", test.raw, err)
			}
		})
	}
}

func TestMicrosoftIntuneGraphProviderRejectsNonAllowlistedEndpointConfiguration(t *testing.T) {
	tenantID := uuid.New()
	base := IntuneGraphConfig{
		ProviderConfigurationID: uuid.New(),
		TenantID:                tenantID,
		ClientID:                uuid.New(),
		SecretReference:         testCustodyCoordinate,
		SecretVersion:           1,
	}
	tests := []struct {
		name          string
		tokenEndpoint string
		graphEndpoint string
	}{
		{name: "token action suffix", tokenEndpoint: "https://login.microsoftonline.com/" + tenantID.String() + "/oauth2/v2.0/token/action"},
		{name: "token query", tokenEndpoint: "https://login.microsoftonline.com/" + tenantID.String() + "/oauth2/v2.0/token?write=true"},
		{name: "device action route", graphEndpoint: "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/device-1/syncDevice"},
		{name: "batch route", graphEndpoint: "https://graph.microsoft.com/v1.0/$batch"},
		{name: "beta route", graphEndpoint: "https://graph.microsoft.com/beta"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := base
			config.TokenEndpoint = test.tokenEndpoint
			config.GraphEndpoint = test.graphEndpoint
			if _, err := NewMicrosoftIntuneGraphProvider(config, &testSecretResolver{value: "secret"}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("NewMicrosoftIntuneGraphProvider() error = %v, want invalid input", err)
			}
		})
	}
}

func TestMicrosoftIntuneGraphProviderAcceptsManagedDeviceNextLinkWithFrozenQuery(t *testing.T) {
	tenantID := uuid.New()
	provider, err := NewMicrosoftIntuneGraphProvider(IntuneGraphConfig{ProviderConfigurationID: uuid.New(), TenantID: tenantID, ClientID: uuid.New(), SecretReference: testCustodyCoordinate, SecretVersion: 1}, &testSecretResolver{value: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{}
	query.Set("$skiptoken", "opaque-token")
	query.Set("$filter", managedDevicesFilter)
	query.Set("$select", managedDevicesSelect)
	query.Set("$top", "100")
	raw := "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?" + query.Encode()
	parsed, err := provider.validatePaginationURL(raw, "/v1.0/deviceManagement/managedDevices")
	if err != nil {
		t.Fatalf("validatePaginationURL() error = %v", err)
	}
	if parsed.Query().Get("$skiptoken") != "opaque-token" {
		t.Fatalf("pagination query = %q", parsed.RawQuery)
	}
}

func TestMicrosoftIntuneGraphProviderMarksMissingDirectoryDeviceAsMembershipUnavailable(t *testing.T) {
	tenantID := uuid.New()
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.URL.Host {
		case "login.microsoftonline.com":
			return jsonResponse(http.StatusOK, `{"access_token":"token","token_type":"Bearer"}`), nil
		case "graph.microsoft.com":
			if strings.Contains(request.URL.Path, "transitiveMemberOf") {
				t.Fatal("membership lookup was attempted without an azureADDeviceId")
			}
			return jsonResponse(http.StatusOK, `{"value":[{"id":"managed-without-directory-device"}]}`), nil
		default:
			return nil, errors.New("unexpected host")
		}
	})}
	provider, err := NewMicrosoftIntuneGraphProvider(IntuneGraphConfig{
		ProviderConfigurationID: uuid.New(), TenantID: tenantID, ClientID: uuid.New(),
		SecretReference: testCustodyCoordinate, SecretVersion: 1,
		HTTPClient: client, CollectGroupMembership: true,
	}, &testSecretResolver{value: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	records, err := provider.Inventory(context.Background(), uuid.New(), uuid.New(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].GroupMembershipState != GroupMembershipUnavailable || records[0].TransitiveGroupIDs != nil {
		t.Fatalf("records = %#v, want unavailable membership without ids", records)
	}
}

func TestMicrosoftIntuneGraphProviderRefusesUnboundedMembershipFanout(t *testing.T) {
	tenantID := uuid.New()
	devices := make([]map[string]string, 513)
	for index := range devices {
		devices[index] = map[string]string{"id": uuid.NewString(), "azureADDeviceId": uuid.NewString()}
	}
	body, err := json.Marshal(map[string]any{"value": devices})
	if err != nil {
		t.Fatal(err)
	}
	groupCalls := 0
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case request.URL.Host == "login.microsoftonline.com":
			return jsonResponse(http.StatusOK, `{"access_token":"token","token_type":"Bearer"}`), nil
		case request.URL.Path == "/v1.0/deviceManagement/managedDevices":
			return jsonResponse(http.StatusOK, string(body)), nil
		case strings.Contains(request.URL.Path, "transitiveMemberOf"):
			groupCalls++
			return jsonResponse(http.StatusOK, `{"value":[]}`), nil
		default:
			return nil, errors.New("unexpected request")
		}
	})}
	provider, err := NewMicrosoftIntuneGraphProvider(IntuneGraphConfig{
		ProviderConfigurationID: uuid.New(), TenantID: tenantID, ClientID: uuid.New(),
		SecretReference: testCustodyCoordinate, SecretVersion: 1,
		HTTPClient: client, CollectGroupMembership: true,
	}, &testSecretResolver{value: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Inventory(context.Background(), uuid.New(), uuid.New(), time.Now().UTC()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Inventory() error = %v, want unavailable", err)
	}
	if groupCalls != 0 {
		t.Fatalf("membership fanout started before bound check: %d calls", groupCalls)
	}
}

func TestMicrosoftIntuneGraphProviderRejectsRedirectsAndMalformedPagination(t *testing.T) {
	tenantID := uuid.New()
	redirected := false
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.URL.Host {
		case "login.microsoftonline.com":
			return jsonResponse(http.StatusOK, `{"access_token":"token","token_type":"Bearer"}`), nil
		case "graph.microsoft.com":
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"https://example.invalid/collect"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		default:
			redirected = true
			return jsonResponse(http.StatusOK, `{"value":[]}`), nil
		}
	})}
	provider, err := NewMicrosoftIntuneGraphProvider(IntuneGraphConfig{ProviderConfigurationID: uuid.New(), TenantID: tenantID, ClientID: uuid.New(), SecretReference: testCustodyCoordinate, SecretVersion: 1, HTTPClient: client}, &testSecretResolver{value: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Inventory(context.Background(), uuid.New(), uuid.New(), time.Now()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Inventory() error = %v, want unavailable", err)
	}
	if redirected {
		t.Fatal("provider followed an HTTP redirect")
	}

	basePath := joinURLPath(provider.graphURL.Path, "deviceManagement", "managedDevices")
	for _, raw := range []string{
		"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=one&$skiptoken=two",
		"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=one;ignored=true",
		"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?%24skiptoken=",
	} {
		if _, err := provider.validatePaginationURL(raw, basePath); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("validatePaginationURL(%q) error = %v, want unavailable", raw, err)
		}
	}
}

func TestRuntimeRegistryRegistersMicrosoftIntuneGraphFirst(t *testing.T) {
	provider, err := NewRuntimeProviderRegistry(IntuneGraphConfig{ProviderConfigurationID: uuid.New(), TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: testCustodyCoordinate, SecretVersion: 1}, &testSecretResolver{value: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	registered, ok := provider.Provider(ProviderKindMicrosoftIntuneGraph)
	if !ok || registered == nil || registered.Kind() != ProviderKindMicrosoftIntuneGraph {
		t.Fatalf("registered provider = %#v, ok=%t", registered, ok)
	}
}

func TestProviderConfigurationPublicViewDoesNotExposeSecretCoordinates(t *testing.T) {
	configuration := ProviderConfiguration{ID: uuid.New(), ProviderKind: ProviderKindMicrosoftIntuneGraph, TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: testPrivateCustodyCoordinate, SecretVersion: 7, Enabled: true, Revision: 1}
	body, err := json.Marshal(configuration.Public())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "secret://") || strings.Contains(string(body), "secretReference") && !strings.Contains(string(body), "secretReferenceConfigured") {
		t.Fatalf("public provider configuration leaked secret coordinate: %s", body)
	}
}

func writeJSONTest(t *testing.T, writer http.ResponseWriter, value any) {
	t.Helper()
	writer.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		t.Fatal(err)
	}
}

type rewriteRoundTripper struct {
	target string
	base   http.RoundTripper
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func (transport rewriteRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	copyRequest := request.Clone(request.Context())
	parsed, err := url.Parse(transport.target)
	if err != nil {
		return nil, err
	}
	copyRequest.URL.Scheme = parsed.Scheme
	copyRequest.URL.Host = parsed.Host
	return transport.base.RoundTrip(copyRequest)
}
