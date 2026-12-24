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
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

type customPreferenceServiceStub struct {
	*mdmProfileServiceStub
	saves int
	last  profiles.CustomPreferenceSaveRequest
	err   error
}

func (stub *customPreferenceServiceStub) SaveCustomPreference(_ context.Context, _ auth.Session, request profiles.CustomPreferenceSaveRequest, _ string) (profiles.CustomPreferenceSaveResponse, error) {
	stub.saves++
	stub.last = request
	if stub.err != nil {
		return profiles.CustomPreferenceSaveResponse{}, stub.err
	}
	return profiles.CustomPreferenceSaveResponse{Domain: request.Domain, Assignment: profiles.Delivery{ProfileID: "55555555-5555-4555-8555-555555555555", ProfileIdentifier: request.ProfileIdentifier, ProfileUUID: "66666666-6666-4666-8666-666666666666", Source: "raw_upload"}}, nil
}

func customPreferenceRouter(t *testing.T, service MDMProfileService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return profileSessionForRoute(), nil
	})
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	return router
}

const customPreferenceBody = `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"Vendor 1","profileIdentifier":"com.example.custom.vendor1","domain":"com.example.vendor1","values":{"Enabled":true,"Days":7}}`

func customPreferenceRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/profile-editors/custom-preferences", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	addOnboardingBrowserCredentials(request)
	return request
}

func TestCustomPreferenceRouteDispatchesAfterBrowserBoundary(t *testing.T) {
	t.Parallel()
	service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}}
	router := customPreferenceRouter(t, service)

	noCSRF := customPreferenceRequest(customPreferenceBody)
	noCSRF.Header.Del("X-CSRF-Token")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, noCSRF)
	if response.Code != http.StatusUnauthorized || service.saves != 0 {
		t.Fatalf("no CSRF = %d saves=%d", response.Code, service.saves)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, customPreferenceRequest(customPreferenceBody))
	if response.Code != http.StatusAccepted || service.saves != 1 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("valid request = %d saves=%d body=%s", response.Code, service.saves, response.Body.String())
	}
	if service.last.Domain != "com.example.vendor1" || string(service.last.Values) != `{"Enabled":true,"Days":7}` || service.last.ValueTypes != nil {
		t.Fatalf("dispatched %#v", service.last)
	}
	var decoded profiles.CustomPreferenceSaveResponse
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil || decoded.Domain != "com.example.vendor1" || decoded.Assignment.Source != "raw_upload" {
		t.Fatalf("body=%s err=%v", response.Body.String(), err)
	}
}

func TestD11CustomPreferenceRouteDispatchesTypedValues(t *testing.T) {
	t.Parallel()
	const values = `{"Nested":[{"Date":"2030-01-02T03:04:05Z","Data":"AAEC/w=="},0.0]}`
	const types = `{"/Nested/0/Date":"date","/Nested/0/Data":"data"}`
	prefix, _, _ := strings.Cut(customPreferenceBody, `"values":`)
	body := prefix + `"values":` + values + `,"valueTypes":` + types + `}`
	service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}}
	router := customPreferenceRouter(t, service)

	noCSRF := customPreferenceRequest(body)
	noCSRF.Header.Del("X-CSRF-Token")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, noCSRF)
	if response.Code != http.StatusUnauthorized || service.saves != 0 {
		t.Fatalf("typed request without CSRF: status=%d saves=%d", response.Code, service.saves)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, customPreferenceRequest(body))
	if response.Code != http.StatusAccepted || service.saves != 1 || string(service.last.Values) != values || string(service.last.ValueTypes) != types {
		t.Fatalf("typed request: status=%d saves=%d request=%#v", response.Code, service.saves, service.last)
	}
}

func TestD11CustomPreferenceRouteRejectsMalformedTypeAnnotations(t *testing.T) {
	t.Parallel()
	for name, types := range map[string]string{
		"null":              `null`,
		"array":             `["data"]`,
		"duplicate keys":    `{"/Enabled":"date","/Enabled":"data"}`,
		"invalid Unicode":   `{"/Enabled\uD800":"data"}`,
		"duplicate objects": `{"/Enabled":"date"},"valueTypes":{"/Days":"data"}`,
	} {
		t.Run(name, func(t *testing.T) {
			service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}}
			response := httptest.NewRecorder()
			body := strings.TrimSuffix(customPreferenceBody, "}") + `,"valueTypes":` + types + `}`
			customPreferenceRouter(t, service).ServeHTTP(response, customPreferenceRequest(body))
			if response.Code != http.StatusBadRequest || service.saves != 0 {
				t.Fatalf("status=%d saves=%d body=%s", response.Code, service.saves, response.Body.String())
			}
		})
	}
}

func TestCustomPreferenceRouteRefusesBadRequestsBeforeTheService(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"unknown field":      strings.Replace(customPreferenceBody, `"domain":`, `"route":"declarative","domain":`, 1),
		"missing values":     `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"x","profileIdentifier":"p","domain":"com.example.v"}`,
		"values not object":  strings.Replace(customPreferenceBody, `"values":{"Enabled":true,"Days":7}`, `"values":[1]`, 1),
		"duplicate nested":   strings.Replace(customPreferenceBody, `"Enabled":true`, `"Enabled":true,"Enabled":false`, 1),
		"bad enrolment":      strings.Replace(customPreferenceBody, `33333333-3333-4333-8333-333333333333`, `nope`, 1),
		"empty profile name": strings.Replace(customPreferenceBody, `"profileIdentifier":"com.example.custom.vendor1"`, `"profileIdentifier":""`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}}
			response := httptest.NewRecorder()
			customPreferenceRouter(t, service).ServeHTTP(response, customPreferenceRequest(body))
			if response.Code != http.StatusBadRequest || service.saves != 0 {
				t.Fatalf("status=%d saves=%d body=%s", response.Code, service.saves, response.Body.String())
			}
		})
	}
	short := customPreferenceRequest(customPreferenceBody)
	short.Header.Set("Idempotency-Key", "short")
	service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}}
	response := httptest.NewRecorder()
	customPreferenceRouter(t, service).ServeHTTP(response, short)
	if response.Code != http.StatusBadRequest || service.saves != 0 {
		t.Fatalf("short key status=%d saves=%d", response.Code, service.saves)
	}
}

func TestCustomPreferenceRouteExplainsAppleDomainCollision(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		generated bool
	}{{true}, {false}} {
		service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}, err: &wrapped{inner: &custompref.AppleDomainError{Domain: "com.apple.finder", Generated: tc.generated}}}
		response := httptest.NewRecorder()
		customPreferenceRouter(t, service).ServeHTTP(response, customPreferenceRequest(customPreferenceBody))
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusBadRequest || body["cause"] != "apple-domain" || body["parameter"] != "domain" || body["generatedType"] != tc.generated {
			t.Fatalf("status=%d body=%s err=%v", response.Code, response.Body.String(), err)
		}
	}
	service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}, err: profiles.ErrConflict}
	response := httptest.NewRecorder()
	customPreferenceRouter(t, service).ServeHTTP(response, customPreferenceRequest(customPreferenceBody))
	if response.Code != http.StatusConflict {
		t.Fatalf("conflict status=%d", response.Code)
	}
}

// wrapped mirrors the service, which wraps custompref refusals under
// profiles.ErrInvalidProfile.
type wrapped struct{ inner error }

func (err *wrapped) Error() string {
	return "invalid unsigned configuration profile: " + err.inner.Error()
}
func (err *wrapped) Unwrap() []error { return []error{profiles.ErrInvalidProfile, err.inner} }

func TestCustomPreferenceOpenAPIMatchesMountedRoute(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		service MDMProfileService
		custom  bool
	}{
		{"profiles only", &mdmProfileServiceStub{}, false},
		{"with custom preferences", &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			router, err := NewRouter(RouterConfig{
				ReleaseVersion: "test-release", Ready: endpointLogStreamOpenAPIReadiness{},
				MDMProfiles: &MDMProfileRoutesConfig{Sessions: ownerLogSessions{}, Service: test.service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096},
			})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
			var document struct {
				Paths      map[string]json.RawMessage `json:"paths"`
				Components struct {
					Schemas map[string]json.RawMessage `json:"schemas"`
				} `json:"components"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &document) != nil {
				t.Fatalf("OpenAPI status=%d", response.Code)
			}
			const path = "/api/v1/mdm/profile-editors/custom-preferences"
			mounted := false
			_ = chi.Walk(router.(chi.Routes), func(_ string, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
				mounted = mounted || route == path
				return nil
			})
			_, advertised := document.Paths[path]
			if advertised != test.custom || mounted != test.custom {
				t.Fatalf("advertised=%t mounted=%t want=%t", advertised, mounted, test.custom)
			}
			if !test.custom {
				return
			}
			var schema struct {
				Required             []string        `json:"required"`
				AdditionalProperties *bool           `json:"additionalProperties"`
				Properties           json.RawMessage `json:"properties"`
			}
			if err := json.Unmarshal(document.Components.Schemas["MDMCustomPreferenceSaveRequest"], &schema); err != nil {
				t.Fatal(err)
			}
			if schema.AdditionalProperties == nil || *schema.AdditionalProperties {
				t.Fatal("custom preference request is not closed")
			}
			for _, key := range schema.Required {
				if key == "valueTypes" {
					t.Fatal("type annotations must remain optional for legacy writes")
				}
			}
			var properties struct {
				ValueTypes struct {
					Type                 string                   `json:"type"`
					MinProperties        int                      `json:"minProperties"`
					PropertyNames        struct{ Pattern string } `json:"propertyNames"`
					AdditionalProperties struct {
						Enum []string `json:"enum"`
					} `json:"additionalProperties"`
				} `json:"valueTypes"`
			}
			if err := json.Unmarshal(schema.Properties, &properties); err != nil {
				t.Fatal(err)
			}
			annotation := properties.ValueTypes
			if annotation.Type != "object" || annotation.MinProperties != 1 || annotation.PropertyNames.Pattern != `^/(?:[^~]|~[01])*$` || strings.Join(annotation.AdditionalProperties.Enum, ",") != "date,data" {
				t.Fatalf("missing or incorrect valueTypes contract: %+v", annotation)
			}
		})
	}
}
