package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	controlsecret "github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocolsecret "github.com/m7kni/brewmdm-protocol/go/endpointsecret"
)

const endpointTestOrigin = "https://control.example.test"

func TestEndpointSecretRefusalNamesTheLinuxTarget(t *testing.T) {
	t.Parallel()
	router := endpointSecretRouter(t, endpointSecretOwnerStub{set: func(controlsecret.SetInput) (controlsecret.View, error) {
		return controlsecret.View{}, fmt.Errorf("%w: %w", controlsecret.ErrConflict, targetplatform.ErrLinux)
	}})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, endpointSecretOwnerRequest(http.MethodPost, "/api/v1/endpoint-secrets", `{"displayName":"Synthetic","environmentVariableName":"BREWMDM_TEST_MARKER","value":"BREWMDM_SYNTHETIC_LINUX_VALUE","targets":{"endpointIds":["77777777-7777-4777-8777-777777777777"],"groupIds":[]}}`))
	var refusal struct{ Error, Cause string }
	if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil {
		t.Fatalf("refusal body %q: %v", response.Body.String(), err)
	}
	if response.Code != http.StatusConflict || refusal.Error != "invalid-state" || refusal.Cause != linuxTargetCause {
		t.Fatalf("refusal = %d %+v, want the Linux reason", response.Code, refusal)
	}
}

type endpointSecretSessions struct{}

func (endpointSecretSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: "22222222-2222-4222-8222-222222222222", UserID: "11111111-1111-4111-8111-111111111111", Scope: auth.GeneralSession}, nil
}

type endpointSecretOwnerStub struct {
	set  func(controlsecret.SetInput) (controlsecret.View, error)
	list func() ([]controlsecret.View, error)
}

func (stub endpointSecretOwnerStub) Set(_ context.Context, _ auth.Session, input controlsecret.SetInput) (controlsecret.View, error) {
	return stub.set(input)
}
func (endpointSecretOwnerStub) Rotate(context.Context, auth.Session, string, string) (controlsecret.View, error) {
	return controlsecret.View{}, nil
}
func (endpointSecretOwnerStub) Delete(context.Context, auth.Session, string) error { return nil }
func (stub endpointSecretOwnerStub) List(context.Context, auth.Session) ([]controlsecret.View, error) {
	return stub.list()
}

func (stub endpointSecretOwnerStub) Detail(context.Context, auth.Session, string) (controlsecret.View, error) {
	items, err := stub.list()
	if err != nil || len(items) == 0 {
		return controlsecret.View{}, err
	}
	return items[0], nil
}

type endpointSecretAgentStub struct{}

func (endpointSecretAgentStub) Deliver(context.Context, string, controlsecret.DeliveryCorrelation) (*protocolsecret.DeliveryV1, error) {
	return nil, nil
}
func (endpointSecretAgentStub) AcceptReceipt(_ context.Context, _ string, receipt protocolsecret.ReceiptV1) (protocolsecret.ReceiptV1, error) {
	return receipt, nil
}

type endpointSecretAuthority struct{}

func (endpointSecretAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "77777777-7777-4777-8777-777777777777", nil
}

func TestEndpointSecretOwnerSurfacesNeverReturnOrReflectAuthoredValue(t *testing.T) {
	t.Parallel()

	marker := "BREWMDM_SYNTHETIC_WRITE_ONLY_MARKER_79"
	revision := "55555555-5555-4555-8555-555555555555"
	view := controlsecret.View{ID: "44444444-4444-4444-8444-444444444444", RevisionID: &revision, DisplayName: "Synthetic test secret", EnvironmentVariableName: "BREWMDM_TEST_MARKER", Targets: controlsecret.Target{EndpointIDs: []string{"77777777-7777-4777-8777-777777777777"}}}
	owner := endpointSecretOwnerStub{
		set: func(input controlsecret.SetInput) (controlsecret.View, error) {
			if input.Value != marker {
				t.Fatalf("Set value = %q, want exact synthetic marker", input.Value)
			}
			return view, nil
		},
		list: func() ([]controlsecret.View, error) { return []controlsecret.View{view}, nil },
	}
	router := endpointSecretRouter(t, owner)
	body := `{"displayName":"Synthetic test secret","environmentVariableName":"BREWMDM_TEST_MARKER","value":"` + marker + `","targets":{"endpointIds":["77777777-7777-4777-8777-777777777777"],"groupIds":[]}}`

	for _, request := range []*http.Request{
		endpointSecretOwnerRequest(http.MethodPost, "/api/v1/endpoint-secrets", body),
		endpointSecretOwnerRequest(http.MethodGet, "/api/v1/endpoint-secrets", ""),
		endpointSecretOwnerRequest(http.MethodGet, "/api/v1/endpoint-secrets/"+view.ID, ""),
	} {
		if request.Method == http.MethodGet {
			request.Body = nil
			request.Header.Del("Content-Type")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != map[string]int{http.MethodPost: http.StatusCreated, http.MethodGet: http.StatusOK}[request.Method] {
			t.Fatalf("%s response = %d body=%s", request.Method, response.Code, response.Body.String())
		}
		if strings.Contains(response.Body.String(), marker) || strings.Contains(response.Body.String(), `"value"`) || strings.Contains(response.Body.String(), `"ciphertext"`) {
			t.Fatalf("%s owner response exposed secret material: %s", request.Method, response.Body.String())
		}
	}

	owner.set = func(controlsecret.SetInput) (controlsecret.View, error) {
		return controlsecret.View{}, controlsecret.ErrConflict
	}
	errorRouter := endpointSecretRouter(t, owner)
	response := httptest.NewRecorder()
	errorRouter.ServeHTTP(response, endpointSecretOwnerRequest(http.MethodPost, "/api/v1/endpoint-secrets", body))
	if response.Code != http.StatusConflict || strings.Contains(response.Body.String(), marker) {
		t.Fatalf("error response reflected secret: status=%d body=%s", response.Code, response.Body.String())
	}
}

// The console shows a cause only when it is one line of at most 240 characters,
// so the longest group name must still fit, however far quoting expands it.
func TestEndpointSecretRefusalNamesTheAgentRollout(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	marker := "BREWMDM_SYNTHETIC_WRITE_ONLY_MARKER_4409"
	for label, unit := range map[string]string{"plain": "g", "backslashes": `\`, "quotes": `"`} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			var builder strings.Builder
			for range limits.DeviceGroupNameUTF8Bytes {
				builder.WriteString(unit)
			}
			name := builder.String()
			router := endpointSecretRouter(t, endpointSecretOwnerStub{set: func(controlsecret.SetInput) (controlsecret.View, error) {
				return controlsecret.View{}, controlsecret.AgentRolloutTargetError{Rollout: name}
			}})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, endpointSecretOwnerRequest(http.MethodPost, "/api/v1/endpoint-secrets", `{"displayName":"Synthetic","environmentVariableName":"BREWMDM_TEST_MARKER","value":"`+marker+`","targets":{"endpointIds":[],"groupIds":["77777777-7777-4777-8777-777777777777"]}}`))
			var refusal struct {
				Error, Cause string
			}
			if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil {
				t.Fatalf("refusal body %q: %v", response.Body.String(), err)
			}
			// A name that fits is given whole; a longer one keeps its start.
			named := strconv.Quote(name)
			if unit != "g" {
				named = strings.TrimSuffix(strconv.Quote(strings.Repeat(unit, 16)), `"`)
			}
			if response.Code != http.StatusConflict || refusal.Error != "agent-rollout-target" || !strings.Contains(refusal.Cause, named) || !strings.HasSuffix(refusal.Cause, "choose another group.") || len(refusal.Cause) > 240 || strings.Contains(refusal.Cause, "\n") {
				t.Fatalf("refusal = %d %+v, want a one-line conflict naming the rollout", response.Code, refusal)
			}
			if strings.Contains(response.Body.String(), marker) {
				t.Fatal("refusal reflected the secret value")
			}
		})
	}
}

func TestEndpointSecretOwnerEmptyListReturnsArray(t *testing.T) {
	t.Parallel()
	router := endpointSecretRouter(t, endpointSecretOwnerStub{
		list: func() ([]controlsecret.View, error) { return nil, nil },
	})
	request := endpointSecretOwnerRequest(http.MethodGet, "/api/v1/endpoint-secrets", "")
	request.Body = nil
	request.Header.Del("Content-Type")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != `{"items":[]}`+"\n" {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
}

func TestEndpointSecretOpenAPIEnumeratesWriteOnlyOwnerConsoleAndExportSurfaces(t *testing.T) {
	t.Parallel()

	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addEndpointSecretOpenAPI(document, &EndpointSecretRoutesConfig{})
	addExportOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/endpoint-secrets", "/api/v1/endpoint-secrets/{secretId}/rotate", "/api/v1/endpoint-secrets/{secretId}", "/api/v1/exports", "/api/v1/exports/{exportID}/{format}"} {
		encoded, err := json.Marshal(paths[path])
		if err != nil {
			t.Fatal(err)
		}
		if path != "/api/v1/endpoint-secrets" && path != "/api/v1/endpoint-secrets/{secretId}/rotate" && bytes.Contains(encoded, []byte(`"value"`)) {
			t.Fatalf("read/delete/export surface %s advertises a value: %s", path, encoded)
		}
		if bytes.Contains(encoded, []byte("ciphertext")) || bytes.Contains(encoded, []byte("wrappedValue")) {
			t.Fatalf("owner/export surface %s advertises stored material: %s", path, encoded)
		}
	}
	detail := paths["/api/v1/endpoint-secrets/{secretId}"].(map[string]any)
	if detail["get"] == nil {
		t.Fatal("metadata detail GET is missing from OpenAPI")
	}
	base := paths["/api/v1/endpoint-secrets"].(map[string]any)
	getJSON, _ := json.Marshal(base["get"])
	if bytes.Contains(getJSON, []byte(`"value"`)) {
		t.Fatalf("owner list OpenAPI advertises a value: %s", getJSON)
	}
}

func endpointSecretRouter(t *testing.T, owner endpointSecretOwnerStub) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountEndpointSecretRoutes(router, &EndpointSecretRoutesConfig{Sessions: endpointSecretSessions{}, Owner: owner, Agent: endpointSecretAgentStub{}, AgentAuthority: endpointSecretAuthority{}, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	return router
}

func endpointSecretOwnerRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally script-readable.
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Origin", endpointTestOrigin)
	request.Header.Set("Content-Type", "application/json")
	return request
}
