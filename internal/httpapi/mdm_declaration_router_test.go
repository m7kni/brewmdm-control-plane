package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

type mdmDeclarationRouterReady struct{}

func (mdmDeclarationRouterReady) Ready(context.Context) error { return nil }

func TestMDMDeclarationRouterAndOpenAPIAgree(t *testing.T) {
	t.Parallel()
	paths := []struct {
		path, body string
		want       int
	}{
		{path: "/api/v1/mdm/declarations", body: `{"class":"activation","type":"com.apple.activation.simple","identifier":"com.example.route","payload":"eyJTdGFuZGFyZENvbmZpZ3VyYXRpb25zIjpbXX0=","enrolmentIds":["22222222-2222-4222-8222-222222222222"]}`, want: http.StatusOK},
		{path: "/api/v1/mdm/declarations/assignments", body: `{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222"}`, want: http.StatusOK},
		{path: "/api/v1/mdm/declarations/unassignments", body: `{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222"}`, want: http.StatusOK},
		{path: "/api/v1/mdm/enrolments/22222222-2222-4222-8222-222222222222/declarative-management", body: `{"acknowledgeIrreversible":true}`, want: http.StatusAccepted},
		{path: "/api/v1/mdm/enrolments/22222222-2222-4222-8222-222222222222/declarative-management/sync", body: `{}`, want: http.StatusAccepted},
	}
	validSession := auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}
	for _, scenario := range []struct {
		name       string
		sessions   declarationRouteSessions
		authority  declarationRouteAuthority
		wantStatus int
		wantCalls  int
	}{
		{name: "missing session", sessions: declarationRouteSessions{err: auth.ErrSessionUnavailable}, wantStatus: http.StatusUnauthorized},
		{name: "wrong capability", sessions: declarationRouteSessions{session: validSession}, authority: declarationRouteAuthority{err: declarative.ErrOperatorForbidden}, wantStatus: http.StatusForbidden},
		{name: "valid control", sessions: declarationRouteSessions{session: validSession}, wantStatus: 0, wantCalls: 1},
	} {
		scenario := scenario
		t.Run(scenario.name, func(t *testing.T) {
			for _, test := range paths {
				test := test
				spy := &declarationRouteMutationSpy{}
				status := scenario.wantStatus
				if scenario.name == "valid control" {
					status = test.want
				}
				router, err := NewRouter(RouterConfig{
					ReleaseVersion: "test", Ready: mdmDeclarationRouterReady{},
					MDMDeclarations: &MDMDeclarationRoutesConfig{Sessions: scenario.sessions, Authority: scenario.authority, Service: spy, ExpectedOrigin: "https://control.example.test"},
				})
				if err != nil {
					t.Fatal(err)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, declarationRouteRequest(test.path, test.body))
				if response.Code != status {
					t.Fatalf("%s status=%d body=%s, want %d", test.path, response.Code, response.Body, status)
				}
				calls := spy.save + spy.assign + spy.unassign + spy.enable + spy.sync
				if calls != scenario.wantCalls {
					t.Fatalf("%s mutation calls=%d, want %d", test.path, calls, scenario.wantCalls)
				}
			}
		})
	}

	config := RouterConfig{ReleaseVersion: "test", Ready: mdmDeclarationRouterReady{}, MDMDeclarations: &MDMDeclarationRoutesConfig{
		Sessions: declarationRouteSessions{err: auth.ErrSessionUnavailable}, Authority: declarationRouteAuthority{}, Service: &declarationRouteMutationSpy{}, ExpectedOrigin: "https://control.example.test",
	}}
	router, err := NewRouter(config)
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, declarationRouteRequest(paths[0].path, paths[0].body))
	if response.Code != http.StatusUnauthorized {
		t.Fatal("configured route did not retain authentication refusal")
	}

	openAPIRequest := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
	openAPIResponse := httptest.NewRecorder()
	router.ServeHTTP(openAPIResponse, openAPIRequest)
	if openAPIResponse.Code != http.StatusOK {
		t.Fatalf("openapi status=%d body=%s", openAPIResponse.Code, openAPIResponse.Body)
	}
	var document map[string]any
	if err := json.Unmarshal(openAPIResponse.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode openapi: %v", err)
	}
	openAPIPaths := document["paths"].(map[string]any)
	for _, test := range paths {
		openAPIPath := test.path
		if len(openAPIPath) > len("/api/v1/mdm/enrolments/") && openAPIPath[:len("/api/v1/mdm/enrolments/")] == "/api/v1/mdm/enrolments/" {
			if strings.HasSuffix(openAPIPath, "/declarative-management/sync") {
				openAPIPath = "/api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync"
			} else {
				openAPIPath = "/api/v1/mdm/enrolments/{enrolmentId}/declarative-management"
			}
		}
		pathDocument, ok := openAPIPaths[openAPIPath].(map[string]any)
		if !ok {
			t.Fatalf("openapi missing path %s", test.path)
		}
		if _, ok := pathDocument["post"]; !ok {
			t.Fatalf("openapi missing POST %s", test.path)
		}
	}
	enableOperation := openAPIPaths["/api/v1/mdm/enrolments/{enrolmentId}/declarative-management"].(map[string]any)["post"].(map[string]any)
	parameters := enableOperation["parameters"].([]any)
	var pathParameter bool
	for _, raw := range parameters {
		parameter := raw.(map[string]any)
		if parameter["name"] == "enrolmentId" && parameter["in"] == "path" && parameter["required"] == true {
			pathParameter = true
		}
	}
	if !pathParameter {
		t.Fatal("OpenAPI enable path lacks required enrolmentId parameter")
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"MDMDeclarationSaveRequest", "MDMDeclarationSaveResponse", "MDMDeclarationAssignmentRequest", "MDMDeclarationAssignmentResponse", "MDMDeclarationUnassignmentResponse", "MDMDeclarativeEnableRequest", "MDMDeclarativeEnableResponse", "MDMDeclarativeSyncRequest", "MDMDeclarativeSyncResponse"} {
		if _, ok := schemas[name]; !ok {
			t.Fatalf("openapi missing schema %s", name)
		}
	}

	withoutDeclarations, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmDeclarationRouterReady{}})
	if err != nil {
		t.Fatalf("NewRouter() without MDM declarations error = %v", err)
	}
	request := declarationRouteRequest(paths[0].path, paths[0].body)
	withoutResponse := httptest.NewRecorder()
	withoutDeclarations.ServeHTTP(withoutResponse, request)
	if withoutResponse.Code != http.StatusNotFound {
		t.Fatalf("route present without MDM config: status=%d body=%s", withoutResponse.Code, withoutResponse.Body)
	}
}
