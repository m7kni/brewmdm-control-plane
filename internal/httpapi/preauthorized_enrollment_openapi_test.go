package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type preauthorizedEnrollmentRouterReady struct{}

func (preauthorizedEnrollmentRouterReady) Ready(context.Context) error { return nil }

func TestPreauthorizedEnrollmentRouterAndOpenAPIAgree(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	newConfig := func(service *preauthorizedEnrollmentServiceStub) RouterConfig {
		return RouterConfig{
			ReleaseVersion: "test", Ready: preauthorizedEnrollmentRouterReady{},
			PreauthorizedEnrollment: &PreauthorizedEnrollmentRoutesConfig{
				Sessions: preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return validSession, nil
				}),
				Service: service, ExpectedOrigin: preauthorizedEnrollmentTestOrigin,
			},
		}
	}
	service := &preauthorizedEnrollmentServiceStub{}
	router, err := NewRouter(newConfig(service))
	if err != nil {
		t.Fatalf("NewRouter(configured): %v", err)
	}
	for _, candidate := range []struct {
		name, method, path, body string
		want                     int
	}{
		{name: "mint", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: preauthorizedMintBody(), want: http.StatusUnauthorized},
		{name: "list", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations", want: http.StatusUnauthorized},
		{name: "revoke", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations/33333333-3333-4333-8333-333333333333/revoke", body: `{}`, want: http.StatusUnauthorized},
		{name: "wrong method", method: http.MethodPut, path: "/api/v1/device-enrollment/preauthorizations", want: http.StatusMethodNotAllowed},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := preauthorizedEnrollmentRequest(candidate.method, candidate.path, candidate.body)
			request.Header.Del("Cookie")
			request.Header.Del("X-CSRF-Token")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.want {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body, candidate.want)
			}
			if candidate.want >= 400 && response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control=%q, want no-store", response.Header().Get("Cache-Control"))
			}
		})
	}

	document := fetchOpenAPIDocument(t, router)
	paths := document["paths"].(map[string]any)
	collection, ok := paths["/api/v1/device-enrollment/preauthorizations"].(map[string]any)
	if !ok {
		t.Fatal("configured OpenAPI is missing preauthorization collection path")
	}
	revokePath, ok := paths["/api/v1/device-enrollment/preauthorizations/{authorizationId}/revoke"].(map[string]any)
	if !ok {
		t.Fatal("configured OpenAPI is missing preauthorization revoke path")
	}
	for _, method := range []string{"get", "post", "head"} {
		if _, ok := collection[method]; !ok {
			t.Fatalf("collection OpenAPI is missing %s", method)
		}
	}
	if _, ok := revokePath["post"]; !ok {
		t.Fatal("revoke OpenAPI is missing post")
	}
	if _, ok := revokePath["head"]; !ok {
		t.Fatal("revoke OpenAPI is missing explicit unsupported HEAD")
	}

	t.Run("mint-openapi-headers", func(t *testing.T) {
		assertOpenAPIOperationParameters(t, collection["post"].(map[string]any), []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token", "Content-Type", "Content-Encoding"})
	})
	assertOpenAPIOperationParameters(t, collection["get"].(map[string]any), []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token", "Content-Type", "Content-Encoding", "Idempotency-Key", "limit", "afterAuthorizationId", "state", "targetGroupId"})
	for _, raw := range collection["get"].(map[string]any)["parameters"].([]any) {
		parameter := raw.(map[string]any)
		if parameter["name"] == "Origin" && parameter["required"] != false {
			t.Fatalf("GET Origin required=%v, want false", parameter["required"])
		}
	}
	assertOpenAPIOperationParameters(t, revokePath["post"].(map[string]any), []string{"authorizationId", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token", "Content-Type", "Content-Encoding", "Idempotency-Key"})
	assertOpenAPIResponseStatuses(t, collection["post"].(map[string]any), []string{"201", "400", "401", "403", "404", "503"})
	assertOpenAPIResponseStatuses(t, collection["get"].(map[string]any), []string{"200", "400", "401", "403", "503"})
	assertOpenAPIResponseStatuses(t, revokePath["post"].(map[string]any), []string{"200", "400", "401", "403", "404", "409", "503"})
	components := document["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	for _, name := range []string{"PreauthorizedEnrollmentMintRequest", "PreauthorizedEnrollmentMintAuthorization", "PreauthorizedEnrollmentAuthorization", "PreauthorizedEnrollmentMintResponse", "PreauthorizedEnrollmentListResponse", "PreauthorizedEnrollmentRevokeResponse"} {
		if _, ok := schemas[name]; !ok {
			t.Fatalf("configured OpenAPI is missing schema %s", name)
		}
	}
	listSchema := schemas["PreauthorizedEnrollmentAuthorization"].(map[string]any)
	listProperties := listSchema["properties"].(map[string]any)
	for _, required := range []string{"mintBatchId", "batchSize", "targetGroupName"} {
		if _, ok := listProperties[required]; !ok {
			t.Fatalf("list schema omits %q", required)
		}
	}
	for _, forbidden := range []string{"capability", "lookupMac", "lookupKeyVersion", "requestFingerprint", "boundAt", "instanceId"} {
		if _, ok := listProperties[forbidden]; ok {
			t.Fatalf("list schema exposes forbidden field %q", forbidden)
		}
	}
	mintSchema := schemas["PreauthorizedEnrollmentMintAuthorization"].(map[string]any)
	mintProperties := mintSchema["properties"].(map[string]any)
	if _, ok := mintProperties["capability"]; !ok {
		t.Fatal("mint schema omits one-time capability")
	}
	instanceID, _ := mintProperties["instanceId"].(map[string]any)
	if instanceID["type"] != "string" || instanceID["format"] != "uuid" || !slices.Contains(mintSchema["required"].([]any), any("instanceId")) {
		t.Error("mint schema must require a UUID instanceId")
	}
	mintRequest := schemas["PreauthorizedEnrollmentMintRequest"].(map[string]any)
	if _, ok := mintRequest["properties"].(map[string]any)["instanceId"]; ok {
		t.Error("mint request must not accept an instanceId")
	}
	listResponseSchema := schemas["PreauthorizedEnrollmentListResponse"].(map[string]any)
	if _, ok := listResponseSchema["properties"].(map[string]any)["total"]; !ok {
		t.Fatal("list response schema omits total")
	}
	for _, operation := range []map[string]any{collection["post"].(map[string]any), collection["get"].(map[string]any), revokePath["post"].(map[string]any)} {
		for _, response := range operation["responses"].(map[string]any) {
			response := response.(map[string]any)
			content, ok := response["content"].(map[string]any)
			if !ok {
				continue
			}
			schema, ok := content["application/json"].(map[string]any)["schema"].(map[string]any)
			if !ok || schema["properties"] == nil {
				continue
			}
			properties := schema["properties"].(map[string]any)
			if _, isError := properties["error"]; isError {
				if _, ok := properties["parameter"]; !ok {
					t.Fatal("error schema omits optional parameter")
				}
			}
		}
	}

	nilRouter, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: preauthorizedEnrollmentRouterReady{}})
	if err != nil {
		t.Fatalf("NewRouter(nil): %v", err)
	}
	nilRequest := preauthorizedEnrollmentRequest(http.MethodGet, "/api/v1/device-enrollment/preauthorizations", "")
	nilResponse := httptest.NewRecorder()
	nilRouter.ServeHTTP(nilResponse, nilRequest)
	if nilResponse.Code != http.StatusNotFound {
		t.Fatalf("nil config mounted preauthorization route: status=%d body=%s", nilResponse.Code, nilResponse.Body)
	}
	nilDocument := fetchOpenAPIDocument(t, nilRouter)
	nilPaths := nilDocument["paths"].(map[string]any)
	if _, ok := nilPaths["/api/v1/device-enrollment/preauthorizations"]; ok {
		t.Fatal("nil config advertised preauthorization collection path")
	}
	if _, ok := nilPaths["/api/v1/device-enrollment/preauthorizations/{authorizationId}/revoke"]; ok {
		t.Fatal("nil config advertised preauthorization revoke path")
	}
	if components, ok := nilDocument["components"].(map[string]any); ok {
		if schemas, ok := components["schemas"].(map[string]any); ok {
			if _, ok := schemas["PreauthorizedEnrollmentAuthorization"]; ok {
				t.Fatal("nil config advertised preauthorization schemas")
			}
		}
	}
}

func fetchOpenAPIDocument(t *testing.T, router http.Handler) map[string]any {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status=%d body=%s", response.Code, response.Body)
	}
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	return document
}

func assertOpenAPIOperationParameters(t *testing.T, operation map[string]any, want []string) {
	t.Helper()
	parameters, ok := operation["parameters"].([]any)
	if !ok {
		t.Fatalf("operation parameters=%#v", operation["parameters"])
	}
	seen := make(map[string]bool, len(parameters))
	for _, raw := range parameters {
		parameter := raw.(map[string]any)
		seen[parameter["name"].(string)] = true
	}
	for _, name := range want {
		if !seen[name] {
			t.Fatalf("operation parameters=%v missing %q", seen, name)
		}
	}
	if len(seen) != len(want) {
		t.Fatalf("operation parameters=%v, want exactly %v", seen, want)
	}
}

func assertOpenAPIResponseStatuses(t *testing.T, operation map[string]any, want []string) {
	t.Helper()
	responses, ok := operation["responses"].(map[string]any)
	if !ok {
		t.Fatalf("operation responses=%#v", operation["responses"])
	}
	if len(responses) != len(want) {
		t.Fatalf("response statuses=%v, want=%v", responses, want)
	}
	for _, status := range want {
		if _, ok := responses[status]; !ok {
			t.Fatalf("response statuses=%v missing %s", responses, status)
		}
	}
}
