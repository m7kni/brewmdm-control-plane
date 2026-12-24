package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
)

func TestMDMApplicationManifestCachePolicy(t *testing.T) {
	t.Parallel()
	const body = `<plist><dict/></plist>`
	for _, tc := range []struct {
		name           string
		standingVendor bool
		cacheControl   string
	}{
		{"ordinary", false, "public, immutable, max-age=31536000"},
		{"standing vendor", true, "no-store"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := mdmApplicationRoutes{config: MDMApplicationRoutesConfig{
				Service: manifestResponseService{response: appinstall.ManifestResponse{
					Body: []byte(body), StandingVendor: tc.standingVendor,
				}},
				ManifestBytes: 1024,
			}}
			params := chi.NewRouteContext()
			params.URLParams.Add("manifestId", "0123456789abcdef0123456789abcdef")
			ctx := context.WithValue(t.Context(), chi.RouteCtxKey, params)
			request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
			response := httptest.NewRecorder()
			routes.manifest(response, request)
			if response.Code != http.StatusOK || response.Body.String() != body {
				t.Fatalf("status = %d, body = %q; want 200 and the stored plist", response.Code, response.Body.String())
			}
			for name, want := range map[string]string{
				"Cache-Control":           tc.cacheControl,
				"Content-Type":            "application/xml; charset=utf-8",
				"X-Content-Type-Options":  "nosniff",
				"Content-Security-Policy": "sandbox; default-src 'none'",
				"Content-Disposition":     `attachment; filename="manifest.plist"`,
			} {
				if got := response.Header().Values(name); len(got) != 1 || got[0] != want {
					t.Errorf("%s = %q, want only %q", name, got, want)
				}
			}
		})
	}
}

type manifestResponseService struct {
	MDMApplicationService
	response appinstall.ManifestResponse
}

func (service manifestResponseService) ReadManifest(context.Context, string) (appinstall.ManifestResponse, error) {
	return service.response, nil
}

func TestMDMApplicationRouteRejectsMalformedManifestIdentifier(t *testing.T) {
	t.Parallel()
	routes := mdmApplicationRoutes{config: MDMApplicationRoutesConfig{ManifestBytes: 1024}}
	request := httptest.NewRequest(http.MethodGet, "https://console.example.test/mdm/v1/applications/not-a-manifest/manifest", nil)
	response := httptest.NewRecorder()
	routes.manifest(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.Code)
	}
}

func TestMDMApplicationStatusOpenAPIOmitsTheDownloadURL(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMApplicationDeliveriesOpenAPI(document)
	status := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMApplicationDelivery"].(map[string]any)
	if _, ok := status["properties"].(map[string]any)["packageUrl"]; ok {
		t.Error("status documents the private package download URL")
	}
	for _, key := range status["required"].([]string) {
		if key == "packageUrl" {
			t.Error("status requires the private package download URL")
		}
	}
}

func TestMDMApplicationStatusOpenAPIFollowsPublishedPageItems(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMApplicationDeliveriesOpenAPI(document)
	status := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMApplicationDeliveries"].(map[string]any)
	items := status["properties"].(map[string]any)["items"].(map[string]any)
	maxItems, err := json.Marshal(items["maxItems"])
	if err != nil || string(maxItems) != strconv.FormatUint(limits.PageItems, 10) {
		t.Fatalf("OpenAPI maxItems = %s (%v); want published pageItems %d", maxItems, err, limits.PageItems)
	}
}

func TestMDMApplicationAgentOpenAPIMatchesTheRouteContract(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMApplicationAgentOpenAPI(document)
	operation := document["paths"].(map[string]any)[mdmApplicationAgentPath].(map[string]any)["post"].(map[string]any)
	if operation["x-capability"] != "software.manage" {
		t.Fatalf("capability = %v", operation["x-capability"])
	}
	// Contract change (#1131): both delivery routes take the same optional,
	// requester-scoped Idempotency-Key, bounded by the published limits.
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	keys := 0
	for _, parameter := range operation["parameters"].([]map[string]any) {
		if parameter["name"] != "Idempotency-Key" {
			continue
		}
		keys++
		schema := parameter["schema"].(map[string]any)
		if parameter["in"] != "header" || parameter["required"] != false || schema["minLength"] != limits.IdempotencyKeyMinimumASCIIBytes || schema["maxLength"] != limits.IdempotencyKeyMaximumASCIIBytes {
			t.Fatalf("Idempotency-Key parameter = %#v; want an optional header within the published bounds", parameter)
		}
	}
	if keys != 1 {
		t.Fatalf("Idempotency-Key documented %d times; want exactly once", keys)
	}
	responses := operation["responses"].(map[string]any)
	for _, status := range []string{"202", "400", "401", "403", "404", "409", "503"} {
		if responses[status] == nil {
			t.Fatalf("status %s is undocumented", status)
		}
	}
	request := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMAgentDeliveryRequest"].(map[string]any)
	required := request["required"].([]string)
	if len(required) != len(mdmApplicationSchema.required) {
		t.Fatalf("documented required fields %v differ from the strict body schema", required)
	}
	properties := request["properties"].(map[string]any)
	for _, name := range required {
		if _, ok := mdmApplicationSchema.fields[name]; !ok || properties[name] == nil {
			t.Fatalf("field %s is not shared by the documented request and the strict body schema", name)
		}
	}
}
