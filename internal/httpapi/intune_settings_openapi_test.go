package httpapi

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store/externaldevicemetadatadb"
)

func TestServedIntuneOpenAPISeparatesSaveAndDisconnect(t *testing.T) {
	t.Parallel()
	const origin = "https://control.example.test"
	pool := new(pgxpool.Pool) // Serving OpenAPI does not use the database.
	router, err := NewRouter(RouterConfig{
		ReleaseVersion:  "test-release",
		Ready:           ownerBaselineOpenAPIReadiness{},
		BrowserOrigin:   origin,
		BrowserSessions: auth.NewStore(pool),
		RuntimeSettings: &RuntimeSettingsRoutesConfig{
			Sessions:       ownerWaveTwoSessionsStub{},
			Service:        &runtimeSettingsServiceStub{},
			Features:       func(context.Context) []runtimesettings.FeatureStatus { return nil },
			ExpectedOrigin: origin,
			Intune:         new(externaldevicemetadatadb.ConnectionService),
		},
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status = %d, want 200", response.Code)
	}

	type form struct {
		Type                 string                    `json:"type"`
		AdditionalProperties *bool                     `json:"additionalProperties"`
		Required             []string                  `json:"required"`
		Properties           map[string]map[string]any `json:"properties"`
	}
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	var operation struct {
		RequestBody struct {
			Required bool `json:"required"`
			Content  map[string]struct {
				Schema struct {
					OneOf []form `json:"oneOf"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	}
	if err := json.Unmarshal(document.Paths["/api/v1/settings/intune"]["put"], &operation); err != nil {
		t.Fatalf("decode Intune PUT operation: %v", err)
	}
	body := operation.RequestBody
	forms := body.Content["application/json"].Schema.OneOf
	if !body.Required || len(forms) != 2 {
		t.Fatalf("Intune PUT requires a JSON body with two oneOf forms (save and disconnect); required=%t, forms=%d", body.Required, len(forms))
	}

	// Identify the disconnect form by its true flag, not its position in oneOf.
	save, disconnect := forms[0], forms[1]
	if save.Properties["disconnect"]["const"] == true {
		save, disconnect = disconnect, save
	}
	checkForm := func(name string, got form, required, properties []string) {
		t.Helper()
		if got.Type != "object" || got.AdditionalProperties == nil || *got.AdditionalProperties {
			t.Errorf("%s is not a closed object schema", name)
		}
		if !slices.Equal(slices.Sorted(slices.Values(got.Required)), required) {
			t.Errorf("%s required = %v, want %v", name, got.Required, required)
		}
		if keys := slices.Sorted(maps.Keys(got.Properties)); !slices.Equal(keys, properties) {
			t.Errorf("%s properties = %v, want %v", name, keys, properties)
		}
	}
	checkForm("save", save, []string{"cadenceSeconds", "clientId", "clientSecret", "tenantId"},
		[]string{"cadenceSeconds", "clientId", "clientSecret", "disconnect", "expectedConnectionId", "tenantId"})
	checkForm("disconnect", disconnect, []string{"disconnect", "expectedConnectionId"},
		[]string{"disconnect", "expectedConnectionId"})

	if flag := disconnect.Properties["disconnect"]; flag["type"] != "boolean" || flag["const"] != true {
		t.Errorf("disconnect flag = %v, want true only", flag)
	}
	if flag := save.Properties["disconnect"]; !intuneOpenAPIListEquals(flag["type"], "boolean", "null") || !intuneOpenAPIListEquals(flag["enum"], false, nil) {
		t.Errorf("save disconnect flag = %v, want false or null when present", flag)
	}
	if id := save.Properties["expectedConnectionId"]; !intuneOpenAPIListEquals(id["type"], "string", "null") || id["format"] != "uuid" {
		t.Errorf("save expectedConnectionId = %v, want nullable UUID", id)
	}
	for name, id := range map[string]map[string]any{
		"disconnect expectedConnectionId": disconnect.Properties["expectedConnectionId"],
		"save tenantId":                   save.Properties["tenantId"],
		"save clientId":                   save.Properties["clientId"],
	} {
		if id["type"] != "string" || id["format"] != "uuid" {
			t.Errorf("%s = %v, want non-null UUID", name, id)
		}
	}
	if cadence := save.Properties["cadenceSeconds"]; cadence["type"] != "integer" {
		t.Errorf("save cadenceSeconds = %v, want an integer", cadence)
	}
	if secret := save.Properties["clientSecret"]; secret["type"] != "string" || secret["format"] != "password" || secret["writeOnly"] != true {
		t.Error("save clientSecret must be a write-only password string")
	}
}

func intuneOpenAPIListEquals(raw any, want ...any) bool {
	values, ok := raw.([]any)
	if !ok || len(values) != len(want) {
		return false
	}
	for _, value := range want {
		if !slices.Contains(values, value) {
			return false
		}
	}
	return true
}
