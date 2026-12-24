package mdmcommandsuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
)

func TestMDMSettingsCommandsOptionalRouterWiring(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := settingsCommandsRouter(t)
	routes := &httpapi.MDMSettingsCommandsRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: settings.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin}
	for _, enabled := range []bool{false, true} {
		config := httpapi.RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}}
		if enabled {
			config.MDMSettingsCommands = routes
		}
		router, err := httpapi.NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		response := settingsSend(router, token, csrf, settingsTestBody, "settings-full-router-key-0001")
		want := 404
		if enabled {
			want = 202
		}
		if response.Code != want {
			t.Fatalf("enabled=%v status=%d %s", enabled, response.Code, response.Body.String())
		}
		document := httptest.NewRecorder()
		router.ServeHTTP(document, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
		if document.Code != 200 {
			t.Fatalf("OpenAPI status=%d", document.Code)
		}
		var body struct {
			Paths map[string]json.RawMessage `json:"paths"`
		}
		if err = json.Unmarshal(document.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		_, present := body.Paths["/api/v1/mdm/enrolments/{enrolmentId}/settings-commands"]
		if present != enabled {
			t.Fatalf("OpenAPI path present=%v enabled=%v", present, enabled)
		}
	}
	assertSettingsEffects(t, h, 1)
}
