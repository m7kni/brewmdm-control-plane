package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Every named payload refusal is a 400 that matches the published contract, and
// the contract takes no other cause, member or device-reported reason.
func TestMDMDeclarationPayloadRefusalMatchesPublishedContract(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/api/v1/mdm/declarations", "/api/v1/mdm/declarations/assignments", "/api/v1/mdm/enrolments/{enrolmentId}/declarative-management"} {
		t.Run(path, func(t *testing.T) {
			compiled := compileDeclarationBadRequestSchema(t, path)
			for _, refused := range []struct {
				keyPath, parameter string
				reason             string
			}{
				{"ManifestURL", "ManifestURL", mdmschema.PayloadKeyRequired},
				{"ManagedBookmarks.0.Bookmarks.0.Folder.1.Title", "ManagedBookmarks.0.Bookmarks.0.Folder.1.Title", mdmschema.PayloadValueType},
				{"InstallBehavior.Install", "InstallBehavior.Install", mdmschema.PayloadValueRefused},
				{"ManagedBookmarks.0.Colour", "ManagedBookmarks.0.Colour", mdmschema.PayloadKeyUnknown},
				{"Privacy.PermissionDefaults.https://example.test.Camera", "", mdmschema.PayloadCondition},
				{strings.Repeat("k", 5000), "", mdmschema.PayloadValueType},
				{"Allowed.DeniedBinaries.0.TeamID", "Allowed.DeniedBinaries.0.TeamID", mdmschema.PayloadAgentDenied},
				{"Allowed.DeniedBinaries.1.CDHash", "Allowed.DeniedBinaries.1.CDHash", mdmschema.PayloadAgentIdentity},
				{"Allowed.AllowedBinaries", "Allowed.AllowedBinaries", mdmschema.PayloadAgentNotAllowed},
			} {
				err := errors.Join(declarative.ErrOperatorInvalidRequest, fmt.Errorf("private: %w", &mdmschema.PayloadError{Path: refused.keyPath, KeyPath: refused.keyPath, Reason: refused.reason}))
				response := httptest.NewRecorder()
				(mdmDeclarationRoutes{}).writeResult(response, declarative.OperatorResult{}, err)
				var value map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
					t.Fatal(err)
				}
				parameter, _ := value["parameter"].(string)
				if response.Code != 400 || value["cause"] != refused.reason || parameter != refused.parameter || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), "private") {
					t.Fatalf("refusal %s = %d %s", refused.reason, response.Code, response.Body)
				}
				if err := compiled.Validate(value); err != nil {
					t.Errorf("actual refusal %s violates the published contract: %v", response.Body, err)
				}
				stored := map[string]any{"declarationIdentifier": "com.example.stored"}
				for key, item := range value {
					stored[key] = item
				}
				if err := compiled.Validate(stored); err != nil {
					t.Errorf("a stored refusal violates the published contract: %v", err)
				}
				for name, change := range map[string]func(map[string]any){
					"device reason":    func(m map[string]any) { m["cause"] = "Error.ConfigurationIsInvalid" },
					"unknown member":   func(m map[string]any) { m["value"] = "x" },
					"retryable":        func(m map[string]any) { m["retryable"] = true },
					"unsafe parameter": func(m map[string]any) { m["parameter"] = "bad key" },
				} {
					altered := map[string]any{}
					for key, item := range value {
						altered[key] = item
					}
					change(altered)
					if err := compiled.Validate(altered); err == nil {
						t.Errorf("closed refusal accepted %s: %+v", name, altered)
					}
				}
			}
		})
	}
}
