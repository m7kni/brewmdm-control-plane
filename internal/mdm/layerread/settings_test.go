package layerread

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSettingsUseAcceptedLayerAndSuppressedValue(t *testing.T) {
	lower := settingClaim{requirement: Requirement{Name: "Baseline", Group: "Staff", Value: json.RawMessage("false")}, suppressed: true}
	higher := settingClaim{requirement: Requirement{Name: "Exception", Group: "Engineering", Value: json.RawMessage("true")}, winner: "group"}
	row := resolveSetting("com.apple.applicationaccess/allowCamera", []settingClaim{lower, higher})
	if row.Required == nil || row.Required.Group != "Engineering" || string(row.Required.Value) != "true" || len(row.Others) != 1 || row.Others[0].Group != "Staff" || string(row.Others[0].Value) != "false" || !strings.Contains(row.Rule, "highest-priority") {
		t.Fatalf("group precedence %+v", row)
	}
	lower.suppressed = false
	row = resolveSetting("com.apple.applicationaccess/allowCamera", []settingClaim{lower, higher})
	if row.Required != nil || len(row.Others) != 2 || !strings.Contains(row.Rule, "not confirmed") {
		t.Fatalf("unproven winner %+v", row)
	}
}
