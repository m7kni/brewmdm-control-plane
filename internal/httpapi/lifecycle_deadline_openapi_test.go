package httpapi

import "testing"

func TestLifecycleDeadlineOpenAPIDescribesUnknownEvidenceSeparately(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addLifecycleDeadlineOpenAPI(document)
	paths := document["paths"].(map[string]any)
	if paths["/api/v1/inventory/homebrew/lifecycle-deadlines"] == nil {
		t.Fatal("lifecycle deadline path is missing")
	}
	_, schemas := openAPIComponents(document)
	report := schemas["HomebrewLifecycleDeadlineReportV1"].(map[string]any)
	if report["additionalProperties"] != false {
		t.Fatalf("report must be closed: %#v", report)
	}
	drift := report["properties"].(map[string]any)["prefixDrift"].(map[string]any)
	properties := drift["properties"].(map[string]any)
	if drift["additionalProperties"] != false || properties["status"].(map[string]any)["const"] != "supported" || properties["affectedDevices"] == nil || properties["unknownDevices"] == nil || properties["truncated"] == nil {
		t.Fatalf("prefix drift must be the closed supported classifier shape: %#v", drift)
	}
	row := properties["affectedDevices"].(map[string]any)["items"].(map[string]any)
	observation := row["properties"].(map[string]any)["observation"].(map[string]any)["oneOf"].([]map[string]any)[0]
	pair := observation["properties"].(map[string]any)["homebrewPrefixObservations"].(map[string]any)
	required := observation["required"]
	if pair["additionalProperties"] != false || len(pair["required"].([]string)) != 2 {
		t.Fatalf("prefix pair must be the closed two-key object: %#v", pair)
	}
	for _, key := range required.([]string) {
		if key == "homebrewPrefixObservations" {
			t.Fatal("an omitted pair must stay omitted, not required")
		}
	}
}
