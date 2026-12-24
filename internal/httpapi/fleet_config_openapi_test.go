package httpapi

import (
	"encoding/json"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// The embedded authorities, not client constants or a schema snapshot, specify
// these public boundaries. Also run with a Go overlay changing authority bytes
// to detect an independently copied OpenAPI bound.
func TestFleetConfigPublishedLimitsAuthority(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	display, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pppcRequirementBytes, err := adminapi.PPPCCodeRequirementUTF8BytesV1()
	if err != nil {
		t.Fatal(err)
	}
	document := map[string]any{"paths": map[string]any{}}
	if err := AddFleetConfigOpenAPI(document); err != nil {
		t.Fatal(err)
	}
	// Normalize integer representations exactly as the public JSON document does.
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	property := func(schema, field string) map[string]any {
		t.Helper()
		return schemas["FleetConfig"+schema].(map[string]any)["properties"].(map[string]any)[field].(map[string]any)
	}
	pppcService := property("MDMEditorProfileSpec", "pppc")["items"].(map[string]any)
	pppcEntry := pppcService["properties"].(map[string]any)["entries"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	for _, tc := range []struct {
		name, keyword string
		schema        map[string]any
		want          uint64
	}{
		{"files", "maxItems", property("PlanRequest", "files"), limits.ResourceFiles},
		{"plan entries", "maxItems", property("Plan", "entries"), limits.MaximumPlanEntries()},
		{"base64", "maxLength", property("File", "contentBase64"), uint64(limits.FileBase64Bytes())}, // #nosec G115 -- encoded length is non-negative.
		{"name", "maxLength", property("StaticGroupSpec", "name"), display.DeviceGroupNameUTF8Bytes},
		{"description", "maxLength", property("DynamicGroupSpec", "description"), display.DeviceGroupDescriptionUTF8Bytes},
		{"source revision", "maxLength", property("Fleet", "sourceRevision"), limits.SourceRevisionHexBytes},
		{"PPPC requirement", "maxLength", pppcEntry["CodeRequirement"].(map[string]any), uint64(pppcRequirementBytes)},            // #nosec G115 -- PPPC limit is positive.
		{"PPPC requirement bytes", "x-maxUtf8Bytes", pppcEntry["CodeRequirement"].(map[string]any), uint64(pppcRequirementBytes)}, // #nosec G115 -- PPPC limit is positive.
		{"PPPC comment", "maxLength", pppcEntry["Comment"].(map[string]any), limits.GeneralStringUTF8Bytes},
		{"PPPC receiver requirement", "maxLength", pppcEntry["AEReceiverCodeRequirement"].(map[string]any), uint64(pppcRequirementBytes)},            // #nosec G115 -- PPPC limit is positive.
		{"PPPC receiver requirement bytes", "x-maxUtf8Bytes", pppcEntry["AEReceiverCodeRequirement"].(map[string]any), uint64(pppcRequirementBytes)}, // #nosec G115 -- PPPC limit is positive.
	} {
		if got := tc.schema[tc.keyword]; got != float64(tc.want) {
			t.Fatalf("%s %s=%v want authority=%d", tc.name, tc.keyword, got, tc.want)
		}
	}
	// Each registered directory must admit a basename at the authoritative
	// ceiling; the longer dynamic-group prefix must not lose its last byte.
	for _, directory := range []string{"static-groups", "dynamic-groups", "brewfiles"} {
		path := "resources/" + directory + "/" + strings.Repeat("a", int(limits.FilenameSlugASCIIBytes)-len(".json")) + ".json" // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		if maximum := property("File", "path")["maxLength"].(float64); maximum < float64(len(path)) {
			t.Errorf("published path bound %.0f rejects valid %s path of %d bytes", maximum, directory, len(path))
		}
	}
	variant := schemas["FleetConfigResource"].(map[string]any)["oneOf"].([]any)[0].(map[string]any)
	key := variant["properties"].(map[string]any)["key"].(map[string]any)
	if key["maxLength"] != float64(limits.ResourceKeyASCIIBytes) {
		t.Fatal("resource key bound detached from authority")
	}
}
