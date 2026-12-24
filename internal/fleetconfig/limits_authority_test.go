package fleetconfig

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
)

// Expectations come from the owning JSON via the public accessor, not from
// copies of its numbers. The bounded sensitivity run also recompiles with
// smaller NEW-registry values, so legacy local literals cannot make it pass.
func TestFleetDisplayLimitsAuthorityPropagation(t *testing.T) {
	bound, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("existing admin authority: name=%d description=%d", bound.DeviceGroupNameUTF8Bytes, bound.DeviceGroupDescriptionUTF8Bytes)
	resource := func(name, description string) Resource {
		spec, _ := json.Marshal(staticSpec{Name: name, Description: description, Members: []string{}})
		return Resource{APIVersion: APIVersion, Kind: "StaticGroup", Key: "group", DesiredState: "present", Spec: spec}
	}
	name := strings.Repeat("n", int(bound.DeviceGroupNameUTF8Bytes))               // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	description := strings.Repeat("d", int(bound.DeviceGroupDescriptionUTF8Bytes)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	if _, _, err := CanonicalizeResource(resource(name, description), Limits{MaximumTargets: 100}); err != nil {
		t.Fatal("owning display boundary refused", err)
	}
	if _, _, err := CanonicalizeResource(resource(name+"n", description), Limits{MaximumTargets: 100}); err == nil {
		t.Error("name bound ignored existing admin authority")
	}
	if _, _, err := CanonicalizeResource(resource(name, description+"d"), Limits{MaximumTargets: 100}); err == nil {
		t.Error("description bound ignored existing admin authority")
	}
	if _, err := DerivePath("StaticGroup", name+"n", "group"); err == nil {
		t.Error("path display ignored existing admin authority")
	}
}

func TestFleetLimitsAuthorityPropagation(t *testing.T) {
	bound, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("resource and transport counts", func(t *testing.T) {
		input := Input{Root: File{Path: "fleet.json"}, Files: []File{}}
		fleet := Fleet{APIVersion: APIVersion, Kind: "Fleet", Instance: "11111111-1111-4111-8111-111111111111", SourceRevision: strings.Repeat("0", int(bound.SourceRevisionHexBytes)), Scope: Scope{Mode: "complete"}, Resources: []ResourceRef{}} // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		request := PlanRequest{Root: TransportFile{Path: "fleet.json", ContentBase64: "e30="}, Files: []TransportFile{}}
		for i := uint64(0); i <= bound.ResourceFiles; i++ {
			key := "a" + strconv.FormatUint(i, 10)
			path := "resources/brewfiles/" + key + ".json"
			raw, _ := json.Marshal(Resource{APIVersion: APIVersion, Kind: "Brewfile", Key: key, DesiredState: "absent"})
			input.Files = append(input.Files, File{Path: path, Content: raw})
			fleet.Resources = append(fleet.Resources, ResourceRef{Path: path, SHA256: hashHex(raw)})
			request.Files = append(request.Files, TransportFile{Path: path, ContentBase64: "e30="})
		}
		input.Root.Content, _ = json.Marshal(fleet)
		if _, err := (Codec{Limits: Limits{MaximumTargets: 100}}).DecodeAndCanonicalize(input); err == nil {
			t.Error("codec ignored resource-files authority")
		}
		raw, _ := json.Marshal(request)
		if _, err := DecodePlanRequest(raw); err == nil {
			t.Fatal("transport ignored resource-files authority")
		}
	})
	t.Run("lexical depth and strings", func(t *testing.T) {
		if _, err := parseJSON([]byte(`"` + strings.Repeat("x", int(bound.GeneralStringUTF8Bytes)+1) + `"`)); err == nil { // #nosec G115 -- limits authorities reject values at or above MaxInt64.
			t.Error("parser ignored string authority")
		}
		raw := strings.Repeat("[", int(bound.JSONDepth)) + "0" + strings.Repeat("]", int(bound.JSONDepth)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		if _, err := parseJSON([]byte(raw)); err == nil {
			t.Fatal("parser ignored depth authority")
		}
	})
	t.Run("structured Brewfile count", func(t *testing.T) {
		entries := make([]brewfile.StructuredEntry, int(bound.BrewfileEntries)+1) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		for i := range entries {
			entries[i] = brewfile.StructuredEntry{Kind: brewfile.KindBrew, Value: "git"}
		}
		if _, err := brewfile.CanonicalizeStructured(entries, false); err == nil {
			t.Fatal("structured seam ignored entries authority before deduplication")
		}
	})
}
