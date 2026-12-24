package softwareupdate

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func reportedFacts(values map[string]any) DeviceUpdateFacts {
	document := statusfacts.Unreported()
	report := "c3c53339-70ab-4dd3-bfc9-b63edb962be2"
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	for i := range document.Items {
		item := &document.Items[i]
		if value, exists := values[item.StatusItem]; exists {
			item.State = "reported"
			item.Value, _ = json.Marshal(value)
			item.ReportID = &report
			item.ObservedAt = &at
		}
	}
	return DeviceUpdateFacts{EnrolmentID: "4af116ee-7974-4493-bafb-c8db412fa104", DeviceFacts: document, ReportReceivedAt: map[string]time.Time{report: at}, At: at}
}
func TestRecordedCatalogueRetainsSupplementalAndPairedBuilds(t *testing.T) {
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	facts := reportedFacts(map[string]any{"softwareupdate.device-id": "J700AP", "device.operating-system.version": "26.3.2", "device.operating-system.build-version": "25D2140"})
	releases, err := ApplicableReleases(catalogue, facts, facts.At)
	if err != nil {
		t.Fatal(err)
	}
	supplementalFound := false
	builds := map[string]bool{}
	for _, item := range releases {
		r := item.Release
		if r.ProductVersion == "26.3.2" && r.Build == "25D771400a" {
			supplementalFound = true
			if !item.Available || item.PrerequisiteSatisfied == nil || !*item.PrerequisiteSatisfied || r.ProductVersionExtra == nil || *r.ProductVersionExtra != "(a)" {
				t.Fatalf("lost supplemental applicability/provenance: %+v", item)
			}
		}
		if r.ProductVersion == "27.0.1" && r.PrerequisiteBuild == nil {
			builds[r.Build] = true
		}
	}
	if !supplementalFound {
		t.Fatal("recorded macOS supplemental release was dropped")
	}
	if !builds["26A434"] || !builds["26A5434"] {
		t.Fatalf("paired ordinary builds were collapsed: %v", builds)
	}
}

// This is the lossless recorded public GDMF capture, not a device status capture.
func TestRecordedCatalogueMatchRequiresDeviceReceiptProvenance(t *testing.T) {
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	facts := reportedFacts(map[string]any{"softwareupdate.device-id": "J700AP", "device.operating-system.version": "26.3.2", "device.operating-system.build-version": "25D2140"})
	matched, err := ApplicableReleases(catalogue, facts, facts.At)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, release := range matched {
		if release.Release.Build == "25D771400a" && release.Available {
			found = true
		}
	}
	if !found {
		t.Fatal("recorded release did not match reported software-update device ID")
	}
	// A well-formed projection without the immutable original receipt is not
	// current device evidence, even if its board ID happens to match the capture.
	facts.ReportReceivedAt = nil
	if _, err := ApplicableReleases(catalogue, facts, facts.At); err == nil {
		t.Fatal("recorded release matched device evidence without original receipt provenance")
	}
	facts = reportedFacts(map[string]any{"softwareupdate.device-id": "J700AP"})
	facts.EnrolmentID = ""
	if _, err := ApplicableReleases(catalogue, facts, facts.At); err == nil {
		t.Fatal("recorded release matched facts without enrolment provenance")
	}
}

func TestRecordedCatalogueIntegrityAndMatcherBoundaries(t *testing.T) {
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	// Frozen lossless public capture recovered in the source-design lane.
	if len(raw) != 75739 || fmt.Sprintf("%x", sha256.Sum256(raw)) != "1abe103fc215450320d926d360e40e09eed9d87151a096df0983f5d03871b569" {
		t.Fatal("recorded public catalogue bytes changed")
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, device, at, version, build string
		available                        bool
		prerequisite                     *bool
	}{
		{"matching-board-and-base", "J700AP", "2026-09-30T12:00:00Z", "26.3.2", "25D2140", true, pointer(true)},
		{"unsupported-board", "VMA2MACOSAP", "2026-09-30T12:00:00Z", "26.3.2", "25D2140", false, pointer(true)},
		{"wrong-base-build", "J700AP", "2026-09-30T12:00:00Z", "26.3.2", "25D2141", true, pointer(false)},
		{"wrong-base-version", "J700AP", "2026-09-30T12:00:00Z", "26.3.1", "25D2140", true, pointer(false)},
		{"missing-base-evidence", "J700AP", "2026-09-30T12:00:00Z", "", "", true, nil},
		{"before-posting", "J700AP", "2026-03-16T23:59:59Z", "26.3.2", "25D2140", false, pointer(true)},
		{"posting-inclusive", "J700AP", "2026-03-17T00:00:00Z", "26.3.2", "25D2140", true, pointer(true)},
		{"last-day", "J700AP", "2026-12-28T23:59:59Z", "26.3.2", "25D2140", true, pointer(true)},
		{"expiration-exclusive", "J700AP", "2026-12-29T00:00:00Z", "26.3.2", "25D2140", false, pointer(true)},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := map[string]any{"softwareupdate.device-id": test.device}
			if test.version != "" {
				values["device.operating-system.version"] = test.version
				values["device.operating-system.build-version"] = test.build
			}
			facts := reportedFacts(values)
			at, err := time.Parse(time.RFC3339, test.at)
			if err != nil {
				t.Fatal(err)
			}
			matched, err := ApplicableReleases(catalogue, facts, at)
			if err != nil {
				t.Fatal(err)
			}
			for _, release := range matched {
				if release.Release.Build != "25D771400a" {
					continue
				}
				if release.Available != test.available || (release.PrerequisiteSatisfied == nil) != (test.prerequisite == nil) || (test.prerequisite != nil && *release.PrerequisiteSatisfied != *test.prerequisite) {
					t.Fatalf("recorded supplemental match: %+v; want available=%v prerequisite=%v", release, test.available, test.prerequisite)
				}
				return
			}
			t.Fatal("recorded supplemental release disappeared")
		})
	}
	// Ordinary VM applicability is independent of the supplemental board ID.
	facts := reportedFacts(map[string]any{"softwareupdate.device-id": "VMA2MACOSAP"})
	matched, err := ApplicableReleases(catalogue, facts, facts.At)
	if err != nil {
		t.Fatal(err)
	}
	ordinary := 0
	for _, release := range matched {
		if release.Release.ProductVersion == "27.0.1" && release.Available && release.Release.PrerequisiteBuild == nil {
			ordinary++
		}
	}
	if ordinary != 2 {
		t.Fatalf("recorded VM matching must retain both ordinary builds, got %d", ordinary)
	}
}

func TestCatalogueApplicabilityUsesOneSourceWitness(t *testing.T) {
	raw := []byte(`{"PublicAssetSets":{"macOS":[{"ProductVersion":"27.0.1","Build":"26A434","PostingDate":"2026-09-01","ExpirationDate":"2026-09-30","SupportedDevices":["MATCH"]}]},"AssetSets":{"macOS":[{"ProductVersion":"27.0.1","Build":"26A434","PostingDate":"2026-09-01","ExpirationDate":"2026-12-01","SupportedDevices":["OTHER"]}]}}`)
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	facts := reportedFacts(map[string]any{"softwareupdate.device-id": "MATCH"})
	got, err := ApplicableReleases(catalogue, facts, facts.At)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Available {
		t.Fatalf("combined expired membership with another source's window: %+v", got)
	}
	earlier := facts.At.AddDate(0, 0, -1)
	got, err = ApplicableReleases(catalogue, facts, earlier)
	if err != nil || !got[0].Available {
		t.Fatalf("same witness unavailable before expiry: %+v %v", got, err)
	}
	facts = reportedFacts(map[string]any{})
	if _, err := ApplicableReleases(catalogue, facts, earlier); err == nil {
		t.Fatal("missing device identity became known applicability")
	}
}
func TestCatalogueRejectsMalformedConsumedMacOSButPreservesOtherPlatforms(t *testing.T) {
	for _, raw := range []string{
		`{"PublicAssetSets":{"macOS":null}}`,
		`{"PublicAssetSets":{"macOS":[{"ProductVersion":"27.0.1","Build":"B","PostingDate":"2026-02-30","ExpirationDate":"2026-12-01","SupportedDevices":["D"]}]}}`,
		`{"PublicBackgroundSecurityImprovements":{"macOS":[{"ProductVersion":"27.0.1","Build":"B","PostingDate":"2026-09-01","ExpirationDate":"2026-12-01","SupportedDevices":["D"]}]}}`,
	} {
		if _, err := ParseCatalogue([]byte(raw)); err == nil {
			t.Fatalf("malformed consumed catalogue accepted: %s", raw)
		}
	}
	raw := []byte(`{"PublicAssetSets":{"iOS":{"future":"extension"},"macOS":[{"ProductVersion":"27.0.1","Build":"B","PostingDate":"2026-09-01","ExpirationDate":"2026-12-01","SupportedDevices":["D"]}]},"FutureExtension":true}`)
	if _, err := ParseCatalogue(raw); err != nil {
		t.Fatal(err)
	}
}
