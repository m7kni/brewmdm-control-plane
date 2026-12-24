package softwareupdate

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// recordFor builds one GDMF release record posted well before the test clock.
func recordFor(version, build, expires string, devices ...string) map[string]any {
	return map[string]any{"ProductVersion": version, "Build": build, "PostingDate": "2026-09-01", "ExpirationDate": expires, "SupportedDevices": devices}
}

func parseSyntheticCatalogue(t *testing.T, public, supplemental []any) Catalogue {
	t.Helper()
	if supplemental == nil {
		supplemental = []any{}
	}
	raw, err := json.Marshal(map[string]any{
		"PublicAssetSets":                      map[string]any{"macOS": public},
		"PublicBackgroundSecurityImprovements": map[string]any{"macOS": supplemental},
	})
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	return catalogue
}

// Owner ruling: Setup Assistant is sent to the LOWEST ordinary release at or
// above the minimum that is offered to this device, so a Mac is never pushed
// further than the minimum requires.
func TestADEMinimumTargetNamesTheLowestQualifyingReleaseForTheDevice(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	const open = "2026-12-29"
	catalogue := parseSyntheticCatalogue(t, []any{
		recordFor("28.0", "27A100", open, "J274AP"),
		recordFor("27.1", "26B100", open, "J274AP"),
		recordFor("27.0.1", "26A434", open, "J274AP"),
		recordFor("27.0", "26A428", open, "J274AP"),
		recordFor("26.9", "25H100", open, "J274AP"),
	}, nil)
	for _, tc := range []struct{ minimum, want string }{
		{"26.0", "26.9"},
		{"27.0", "27.0"},
		{"27.0.1", "27.0.1"},
		{"27.0.2", "27.1"},
		{"27.1", "27.1"},
		{"27.2", "28.0"},
		{"28.0", "28.0"},
	} {
		if got, ok := ADEMinimumTarget(catalogue, "J274AP", tc.minimum, now); !ok || got != tc.want {
			t.Fatalf("minimum %s: got %q,%v want %q", tc.minimum, got, ok, tc.want)
		}
	}
	if got, ok := ADEMinimumTarget(catalogue, "J274AP", "28.0.1", now); ok || got != "" {
		t.Fatalf("nothing at or above 28.0.1 is offered, got %q,%v", got, ok)
	}
	// The minimum itself is a valid target when only higher releases follow it.
	threeOffered := parseSyntheticCatalogue(t, []any{
		recordFor("28.0", "27A100", open, "J274AP"),
		recordFor("27.1", "26B100", open, "J274AP"),
		recordFor("27.0.1", "26A434", open, "J274AP"),
	}, nil)
	if got, ok := ADEMinimumTarget(threeOffered, "J274AP", "27.0", now); !ok || got != "27.0.1" {
		t.Fatalf("27.0.1, 27.1 and 28.0 offered at minimum 27.0: got %q,%v want 27.0.1", got, ok)
	}

	// A lower release that is not offered to this device is skipped, however
	// low it is: it is listed for another board, expired, or not yet posted.
	skipped := parseSyntheticCatalogue(t, []any{
		recordFor("27.0", "26A428", open, "J999AP"),
		recordFor("27.0.1", "26A434", "2026-09-30", "J274AP"),
		map[string]any{"ProductVersion": "27.0.2", "Build": "26A500", "PostingDate": "2026-10-02", "ExpirationDate": open, "SupportedDevices": []string{"J274AP"}},
		recordFor("27.1", "26B100", open, "J274AP"),
		recordFor("28.0", "27A100", open, "J274AP"),
	}, nil)
	if got, ok := ADEMinimumTarget(skipped, "J274AP", "27.0", now); !ok || got != "27.1" {
		t.Fatalf("unoffered lower releases were not skipped: %q,%v", got, ok)
	}
	if got, ok := ADEMinimumTarget(skipped, "J999AP", "27.0", now); !ok || got != "27.0" {
		t.Fatalf("the other board is offered its own lowest release: %q,%v", got, ok)
	}

	// Supplemental and prerequisite-build entries are never a target, even
	// when they are the lowest version at or above the minimum.
	withSupplemental := parseSyntheticCatalogue(t, []any{
		recordFor("27.1", "26B100", open, "J274AP"),
	}, []any{
		func() map[string]any {
			r := recordFor("27.0", "26A428a", open, "J274AP")
			r["ProductVersionExtra"], r["PrerequisiteBuild"] = "(a)", "26A428"
			return r
		}(),
	})
	if got, ok := ADEMinimumTarget(withSupplemental, "J274AP", "27.0", now); !ok || got != "27.1" {
		t.Fatalf("supplemental release ranked: %q,%v", got, ok)
	}
}

func TestADEMinimumTargetOverTheRecordedCatalogueNamesTheLowestOffered(t *testing.T) {
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		device, minimum, want string
		ok                    bool
	}{
		{"J274AP", "27.0", "27.0", true},
		{"VMA2MACOSAP", "27", "27.0", true},
		{"J274AP", "27.0.1", "27.0.1", true},
		{"J274AP", "27.0.2", "", false},
		{"J274AP", "28", "", false},
		// Intel-only board target: the catalogue lists no 27.x for it.
		{"J132AP", "27.0", "", false},
		{"J000AP", "27.0", "", false},
		{"", "27.0", "", false},
		{"J274AP", "", "", false},
		{"J274AP", "27.x", "", false},
	} {
		got, ok := ADEMinimumTarget(catalogue, tc.device, tc.minimum, now)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("ADEMinimumTarget(%q,%q)=%q,%v want %q,%v", tc.device, tc.minimum, got, ok, tc.want, tc.ok)
		}
	}
	// Supplemental (background security) releases are never an enrolment target
	// (26.3.1 is one), so the lowest ordinary release offered is 26.5.2.
	if got, ok := ADEMinimumTarget(catalogue, "J274AP", "26.3.1", now); !ok || got != "26.5.2" {
		t.Fatalf("supplemental release ranked: %q,%v", got, ok)
	}
	// An expired source is not offered.
	if got, ok := ADEMinimumTarget(catalogue, "J274AP", "27.0", time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)); ok || got != "" {
		t.Fatalf("expired release offered: %q", got)
	}
	// A release posted after today is not yet offered.
	if got, ok := ADEMinimumTarget(catalogue, "J274AP", "27.0", time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)); !ok || got != "27.0" {
		t.Fatalf("future posting offered: %q,%v", got, ok)
	}
	if _, ok := ADEMinimumTarget(Catalogue{}, "J274AP", "27.0", now); ok {
		t.Fatal("zero catalogue offered a target")
	}
	if _, ok := ADEMinimumTarget(catalogue, "J274AP", "27.0", time.Time{}); ok {
		t.Fatal("zero clock offered a target")
	}
}
