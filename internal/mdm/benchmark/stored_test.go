package benchmark

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"
)

// storedV1 is the identity of the frozen v1 golden: what an import stored in the
// first format. Every value below is written out, never taken from what the
// product pins or encodes now, so a later source, attribution, type or format
// cannot change what an earlier import reads as.
const storedV1 = "sha256:ca884036126b9fca904eb9eefc617c06e10f8ca3b003f9e0098a496d4660e359"

func TestStoredReadsTheFrozenV1Golden(t *testing.T) {
	golden := readFixture(t, "stored-v1.golden.json")
	digest := sha256.Sum256(golden)
	if "sha256:"+hex.EncodeToString(digest[:]) != storedV1 {
		t.Fatal("the frozen golden changed")
	}
	revision, err := Stored(storedV1, golden)
	if err != nil || revision.ID() != storedV1 || !bytes.Equal(revision.Canonical(), golden) {
		t.Fatalf("Stored = %v", err)
	}
	if want := (Source{
		Project: "macOS Security Compliance Project", Repository: "https://github.com/usnistgov/macos_security",
		Release: "release_27.1", Commit: "ed2c210123db4fa9a195c0e4b065c7832051d328",
		Baseline: FilePin{Path: "src/mscp/data/baselines/macos/800-53r5_moderate_macos_27.0.yaml", Blob: "f2cced65b14f103ed7aedc775e10b15a00e89a96"},
		Licence: Licence{ID: "CC-BY-4.0", URL: "https://creativecommons.org/licenses/by/4.0/",
			File: FilePin{Path: "LICENSE.md", Blob: "5170c64674bb1e143138e99b8f9af2c97ebb7526"}},
		Credits: FilePin{Path: "README.md", Blob: "a2c98f5dba041194804304a530442501ed9edc0b"},
	}); revision.Source() != want {
		t.Errorf("source = %+v", revision.Source())
	}
	if want := "Rule identifiers selected from the macOS Security Compliance Project, by its contributors as credited in the pinned README.md, used under CC BY 4.0 except as noted in the pinned LICENSE.md. " +
		"BrewMDM selected the identifiers and wrote every mapping, disposition and reason; this adaptation is not a publication of the project or of NIST and implies no endorsement."; revision.Attribution() != want {
		t.Errorf("attribution = %q", revision.Attribution())
	}
	if want := (Baseline{ID: "800-53r5_moderate_macos_27.0", OS: "macOS", Version: "27.0"}); revision.Baseline() != want {
		t.Errorf("baseline = %+v", revision.Baseline())
	}
	if want := (Scope{Kind: "subset", Name: "fixture-anchors"}); revision.Scope() != want {
		t.Errorf("scope = %+v", revision.Scope())
	}
	if want := (consumers{AppleDeviceManagementRevision: "9e7fdbe23990b2551c4b29b39bc8b0de956805eb", PosturePolicies: []policyRef{{ID: "macos", Version: 3}}}); !reflect.DeepEqual(revision.document.Consumers, want) {
		t.Errorf("consumers = %+v", revision.document.Consumers)
	}
	text := func(value string) *string { return &value }
	want := []RevisionRule{
		{
			ID: "os_sip_enable", Path: "src/mscp/data/rules/os/os_sip_enable.yaml", Blob: "a784b7403ef1b57c8e5020553a06025c5c900576",
			CheckID: text("os_sip_enable"), Disposition: "check-only", Reason: "no-supported-setting",
			Posture: &PostureBinding{PolicyID: "macos", PolicyVersion: 3, RuleID: "system-integrity-protection", Fact: "system-integrity-protection-enabled"},
		},
		{
			ID: "system_settings_firewall_enable", Path: "src/mscp/data/rules/system_settings/system_settings_firewall_enable.yaml", Blob: "91f166240f38239759f941c25871a38d97d42e0e",
			CheckID: text("system_settings_firewall_enable"), Disposition: "enforceable", Reason: "validated-setting-and-evidence",
			Configuration: &Configuration{
				Family: "profile", Schema: "com.apple.security.firewall", PayloadType: "com.apple.security.firewall",
				Keys:   []Setting{{Path: "EnableFirewall", Boolean: yes()}},
				Target: Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"},
			},
			Posture: &PostureBinding{PolicyID: "macos", PolicyVersion: 3, RuleID: "firewall", Fact: "firewall-enabled"},
		},
		{
			ID: "system_settings_gatekeeper_identified_developers_allowed", Path: "src/mscp/data/rules/system_settings/system_settings_gatekeeper_identified_developers_allowed.yaml",
			Blob: "964092044f3ca5d2c851d9052c60958cd7b79c76", CheckID: text("system_settings_gatekeeper_identified_developers_allowed"),
			Disposition: "unsupported", Reason: "no-equivalent-evidence", Missing: text("gatekeeper-allowed-app-source-tier"),
		},
	}
	if !reflect.DeepEqual(revision.Rules(), want) {
		t.Errorf("rules = %+v", revision.Rules())
	}
}

// What an import records now can be read back: a new format without its reader
// would leave the imports made in it unreadable.
func TestTheFormatAnImportRecordsHasAReader(t *testing.T) {
	if storedFormats[Format] == nil {
		t.Fatalf("no reader for %s", Format)
	}
	revision := fixtureRevision(t)
	stored, err := Stored(revision.ID(), revision.Canonical())
	if err != nil || !reflect.DeepEqual(stored, revision) {
		t.Fatalf("Stored = %+v, %v", stored, err)
	}
	raw := bytes.Replace(revision.Canonical(), []byte(`"boolean":true`), []byte(`"boolean":null`), 1)
	digest := sha256.Sum256(raw)
	if _, err := Stored("sha256:"+hex.EncodeToString(digest[:]), raw); refusalCode(t, err) != RefusedCandidateEncoding {
		t.Fatalf("a setting with no value = %v", err)
	}
}
