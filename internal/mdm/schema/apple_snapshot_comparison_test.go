package schema_test

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- Git blob IDs, not a cryptographic security check.
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	appleReleaseLabel = "27.2-release"
	appleSeedLabel    = "27.3-seed-2"
	appleReleasePin   = "9e7fdbe23990b2551c4b29b39bc8b0de956805eb"
	appleSeedPin      = "df578fcd31a25b1a301599e30ef1e126a8f04448"
	appleNotice       = "LICENSE.txt"
	appleBatteryState = "declarative/status/device.power.battery-ship-mode.yaml"
	appleBatteryDecl  = "declarative/declarations/configurations/battery.settings.yaml"
	appleSiriDecl     = "declarative/declarations/configurations/siri.settings.yaml"
)

// These fixtures are verbatim blobs from https://github.com/apple/device-management
// at Release-v27.2 and Seed2 (27.3), including each pin's licence. An empty
// blob ID means the path is absent from the upstream tree, not that its rule
// accepts anything.
var appleSnapshotPins = map[string]struct {
	revision string
	blobs    map[string]string
}{
	appleReleaseLabel: {appleReleasePin, map[string]string{
		appleNotice:       "72d6a415f3f873047076bd9394b87f30c42dbaab",
		appleBatteryState: "",
		appleBatteryDecl:  "",
		appleSiriDecl:     "a828f99d257f5162aea7db61bc8415fa64e17801",
	}},
	appleSeedLabel: {appleSeedPin, map[string]string{
		appleNotice:       "72d6a415f3f873047076bd9394b87f30c42dbaab",
		appleBatteryState: "b67aed866548d64178aabee4f48f0f57a780551f",
		appleBatteryDecl:  "da0f0e51552753b9360975e2d40a719af9005a18",
		appleSiriDecl:     "74ae785867c549afe6f09ed708c24c072ffe7130",
	}},
}

type appleSnapshotFinding struct{ Path, Code string }

func TestAppleSnapshotBatteryComparison(t *testing.T) {
	seed := readAppleSnapshotFiles(t, appleSeedLabel)
	release := readAppleSnapshotFiles(t, appleReleaseLabel)

	// Literal answers transcribed from the pinned source, not from the reader.
	for _, tc := range []struct {
		name, source, payload string
		want                  appleSnapshotFinding
	}{
		{"status-normal", appleBatteryState, `{"device":{"power":{"battery-ship-mode":"normal"}}}`, appleSnapshotFinding{}},
		{"status-preparing", appleBatteryState, `{"device":{"power":{"battery-ship-mode":"preparing"}}}`, appleSnapshotFinding{}},
		{"status-shippable", appleBatteryState, `{"device":{"power":{"battery-ship-mode":"shippable"}}}`, appleSnapshotFinding{}},
		{"status-reverting", appleBatteryState, `{"device":{"power":{"battery-ship-mode":"reverting"}}}`, appleSnapshotFinding{}},
		{"status-error", appleBatteryState, `{"device":{"power":{"battery-ship-mode":"error"}}}`, appleSnapshotFinding{}},
		{"status-not-applicable", appleBatteryState, `{"device":{"power":{"battery-ship-mode":"not-applicable"}}}`, appleSnapshotFinding{}},
		{"status-unknown", appleBatteryState, `{"device":{"power":{"battery-ship-mode":"fixture-unknown"}}}`, appleSnapshotFinding{"/device/power/battery-ship-mode", "not-in-enum"}},
		{"status-wrong-type", appleBatteryState, `{"device":{"power":{"battery-ship-mode":true}}}`, appleSnapshotFinding{"/device/power/battery-ship-mode", "wrong-type"}},
		{"status-missing-leaf", appleBatteryState, `{"device":{"power":{}}}`, appleSnapshotFinding{"/device/power/battery-ship-mode", "required-missing"}},
		{"declaration-normal", appleBatteryDecl, `{"Payload":{"ShipMode":"normal"}}`, appleSnapshotFinding{}},
		{"declaration-shippable", appleBatteryDecl, `{"Payload":{"ShipMode":"shippable"}}`, appleSnapshotFinding{}},
		{"declaration-optional", appleBatteryDecl, `{"Payload":{}}`, appleSnapshotFinding{}},
		{"declaration-status-only-value", appleBatteryDecl, `{"Payload":{"ShipMode":"preparing"}}`, appleSnapshotFinding{"/Payload/ShipMode", "not-in-enum"}},
		{"declaration-wrong-type", appleBatteryDecl, `{"Payload":{"ShipMode":true}}`, appleSnapshotFinding{"/Payload/ShipMode", "wrong-type"}},
	} {
		t.Run(appleSeedLabel+"/"+tc.name, func(t *testing.T) {
			assertAppleSnapshotFinding(t, compareAppleBattery(t, appleSeedLabel, appleSeedPin, seed, tc.source, tc.payload), tc.want)
		})
		t.Run(appleReleaseLabel+"/"+tc.name, func(t *testing.T) {
			assertAppleSnapshotFinding(t, compareAppleBattery(t, appleReleaseLabel, appleReleasePin, release, tc.source, tc.payload), appleSnapshotFinding{"/item", "absent-from-snapshot"})
		})
	}

	t.Run("wrong-pin-before-lookup-or-payload", func(t *testing.T) {
		const badPayload = `{"device":{"power":{"battery-ship-mode":true}}}`
		want := appleSnapshotFinding{"/revision", "pin-mismatch"}
		assertAppleSnapshotFinding(t, compareAppleBattery(t, appleSeedLabel, appleReleasePin, release, appleBatteryState, badPayload), want)
		assertAppleSnapshotFinding(t, compareAppleBattery(t, appleSeedLabel, appleReleasePin, seed, appleBatteryState, badPayload), want)
	})
}

func TestAppleSnapshotSiriSharedIPadScopes(t *testing.T) {
	for _, tc := range []struct {
		label, revision string
		want            appleSiriScopes
	}{
		{appleReleaseLabel, appleReleasePin, appleSiriScopes{
			Blob:        "a828f99d257f5162aea7db61bc8415fa64e17801",
			Enrollments: []string{"supervised"},
			Root:        []string{"user"},
			Enabled:     nil,
		}},
		{appleSeedLabel, appleSeedPin, appleSiriScopes{
			Blob:        "74ae785867c549afe6f09ed708c24c072ffe7130",
			Enrollments: []string{"supervised"},
			Root:        []string{"system", "user"},
			Enabled:     []string{"user"},
		}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			files := readAppleSnapshotFiles(t, tc.label)
			assertAppleSnapshotFinding(t, checkAppleSnapshotPin(tc.label, tc.revision, files), appleSnapshotFinding{})
			if got := readAppleSiriScopes(t, files[appleSiriDecl]); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Shared iPad Siri scopes = %+v; want %+v", got, tc.want)
			}
		})
	}
}

func TestAppleSnapshotSyntheticRuleControl(t *testing.T) {
	seed := readAppleSnapshotFiles(t, appleSeedLabel)
	synthetic := maps.Clone(seed)
	synthetic[appleBatteryState] = bytes.Replace(seed[appleBatteryState], []byte("\n  - reverting\n"), []byte("\n  - fixture-only\n"), 1)
	const oldValue = `{"device":{"power":{"battery-ship-mode":"reverting"}}}`
	const newValue = `{"device":{"power":{"battery-ship-mode":"fixture-only"}}}`

	// This separately labelled, in-memory rule is never a pinned snapshot.
	assertAppleSnapshotFinding(t, compareAppleBattery(t, "synthetic", appleSeedPin, synthetic, appleBatteryState, newValue), appleSnapshotFinding{"/revision", "pin-mismatch"})
	assertAppleSnapshotFinding(t, compareAppleBattery(t, appleSeedLabel, appleSeedPin, synthetic, appleBatteryState, newValue), appleSnapshotFinding{"/" + appleBatteryState, "pin-mismatch"})
	t.Run("synthetic-rule-only", func(t *testing.T) {
		assertAppleSnapshotFinding(t, readAppleBatteryFinding(t, appleBatteryState, synthetic[appleBatteryState], oldValue), appleSnapshotFinding{"/device/power/battery-ship-mode", "not-in-enum"})
		assertAppleSnapshotFinding(t, readAppleBatteryFinding(t, appleBatteryState, synthetic[appleBatteryState], newValue), appleSnapshotFinding{})
		assertAppleSnapshotFinding(t, readAppleBatteryFinding(t, appleBatteryDecl, synthetic[appleBatteryDecl], `{"Payload":{"ShipMode":"fixture-only"}}`), appleSnapshotFinding{"/Payload/ShipMode", "not-in-enum"})
	})
	assertAppleSnapshotFinding(t, compareAppleBattery(t, appleSeedLabel, appleSeedPin, seed, appleBatteryState, oldValue), appleSnapshotFinding{})
}

//go:embed testdata/apple-snapshots/27.2-release testdata/apple-snapshots/27.3-seed-2
var appleSnapshotFixtures embed.FS

func readAppleSnapshotFiles(t *testing.T, label string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	for _, path := range []string{appleNotice, appleBatteryState, appleBatteryDecl, appleSiriDecl} {
		data, err := appleSnapshotFixtures.ReadFile("testdata/apple-snapshots/" + label + "/" + path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		files[path] = data
	}
	return files
}

func checkAppleSnapshotPin(label, revision string, files map[string][]byte) appleSnapshotFinding {
	pin, known := appleSnapshotPins[label]
	if !known || revision != pin.revision {
		return appleSnapshotFinding{"/revision", "pin-mismatch"}
	}
	for _, path := range []string{appleNotice, appleBatteryState, appleBatteryDecl, appleSiriDecl} {
		data, present := files[path]
		want := pin.blobs[path]
		if present != (want != "") || (present && appleSnapshotBlobID(data) != want) {
			return appleSnapshotFinding{"/" + path, "pin-mismatch"}
		}
	}
	return appleSnapshotFinding{}
}

func appleSnapshotBlobID(data []byte) string {
	header := fmt.Appendf(nil, "blob %d\x00", len(data))
	sum := sha1.Sum(append(header, data...)) // #nosec G401 -- Git blob IDs are SHA-1 by definition.
	return fmt.Sprintf("%x", sum)
}

func compareAppleBattery(t *testing.T, label, revision string, files map[string][]byte, source, payload string) appleSnapshotFinding {
	t.Helper()
	if finding := checkAppleSnapshotPin(label, revision, files); finding != (appleSnapshotFinding{}) {
		return finding
	}
	data, present := files[source]
	if !present {
		return appleSnapshotFinding{"/item", "absent-from-snapshot"}
	}
	return readAppleBatteryFinding(t, source, data, payload)
}

type appleSnapshotOS struct {
	IOS struct {
		AllowedEnrollments []string `yaml:"allowed-enrollments"`
		SharedIPad         *struct {
			AllowedScopes []string `yaml:"allowed-scopes"`
		} `yaml:"sharedipad"`
	} `yaml:"iOS"`
}

type appleSnapshotKey struct {
	Key         string          `yaml:"key"`
	Type        string          `yaml:"type"`
	Presence    string          `yaml:"presence"`
	RangeList   []string        `yaml:"rangelist"`
	SupportedOS appleSnapshotOS `yaml:"supportedOS"`
}

func readAppleSnapshotRule(t *testing.T, data []byte, id, key string) (appleSnapshotOS, appleSnapshotKey) {
	t.Helper()
	var doc struct {
		Payload struct {
			Declaration string          `yaml:"declarationtype"`
			StatusItem  string          `yaml:"statusitemtype"`
			SupportedOS appleSnapshotOS `yaml:"supportedOS"`
		} `yaml:"payload"`
		Keys []appleSnapshotKey `yaml:"payloadkeys"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("read Apple rule %s: %v", id, err)
	}
	if doc.Payload.Declaration != id && doc.Payload.StatusItem != id {
		t.Fatalf("Apple rule identity = (%q, %q); want %q", doc.Payload.Declaration, doc.Payload.StatusItem, id)
	}
	for _, field := range doc.Keys {
		if field.Key == key {
			return doc.Payload.SupportedOS, field
		}
	}
	t.Fatalf("Apple rule %s has no %q key", id, key)
	return appleSnapshotOS{}, appleSnapshotKey{}
}

func readAppleBatteryFinding(t *testing.T, source string, data []byte, payload string) appleSnapshotFinding {
	t.Helper()
	id, key := "device.power.battery-ship-mode", "device.power.battery-ship-mode"
	if source == appleBatteryDecl {
		id, key = "com.apple.configuration.battery.settings", "ShipMode"
	}
	_, rule := readAppleSnapshotRule(t, data, id, key)
	if rule.Type != "<string>" || (rule.Presence != "required" && rule.Presence != "optional") || len(rule.RangeList) == 0 {
		t.Fatalf("Apple rule %s does not describe a required or optional string enum: %+v", id, rule)
	}
	parts := strings.Split(rule.Key, ".")
	if source == appleBatteryDecl {
		parts = []string{"Payload", rule.Key}
	}
	path := "/" + strings.Join(parts, "/")
	var value any
	if err := json.Unmarshal([]byte(payload), &value); err != nil {
		t.Fatalf("invalid JSON in test witness: %v", err)
	}
	for _, part := range parts {
		obj, ok := value.(map[string]any)
		if !ok {
			return appleSnapshotFinding{path, "wrong-type"}
		}
		value, ok = obj[part]
		if !ok {
			if rule.Presence == "required" {
				return appleSnapshotFinding{path, "required-missing"}
			}
			return appleSnapshotFinding{}
		}
	}
	text, ok := value.(string)
	if !ok {
		return appleSnapshotFinding{path, "wrong-type"}
	}
	if !slices.Contains(rule.RangeList, text) {
		return appleSnapshotFinding{path, "not-in-enum"}
	}
	return appleSnapshotFinding{}
}

// These are Apple's scope listings, not a device eligibility decision. A nil
// Enabled list means the key makes no separate Shared iPad scope statement.
type appleSiriScopes struct {
	Blob          string
	Enrollments   []string
	Root, Enabled []string
}

func readAppleSiriScopes(t *testing.T, data []byte) appleSiriScopes {
	t.Helper()
	root, enabled := readAppleSnapshotRule(t, data, "com.apple.configuration.siri.settings", "Enabled")
	if root.IOS.SharedIPad == nil {
		t.Fatal("Siri root has no iOS Shared iPad scopes")
	}
	scopes := appleSiriScopes{
		Blob: appleSnapshotBlobID(data), Enrollments: root.IOS.AllowedEnrollments,
		Root: root.IOS.SharedIPad.AllowedScopes,
	}
	if explicit := enabled.SupportedOS.IOS.SharedIPad; explicit != nil {
		scopes.Enabled = explicit.AllowedScopes
	}
	return scopes
}

func assertAppleSnapshotFinding(t *testing.T, got, want appleSnapshotFinding) {
	t.Helper()
	if got != want {
		t.Fatalf("finding = %+v; want %+v", got, want)
	}
}
