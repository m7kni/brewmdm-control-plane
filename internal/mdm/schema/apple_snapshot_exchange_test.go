package schema_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

const appleExchangeStatusPath = "declarative/status/account.list.exchange.yaml"

// This compares one synthetic status row against Apple's field declarations.
// It does not validate a status report or qualify any device or account action.
func TestAppleSnapshotExchangeProtocolStatus(t *testing.T) {
	for _, pin := range []struct {
		label, revision string
		seed            bool
	}{
		{appleReleaseLabel, appleReleasePin, false},
		{appleSeedLabel, appleSeedPin, true},
	} {
		t.Run(pin.label, func(t *testing.T) {
			data, err := appleSnapshotFixtures.ReadFile("testdata/apple-snapshots/" + pin.label + "/" + appleExchangeStatusPath)
			if err != nil {
				t.Fatal(err)
			}
			assertAppleSnapshotFinding(t, checkAppleExchangeStatusPin(pin.label, pin.revision, data), appleSnapshotFinding{})
			fields := readAppleExchangeStatusRow(t, data)
			for _, tc := range []struct {
				name, row     string
				release, seed appleSnapshotFinding
			}{
				{"legacy", `{"identifier":"fixture-account"}`, appleSnapshotFinding{}, appleSnapshotFinding{}},
				{"missing-identifier", `{}`, appleSnapshotFinding{"/identifier", "required-missing"}, appleSnapshotFinding{"/identifier", "required-missing"}},
				{"eas", `{"identifier":"fixture-account","protocol-type":"EAS"}`, appleSnapshotFinding{"/protocol-type", "not-declared"}, appleSnapshotFinding{}},
				{"ews", `{"identifier":"fixture-account","protocol-type":"EWS"}`, appleSnapshotFinding{"/protocol-type", "not-declared"}, appleSnapshotFinding{}},
				{"graph", `{"identifier":"fixture-account","protocol-type":"Graph"}`, appleSnapshotFinding{"/protocol-type", "not-declared"}, appleSnapshotFinding{}},
				{"not-in-enum", `{"identifier":"fixture-account","protocol-type":"graph"}`, appleSnapshotFinding{"/protocol-type", "not-declared"}, appleSnapshotFinding{"/protocol-type", "not-in-enum"}},
				{"not-a-string", `{"identifier":"fixture-account","protocol-type":true}`, appleSnapshotFinding{"/protocol-type", "not-declared"}, appleSnapshotFinding{"/protocol-type", "wrong-type"}},
				{"null", `{"identifier":"fixture-account","protocol-type":null}`, appleSnapshotFinding{"/protocol-type", "not-declared"}, appleSnapshotFinding{"/protocol-type", "wrong-type"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					want := tc.release
					if pin.seed {
						want = tc.seed
					}
					assertAppleSnapshotFinding(t, admitAppleExchangeProtocolRow(t, fields, tc.row), want)
				})
			}
			if pin.seed {
				t.Run("synthetic-enum-control", func(t *testing.T) {
					synthetic := bytes.Replace(data, []byte("\n      - Graph\n"), []byte("\n      - fixture-only\n"), 1)
					assertAppleSnapshotFinding(t, checkAppleExchangeStatusPin(pin.label, appleReleasePin, synthetic), appleSnapshotFinding{"/revision", "pin-mismatch"})
					wantBlobMismatch := appleSnapshotFinding{"/" + appleExchangeStatusPath, "pin-mismatch"}
					assertAppleSnapshotFinding(t, checkAppleExchangeStatusPin(pin.label, pin.revision, synthetic), wantBlobMismatch)
					assertAppleSnapshotFinding(t, checkAppleExchangeStatusPin(appleReleaseLabel, appleReleasePin, data), wantBlobMismatch)
					control := readAppleExchangeStatusRow(t, synthetic)
					const graph = `{"identifier":"fixture-account","protocol-type":"Graph"}`
					const replacement = `{"identifier":"fixture-account","protocol-type":"fixture-only"}`
					assertAppleSnapshotFinding(t, admitAppleExchangeProtocolRow(t, control, graph), appleSnapshotFinding{"/protocol-type", "not-in-enum"})
					assertAppleSnapshotFinding(t, admitAppleExchangeProtocolRow(t, control, replacement), appleSnapshotFinding{})
					assertAppleSnapshotFinding(t, admitAppleExchangeProtocolRow(t, fields, graph), appleSnapshotFinding{})
					assertAppleSnapshotFinding(t, admitAppleExchangeProtocolRow(t, fields, replacement), appleSnapshotFinding{"/protocol-type", "not-in-enum"})
				})
			}
		})
	}
}

func checkAppleExchangeStatusPin(label, revision string, data []byte) appleSnapshotFinding {
	pin, known := appleSnapshotPins[label]
	if !known || pin.revision != revision {
		return appleSnapshotFinding{"/revision", "pin-mismatch"}
	}
	blobs := map[string]string{
		appleReleaseLabel: "129e46b3d897dcedfc02d59e422a4d6176c8f7de",
		appleSeedLabel:    "b44e48e715ef799421e658c5fa7b7bd78add1186",
	}
	if appleSnapshotBlobID(data) != blobs[label] {
		return appleSnapshotFinding{"/" + appleExchangeStatusPath, "pin-mismatch"}
	}
	return appleSnapshotFinding{}
}

type appleExchangeStatusField struct {
	Key      string                     `yaml:"key"`
	Type     string                     `yaml:"type"`
	Presence string                     `yaml:"presence"`
	Enum     []string                   `yaml:"rangelist"`
	Children []appleExchangeStatusField `yaml:"subkeys"`
}

func readAppleExchangeStatusRow(t *testing.T, data []byte) []appleExchangeStatusField {
	t.Helper()
	const status = "account.list.exchange"
	var doc struct {
		Payload struct {
			Status string `yaml:"statusitemtype"`
		} `yaml:"payload"`
		Fields []appleExchangeStatusField `yaml:"payloadkeys"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Payload.Status != status || len(doc.Fields) != 1 || doc.Fields[0].Key != status || doc.Fields[0].Type != "<array>" {
		t.Fatal("expected the Exchange status array")
	}
	items := doc.Fields[0].Children
	if len(items) != 1 || items[0].Key != "status_value" || items[0].Type != "<dictionary>" {
		t.Fatal("expected the Exchange status row declaration")
	}
	return items[0].Children
}

func admitAppleExchangeProtocolRow(t *testing.T, fields []appleExchangeStatusField, row string) appleSnapshotFinding {
	t.Helper()
	var values map[string]any
	if err := json.Unmarshal([]byte(row), &values); err != nil || values == nil {
		t.Fatalf("expected a JSON object in the status fixture: %v", err)
	}
	for _, key := range []string{"identifier", "protocol-type"} {
		path := "/" + key
		value, present := values[key]
		i := slices.IndexFunc(fields, func(field appleExchangeStatusField) bool { return field.Key == key })
		if i < 0 {
			if present {
				return appleSnapshotFinding{path, "not-declared"}
			}
			continue
		}
		field := fields[i]
		if field.Type != "<string>" || (field.Presence != "required" && field.Presence != "optional") {
			t.Fatalf("expected a required or optional string declaration for %s", key)
		}
		if !present {
			if field.Presence == "required" {
				return appleSnapshotFinding{path, "required-missing"}
			}
			continue
		}
		text, ok := value.(string)
		if !ok {
			return appleSnapshotFinding{path, "wrong-type"}
		}
		if len(field.Enum) > 0 && !slices.Contains(field.Enum, text) {
			return appleSnapshotFinding{path, "not-in-enum"}
		}
	}
	return appleSnapshotFinding{}
}
