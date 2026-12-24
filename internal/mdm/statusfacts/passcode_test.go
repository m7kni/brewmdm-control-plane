package statusfacts

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The two passcode status items are iOS-only booleans from the pinned Apple
// status schemas (passcode.is-compliant, passcode.is-present). They arrive in
// typed version 4; retained versions 1 to 3 stay byte-for-byte what they were.
func TestPasscodeStatusItemsArriveInTypedVersionFour(t *testing.T) {
	passcode := []string{"passcode.is-compliant", "passcode.is-present"}
	three, err := DefinitionsForVersion(3)
	if err != nil {
		t.Fatal(err)
	}
	for _, definition := range three {
		for _, name := range passcode {
			if definition.Name == name {
				t.Fatalf("immutable version 3 gained %s", name)
			}
		}
	}
	four, err := DefinitionsForVersion(4)
	if err != nil {
		t.Fatalf("version 4 registry: %v", err)
	}
	if len(four) != len(three)+len(passcode) {
		t.Fatalf("version 4 definitions=%d want %d", len(four), len(three)+len(passcode))
	}
	for index, name := range passcode {
		d := four[len(three)+index]
		if d.Name != name || d.Kind != "boolean" || len(d.Enum) != 0 {
			t.Fatalf("definition %d = %+v", index, d)
		}
		if _, known := DefinitionFor(name); !known {
			t.Fatalf("%s is not in the current registry", name)
		}
	}
	if CurrentSchemaVersion < 4 || Unreported().SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("current version = %d", CurrentSchemaVersion)
	}
}

func TestPasscodeFactsUpgradeFromVersionThreeWithoutInventingFreshness(t *testing.T) {
	three, err := DefinitionsForVersion(3)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	report := uuid.New().String()
	old := DeviceFacts{SchemaVersion: 3}
	for _, d := range three {
		item := Item{StatusItem: d.Name, Kind: d.Kind, State: "unreported", Value: json.RawMessage("null")}
		if d.Name == "device.operating-system.version" {
			item = Item{StatusItem: d.Name, Kind: d.Kind, State: "reported", ObservedAt: &at, ReportID: &report, Value: json.RawMessage(`"27.0"`)}
		}
		old.Items = append(old.Items, item)
	}
	if err := Validate(old); err != nil {
		t.Fatalf("retained version 3 document no longer validates: %v", err)
	}
	upgraded, err := Upgrade(old)
	if err != nil {
		t.Fatal(err)
	}
	if upgraded.SchemaVersion != CurrentSchemaVersion || len(upgraded.Items) != len(Definitions()) {
		t.Fatalf("upgrade version=%d items=%d", upgraded.SchemaVersion, len(upgraded.Items))
	}
	for _, item := range upgraded.Items[len(old.Items):] {
		if item.State != "unreported" || item.ObservedAt != nil || item.ReportID != nil || string(item.Value) != "null" {
			t.Fatalf("upgrade invented passcode freshness: %+v", item)
		}
	}
	if upgraded.Items[0].State != "reported" || string(upgraded.Items[0].Value) != `"27.0"` {
		t.Fatal("upgrade lost an existing observation")
	}
}

func TestPasscodeFactsApplyOnlyBooleansAndErrorsWithdrawUsability(t *testing.T) {
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	report := uuid.New()
	find := func(document DeviceFacts, name string) Item {
		t.Helper()
		for _, item := range document.Items {
			if item.StatusItem == name {
				return item
			}
		}
		t.Fatalf("%s absent from %d items", name, len(document.Items))
		return Item{}
	}
	document, err := Apply(DeviceFacts{}, []ItemValue{
		{Name: "passcode.is-compliant", Value: json.RawMessage(`false`)},
		{Name: "passcode.is-present", Value: json.RawMessage(`true`)},
	}, true, report, at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	compliant, present := find(document, "passcode.is-compliant"), find(document, "passcode.is-present")
	if compliant.State != "reported" || string(compliant.Value) != "false" || compliant.ReportID == nil || *compliant.ReportID != report.String() || compliant.ObservedAt == nil {
		t.Fatalf("compliant = %+v", compliant)
	}
	if present.State != "reported" || string(present.Value) != "true" {
		t.Fatalf("present = %+v", present)
	}
	// Strings, numbers and null are not Apple's boolean; an explicit item error
	// (nil value) is inability to answer. None may leave a usable value.
	for name, value := range map[string]json.RawMessage{
		"string": json.RawMessage(`"true"`), "number": json.RawMessage(`1`), "null": json.RawMessage(`null`), "error": nil,
	} {
		next, err := Apply(document, []ItemValue{{Name: "passcode.is-compliant", Value: value}}, false, uuid.New(), at.Add(time.Minute), everyTypedItem())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		item := find(next, "passcode.is-compliant")
		if item.State != "invalid" || string(item.Value) != "null" {
			t.Fatalf("%s left %+v", name, item)
		}
		if kept := find(next, "passcode.is-present"); kept.State != "reported" || string(kept.Value) != "true" {
			t.Fatalf("%s disturbed the other item: %+v", name, kept)
		}
	}
}
