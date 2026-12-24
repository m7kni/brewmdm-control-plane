package statusfacts

import (
	"encoding/json"
	"github.com/google/uuid"
	"testing"
	"time"
)

func item(document DeviceFacts, name string) Item {
	for _, value := range document.Items {
		if value.StatusItem == name {
			return value
		}
	}
	return Item{}
}

func TestBackgroundTaskAllRegistrationStatesAndKinds(t *testing.T) {
	for _, state := range []string{"not-registered", "enabled", "requires-approval", "not-found"} {
		for _, kind := range []string{"daemon", "agent", "login-item", "app", "user-item"} {
			raw, err := json.Marshal([]map[string]any{{"identifier": "registration", "uid": 501, "path": "/Applications/Example.app", "state": state, "type": kind}})
			if err != nil {
				t.Fatal(err)
			}
			document, err := Apply(DeviceFacts{}, []ItemValue{{Name: "services.background-task", Value: raw}}, true, uuid.New(), time.Now().UTC(), everyTypedItem())
			if err != nil {
				t.Fatal(err)
			}
			baseline, err := BuildSecurityBaseline(document, nil)
			if err != nil {
				t.Fatal(err)
			}
			tasks := baseline.Controls[2]
			login := baseline.Controls[6]
			if tasks.Availability != "reported" || (*tasks.Value.Registrations)[0].State != state {
				t.Fatal("registration state changed", state, kind)
			}
			expected := 0
			if kind == "login-item" {
				expected = 1
			}
			if len(*login.Value.Registrations) != expected {
				t.Fatal("login filter misidentified task", kind)
			}
		}
	}
}

func TestBackgroundTaskRegistrationV3(t *testing.T) {
	d, ok := DefinitionFor("services.background-task")
	if !ok || d.Kind != "background-tasks" {
		t.Fatal("missing v3 background-task registration definition")
	}
	for _, version := range []int{1, 2} {
		defs, err := DefinitionsForVersion(version)
		if err != nil {
			t.Fatal(err)
		}
		old := DeviceFacts{SchemaVersion: version, Items: []Item{}}
		for _, def := range defs {
			if def.Name == d.Name {
				t.Fatal("mutated retained registry")
			}
			old.Items = append(old.Items, Item{StatusItem: def.Name, Kind: def.Kind, State: "unreported", Value: json.RawMessage("null")})
		}
		before, _ := json.Marshal(old.Items)
		upgraded, err := Upgrade(old)
		if err != nil || upgraded.SchemaVersion != CurrentSchemaVersion {
			t.Fatalf("upgrade: %v %+v", err, upgraded)
		}
		after, _ := json.Marshal(upgraded.Items[:len(old.Items)])
		if string(before) != string(after) {
			t.Fatal("legacy values changed")
		}
	}
	at := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	raw := json.RawMessage(`[{"identifier":"A","uid":501,"path":"/Library/a.plist","state":"enabled","type":"daemon","launchd":{"label":"a","program":"/bin/a","checksum":"hash","program-arguments":["secret"],"device-management":{"configuration-identifier":"C","asset-identifier":"A","asset-server-token":"T"}}}]`)
	baseline, err := Apply(DeviceFacts{}, []ItemValue{{Name: d.Name, Value: raw}}, true, uuid.New(), at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	entry := item(baseline, d.Name)
	if entry.State != "reported" || string(entry.Value) == "[]" {
		t.Fatal("not observed")
	}
	var records []map[string]json.RawMessage
	_ = json.Unmarshal(entry.Value, &records)
	var launch map[string]json.RawMessage
	_ = json.Unmarshal(records[0]["launchd"], &launch)
	if launch["program-arguments"] != nil {
		t.Fatal("published program arguments")
	}
	removed, err := Apply(baseline, []ItemValue{{Name: d.Name, Value: json.RawMessage(`[{"identifier":"A","_removed":true}]`)}}, false, uuid.New(), at.Add(time.Minute), everyTypedItem())
	if err != nil || string(item(removed, d.Name).Value) != "[]" {
		t.Fatal("removal failed", err)
	}
	for _, raw := range []string{`[{"identifier":"A","_removed":true,"state":"enabled"}]`, `[{"identifier":"A","uid":501,"path":"p","state":"enabled","type":"daemon","launchd":{"label":null,"program":"p","checksum":"c"}}]`, `[{"identifier":"A","uid":501,"path":"p","state":"enabled","type":"daemon","launchd":{"label":"L","program":"p","checksum":"c","program-arguments":[null]}}]`, `[{"identifier":"A","uid":501,"path":"p","state":"running","type":"daemon"}]`, `[{"identifier":"A","uid":501,"path":"p","state":"enabled","type":"login-item","launchd":{"label":"a","program":"p","checksum":"c"}}]`, `[{"identifier":"A","uid":501,"path":"p","state":"enabled","type":"agent","launchd":{"label":"a","program":"p","checksum":"c","device-management":{"configuration-identifier":"C"}}}]`} {
		invalid, err := Apply(baseline, []ItemValue{{Name: d.Name, Value: json.RawMessage(raw)}}, false, uuid.New(), at.Add(time.Minute), everyTypedItem())
		if err != nil || item(invalid, d.Name).State != "invalid" || string(item(invalid, d.Name).Value) != "[]" {
			t.Fatal("invalid update retained usability", err)
		}
	}
	partial, err := Apply(DeviceFacts{}, []ItemValue{{Name: d.Name, Value: raw}}, false, uuid.New(), at, everyTypedItem())
	if err != nil || item(partial, d.Name).State != "partial" {
		t.Fatal("delta invented completeness", err)
	}
	invalid, err := Apply(baseline, []ItemValue{{Name: d.Name, Value: nil}}, true, uuid.New(), at.Add(time.Minute), everyTypedItem())
	if err != nil || item(invalid, d.Name).State != "invalid" || string(item(invalid, d.Name).Value) != string(entry.Value) {
		t.Fatal("explicit error lost history/provenance", err)
	}
}
