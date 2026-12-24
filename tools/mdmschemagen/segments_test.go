package main

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const dottedKeySource = `payloadkeys:
  - key: com.apple.Fixture.desktop
    subkeys:
      - key: Leaf.Name
      - key: Plain
        subkeys:
          - key: Deep
responsekeys:
  - key: QueryResponses
    subkeys:
      - key: a.b
`

func segmentFixture(t *testing.T) []item {
	t.Helper()
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(dottedKeySource), &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	items := collectKeys(families[2], "Fixture", "", mapping(root, "payloadkeys"), nil, map[*yaml.Node]bool{})
	return append(items, collectKeys(families[2], "Fixture", "response", mapping(root, "responsekeys"), nil, map[*yaml.Node]bool{})...)
}

func TestCollectKeysKeepsEachWireKeyAsOneSegment(t *testing.T) {
	want := map[string][]string{
		"com.apple.Fixture.desktop":            {"com.apple.Fixture.desktop"},
		"com.apple.Fixture.desktop.Leaf.Name":  {"com.apple.Fixture.desktop", "Leaf.Name"},
		"com.apple.Fixture.desktop.Plain":      {"com.apple.Fixture.desktop", "Plain"},
		"com.apple.Fixture.desktop.Plain.Deep": {"com.apple.Fixture.desktop", "Plain", "Deep"},
		"response.QueryResponses":              {"response", "QueryResponses"},
		"response.QueryResponses.a.b":          {"response", "QueryResponses", "a.b"},
	}
	items := segmentFixture(t)
	if len(items) != len(want) {
		t.Fatalf("collected %d items, want %d", len(items), len(want))
	}
	for _, current := range items {
		if !reflect.DeepEqual(current.segments, want[current.path]) {
			t.Errorf("%q: segments = %q, want %q", current.path, current.segments, want[current.path])
		}
	}
}

func TestRenderEmitsSegmentListsForDottedWireKeys(t *testing.T) {
	items := segmentFixture(t)
	for index := range items {
		items[index].support = []support{{os: "macOS", introduced: "14.0"}}
	}
	content, err := render("0123456789012345678901234567890123456789", items, map[string]int64{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	for _, fragment := range []string{
		`Path: "com.apple.Fixture.desktop.Leaf.Name", Segments: []string{"com.apple.Fixture.desktop", "Leaf.Name"}`,
		`Path: "response.QueryResponses.a.b", Segments: []string{"response", "QueryResponses", "a.b"}`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("rendered table lacks %s", fragment)
		}
	}
}

func TestRenderRefusesPathThatDisagreesWithItsSegments(t *testing.T) {
	items := []item{{family: families[0], name: "Example", path: "a.b", segments: []string{"a", "c"}}}
	if _, err := render("0123456789012345678901234567890123456789", items, map[string]int64{}); err == nil {
		t.Fatal("render accepted segments that do not rejoin to the path")
	}
}

// withFixtureSegments gives hand-built fixture items the segments collectKeys
// would have produced; their paths are plain nested keys without dotted names.
func withFixtureSegments(items []item) []item {
	result := append([]item(nil), items...)
	for index := range result {
		if result[index].path != "" && len(result[index].segments) == 0 {
			result[index].segments = strings.Split(result[index].path, ".")
		}
	}
	return result
}

func TestStatusItemNameIsNestedOnTheWire(t *testing.T) {
	// Apple's example for device.identifier.serial-number is
	// {"device":{"identifier":{"serial-number":...}}}.
	const source = "payloadkeys:\n  - key: device.identifier.serial-number\n    subkeys:\n      - key: inner.key\n"
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	keys := mapping(document.Content[0], "payloadkeys")
	got := collectKeys(families[4], "device.identifier.serial-number", "", keys, nil, map[*yaml.Node]bool{})
	want := map[string][]string{
		"device.identifier.serial-number":           {"device", "identifier", "serial-number"},
		"device.identifier.serial-number.inner.key": {"device", "identifier", "serial-number", "inner.key"},
	}
	if len(got) != len(want) {
		t.Fatalf("collected %d items, want %d", len(got), len(want))
	}
	for _, current := range got {
		if !reflect.DeepEqual(current.segments, want[current.path]) {
			t.Errorf("%q: segments = %q, want %q", current.path, current.segments, want[current.path])
		}
	}
	// The same key in a profile stays one wire key.
	profile := collectKeys(families[2], "Fixture", "", keys, nil, map[*yaml.Node]bool{})
	if len(profile) == 0 || !reflect.DeepEqual(profile[0].segments, []string{"device.identifier.serial-number"}) {
		t.Fatalf("profile key segments = %#v", profile)
	}
}

func TestRenderRefusesKeyedItemWithoutSegments(t *testing.T) {
	items := []item{{family: families[0], name: "Example", path: "a"}}
	if _, err := render("0123456789012345678901234567890123456789", items, map[string]int64{}); err == nil {
		t.Fatal("render accepted a keyed item with no wire-key segments")
	}
}
