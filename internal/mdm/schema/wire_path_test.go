package schema

import (
	"strings"
	"testing"
)

func TestWirePathsEqualDistinguishesSegmentsFromDottedKey(t *testing.T) {
	cases := []struct {
		name        string
		left, right []string
		want        bool
	}{
		{"identical", []string{"a", "b"}, []string{"a", "b"}, true},
		{"nested path against one dotted wire key", []string{"a", "b"}, []string{"a.b"}, false},
		{"dotted wire key against nested path", []string{"a.b"}, []string{"a", "b"}, false},
		{"identical dotted wire key", []string{"a.b"}, []string{"a.b"}, true},
		{"prefix is not equal", []string{"a"}, []string{"a", "b"}, false},
		{"order matters", []string{"a", "b"}, []string{"b", "a"}, false},
		{"both empty", nil, []string{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := WirePathsEqual(tc.left, tc.right); got != tc.want {
				t.Fatalf("WirePathsEqual(%q, %q) = %v, want %v", tc.left, tc.right, got, tc.want)
			}
		})
	}
}

func TestItemHasWirePathUsesGeneratedSegments(t *testing.T) {
	nested := Item{Path: "a.b", Segments: []string{"a", "b"}}
	dotted := Item{Path: "a.b", Segments: []string{"a.b"}}
	if nested.Path != dotted.Path {
		t.Fatal("fixture must reproduce the flattened ambiguity")
	}
	if !nested.HasWirePath([]string{"a", "b"}) || nested.HasWirePath([]string{"a.b"}) {
		t.Fatal("nested item must match only the nested wire path")
	}
	if !dotted.HasWirePath([]string{"a.b"}) || dotted.HasWirePath([]string{"a", "b"}) {
		t.Fatal("dotted-key item must match only the single wire key")
	}
}

// The generated tables must carry segments that agree with the flattened
// string for every keyed item, and must keep a dotted wire key whole.
func TestGeneratedItemsCarryExactWireKeySegments(t *testing.T) {
	dottedSeen := 0
	for _, item := range Items {
		if item.Path == "" {
			if len(item.Segments) != 0 {
				t.Fatalf("%s/%s: payload root carries segments %q", item.Family, item.Name, item.Segments)
			}
			continue
		}
		if len(item.Segments) == 0 {
			t.Fatalf("%s/%s %q: no generated segments", item.Family, item.Name, item.Path)
		}
		if strings.Join(item.Segments, ".") != item.Path {
			t.Fatalf("%s/%s: segments %q do not rejoin to %q", item.Family, item.Name, item.Segments, item.Path)
		}
		for _, segment := range item.Segments {
			if segment == "" {
				t.Fatalf("%s/%s %q: empty segment in %q", item.Family, item.Name, item.Path, item.Segments)
			}
			if strings.Contains(segment, ".") {
				dottedSeen++
			}
		}
	}
	if dottedSeen == 0 {
		t.Fatal("no generated item holds a dotted wire key; the fixture below would assert nothing")
	}
}

func TestGeneratedDottedWireKeyIsNotAnyNestedPath(t *testing.T) {
	const key = "com.apple.EnergySaver.desktop.ACPower"
	whole := []string{key}
	split := strings.Split(key, ".")
	var found bool
	for _, item := range Items {
		if item.Family != FamilyProfile || item.Name != "com.apple.MCX" {
			continue
		}
		if item.HasWirePath(split) {
			t.Fatalf("%q matches the dot-split path %q", item.Path, split)
		}
		if item.HasWirePath(whole) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no generated com.apple.MCX item at the single wire key %q", key)
	}
}

func TestGeneratedStatusItemNameIsNestedWireKeys(t *testing.T) {
	var found bool
	for _, item := range Items {
		if item.Family != FamilyStatusItem || item.Name != "device.identifier.serial-number" {
			continue
		}
		if item.Path == "device.identifier.serial-number" {
			found = true
			want := []string{"device", "identifier", "serial-number"}
			if !item.HasWirePath(want) || item.HasWirePath([]string{"device.identifier.serial-number"}) {
				t.Fatalf("status item segments = %q, want %q", item.Segments, want)
			}
		}
	}
	if !found {
		t.Fatal("no generated device.identifier.serial-number status item")
	}
}
