package main

import (
	"strings"
	"testing"
)

func TestLocalReplacementMustResolve(t *testing.T) {
	for _, key := range []string{"Privacy", "Missing"} {
		items := builderFixtureItems()
		items = append(items, item{family: families[3], name: "com.apple.configuration.siri.settings", source: "siri.settings", path: "Old", wireName: "Old", valueType: "<boolean>", content: "Deprecated: use the `" + key + "` key."})
		catalogue, err := builderCatalogueFor("fixture", items)
		if key == "Missing" {
			if err == nil {
				t.Fatal("accepted dangling local successor")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, entry := range catalogue.Types {
			for _, field := range entry.Fields {
				if field.Path == "Old" {
					found = true
					if field.Replacement == nil || field.Replacement.PayloadType != entry.PayloadType || field.Replacement.Key != "Privacy" {
						t.Fatalf("local successor: %+v", field.Replacement)
					}
				}
			}
		}
		if !found {
			t.Fatal("missing old field")
		}
	}
	// Context-free or profile local wording must not invent a declaration mapping.
	if builderReplacementFor("Deprecated: use the `Privacy` key.") != nil {
		t.Fatal("guessed context")
	}
	items := builderFixtureItems()
	items = append(items, item{family: families[2], name: "com.apple.MCX", source: "com.apple.MCX(TimeServer)", path: "Old", wireName: "Old", valueType: "<boolean>", content: "Deprecated: use the `Privacy` key."})
	catalogue, err := builderCatalogueFor("fixture", items)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range catalogue.Types {
		for _, field := range entry.Fields {
			if field.Path == "Old" && field.Replacement != nil {
				t.Fatal("guessed profile successor")
			}
		}
	}
}

func TestRenderRetainsCanonicalSchema(t *testing.T) {
	generated, err := render("fixture", withFixtureSegments(builderFixtureItems()), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{"com.apple.MCX(EnergySaver)", "com.apple.MCX(TimeServer)"} {
		if !strings.Contains(string(generated), `Schema: "`+schema+`"`) {
			t.Fatalf("lost schema identity %s", schema)
		}
	}
}

func TestRemovedSuccessorSentence(t *testing.T) {
	got := builderReplacementFor("Removed: use the declarative management `com.apple.configuration.softwareupdate.settings` configuration.")
	if got == nil || got.PayloadType != "com.apple.configuration.softwareupdate.settings" || got.Key != "" {
		t.Fatalf("missing removed successor: %+v", got)
	}
}
