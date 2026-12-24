package profiles

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

var homeScreenTarget = schema.Target{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Scope: "system", Enrollment: "device", Supervised: true, SupervisionKnown: true}

func TestHomeScreenLayoutAppleExample(t *testing.T) {
	// Apple's pinned Home Screen example with synthetic WebClip destinations.
	raw, err := os.ReadFile("testdata/apple-home-screen-layout.plist")
	if err != nil {
		t.Fatal(err)
	}
	validator := fixtureValidator(t)
	result, err := validator.Validate(raw, homeScreenTarget)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(result.Raw, raw) {
		t.Fatal("validated profile bytes differ from the fixture")
	}

	unsupervised := homeScreenTarget
	unsupervised.Supervised = false
	if _, err := validator.Validate(raw, unsupervised); !errors.Is(err, schema.ErrSupervisionRequired) {
		t.Fatalf("unsupervised target: got %v, want supervision refusal", err)
	}
}

func TestHomeScreenLayoutRejectsBadNestedEntries(t *testing.T) {
	validApp := map[string]any{"Type": "Application", "BundleID": "com.example.app"}
	for _, tc := range []struct {
		name       string
		pages      any
		unknownKey string
	}{
		{name: "unknown leaf", pages: []any{[]any{map[string]any{"Type": "Application", "BundleID": "com.example.app", "Unexpected": true}}}, unknownKey: "Pages.Pages.Unexpected"},
		{name: "literal dotted key", pages: []any{[]any{map[string]any{"Type": "Application", "BundleID": "com.example.app", "IconItem.BundleID": "com.example.alias"}}}, unknownKey: "Pages.Pages.IconItem.BundleID"},
		{name: "missing page array", pages: []any{validApp}},
		{name: "extra array", pages: []any{[]any{[]any{validApp}}}},
		{name: "missing bundle identifier", pages: []any{[]any{map[string]any{"Type": "Application"}}}},
		{name: "wrong URL type", pages: []any{[]any{map[string]any{"Type": "WebClip", "URL": 1}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			folder := map[string]any{"Type": "Folder", "DisplayName": "Fixture folder", "Pages": tc.pages}
			raw, err := plist.Marshal(map[string]any{
				"PayloadType": "Configuration", "PayloadVersion": 1,
				"PayloadIdentifier": "com.example.layout", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
				"PayloadContent": []any{map[string]any{
					"PayloadType": schema.HomeScreenLayoutPayloadType, "PayloadVersion": 1,
					"PayloadIdentifier": "com.example.layout.home", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
					"Pages": []any{[]any{folder}},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = fixtureValidator(t).Validate(raw, homeScreenTarget)
			if !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("got %v, want invalid profile", err)
			}
			if tc.unknownKey != "" {
				var refusal *ErrRefusedKey
				if !errors.As(err, &refusal) || refusal.Key != tc.unknownKey || refusal.Cause != KeyRefusalUnknownKey {
					t.Fatalf("got %v, want unknown key %s", err, tc.unknownKey)
				}
			}
		})
	}
}
