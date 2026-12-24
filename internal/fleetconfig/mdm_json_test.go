package fleetconfig

import (
	"encoding/json"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestFleetPPPCBackupRoundTripsExactIdentity(t *testing.T) {
	const source = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const destination = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	for _, tc := range []struct{ name, suffix string }{
		{"composed", "\u00e9"},
		{"decomposed", "e\u0301"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profileID := "test.example.policy-" + tc.suffix
			senderID := "/fixture/sender-" + tc.suffix
			receiverID := "/fixture/receiver-" + tc.suffix
			stored, err := json.Marshal(map[string]any{"Services": map[string][]map[string]string{"AppleEvents": {{
				"Identifier": senderID, "IdentifierType": "path", "CodeRequirement": "identifier test.example.sender",
				"AEReceiverIdentifier": receiverID, "AEReceiverIdentifierType": "path", "AEReceiverCodeRequirement": "identifier test.example.receiver",
				"Authorization": "Deny",
			}}}})
			if err != nil {
				t.Fatal(err)
			}
			spec := editorProfileSpec{Name: "Synthetic PPPC editor", ProfileIdentifier: profileID, EnrolmentID: source}
			if err := editorPolicy("pppc", stored, &spec); err != nil {
				t.Fatal(err)
			}
			exported, err := canonicalLive("MDMEditorProfile", "fixture", 1, spec.Name, spec, Limits{MaximumTargets: 1})
			if err != nil {
				t.Fatal(err)
			}
			restored, err := DecodePPPCBackup(exported.Canonical, destination)
			if err != nil {
				t.Fatal(err)
			}
			if restored.ProfileIdentifier != profileID {
				t.Errorf("round trip changed the profile identifier: got %q, want %q", restored.ProfileIdentifier, profileID)
			}
			var payload struct{ Services map[string][]pppcEntry }
			if err := json.Unmarshal(restored.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			entries := payload.Services["AppleEvents"]
			if len(entries) != 1 {
				t.Fatalf("restored AppleEvents entries: got %d, want 1", len(entries))
			}
			if entries[0].Identifier != senderID {
				t.Errorf("round trip changed the sender identifier: got %q, want %q", entries[0].Identifier, senderID)
			}
			if entries[0].AEReceiverIdentifier == nil || *entries[0].AEReceiverIdentifier != receiverID {
				t.Error("round trip changed the receiver identifier")
			}
		})
	}
}

func TestFleetCodecScopesPPPCRequirementByteLimit(t *testing.T) {
	limit, err := adminapi.PPPCCodeRequirementUTF8BytesV1()
	if err != nil {
		t.Fatal(err)
	}
	general := int(fleetBounds.GeneralStringUTF8Bytes) // #nosec G115 -- limits authority checks the native integer range.
	const start = `identifier "test.example.requirement" and info[Fixture] = "Cafe` + "\u0301"
	const end = `"`
	requirement := func(size int) string { return start + strings.Repeat("x", size-len(start+end)) + end }
	for _, tc := range []struct {
		name, service, field, value string
		wantValid                   bool
	}{
		{"exact requirement ceiling", "AddressBook", "CodeRequirement", requirement(limit), true},
		{"one byte over before NFC", "AddressBook", "CodeRequirement", requirement(limit + 1), false},
		{"general comment ceiling", "AddressBook", "Comment", strings.Repeat("x", general+1), false},
		{"not a case-insensitive exception", "AddressBook", "codeRequirement", requirement(limit), false},
		{"receiver at the general string ceiling", "AppleEvents", "AEReceiverCodeRequirement", requirement(general), true},
		{"receiver at the requirement ceiling", "AppleEvents", "AEReceiverCodeRequirement", requirement(limit), true},
		{"receiver one byte over before NFC", "AppleEvents", "AEReceiverCodeRequirement", requirement(limit + 1), false},
		{"receiver illegal XML control", "AppleEvents", "AEReceiverCodeRequirement", `identifier "test.example.receiver"` + "\x01", false},
		{"receiver must not be blank", "AppleEvents", "AEReceiverCodeRequirement", "\r\n\t", false},
		{"receiver forbidden outside AppleEvents", "AddressBook", "AEReceiverCodeRequirement", `identifier "test.example.receiver"` + "\n", false},
		{"comment still rejects multiline text", "AppleEvents", "Comment", "fixture\ncomment", false},
		{"identifier still rejects controls", "AddressBook", "Identifier", "fixture\tidentifier", false},
		{"receiver identifier uses general byte limit before NFC", "AppleEvents", "AEReceiverIdentifier", strings.Repeat("x", general-2) + "e\u0301", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := map[string]string{
				"Identifier": "test.example.requirement", "IdentifierType": "bundleID",
				"Authorization": "Deny",
			}
			if tc.field != "codeRequirement" {
				entry["CodeRequirement"] = `identifier "test.example.requirement"`
			}
			if tc.service == "AppleEvents" {
				entry["AEReceiverIdentifier"] = "test.example.receiver"
				entry["AEReceiverIdentifierType"] = "bundleID"
				entry["AEReceiverCodeRequirement"] = `identifier "test.example.receiver"`
			}
			entry[tc.field] = tc.value
			spec := map[string]any{
				"name": "Synthetic PPPC editor", "profileIdentifier": "test.example.requirement",
				"enrolmentId": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
				"pppc":        []any{map[string]any{"name": tc.service, "entries": []any{entry}}},
			}
			// Kind follows spec to exercise the decoded resource contract, not
			// only the field order emitted by the canonical encoder.
			const kind, key = "MDMEditorProfile", "fixture"
			raw, err := json.Marshal(struct {
				Spec         map[string]any `json:"spec"`
				APIVersion   string         `json:"apiVersion"`
				Kind         string         `json:"kind"`
				Key          string         `json:"key"`
				DesiredState string         `json:"desiredState"`
			}{spec, APIVersion, kind, key, "present"})
			if err != nil {
				t.Fatal(err)
			}
			path, err := DerivePath(kind, "Synthetic PPPC editor", key)
			if err != nil {
				t.Fatal(err)
			}
			root, err := CanonicalJSON(Fleet{
				APIVersion: APIVersion, Kind: "Fleet", Instance: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
				SourceRevision: strings.Repeat("a", int(fleetBounds.SourceRevisionHexBytes)), // #nosec G115 -- limits authority checks the native integer range.
				Scope:          Scope{Mode: "complete"}, Resources: []ResourceRef{{Path: path, SHA256: hashHex(raw)}},
			})
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := (Codec{Limits: Limits{MaximumTargets: 100}}).DecodeAndCanonicalize(Input{
				Root: File{Path: "fleet.json", Content: root}, Files: []File{{Path: path, Content: raw}},
			})
			if !tc.wantValid {
				requireCode(t, err, "invalid-request")
				return
			}
			if err != nil || len(bundle.Documents) != 1 {
				t.Fatalf("read supported PPPC requirement: %v", err)
			}
			var got editorProfileSpec
			if err := json.Unmarshal(bundle.Documents[0].Resource.Spec, &got); err != nil || len(got.PPPC) != 1 || len(got.PPPC[0].Entries) != 1 {
				t.Fatal("codec changed the PPPC entries")
			}
			gotEntry := got.PPPC[0].Entries[0]
			if tc.field == "AEReceiverCodeRequirement" {
				if gotEntry.AEReceiverCodeRequirement == nil || *gotEntry.AEReceiverCodeRequirement != tc.value {
					t.Fatal("codec changed the receiver requirement")
				}
			} else if string(gotEntry.CodeRequirement) != tc.value {
				t.Fatal("codec changed the requirement")
			}
		})
	}
}
