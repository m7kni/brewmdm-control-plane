package profiles

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

func TestLayerPPPCCompileIsContentDerivedAndPreservesSemanticEntries(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>com.example.pppc</string><key>PayloadUUID</key><string>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</string><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>com.example.pppc.payload</string><key>PayloadUUID</key><string>bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb</string><key>Services</key><dict><key>AddressBook</key><array><dict><key>Identifier</key><string>com.example.app</string><key>IdentifierType</key><string>bundleID</string><key>CodeRequirement</key><string>identifier com.example.app</string><key>Authorization</key><string>Allow</string></dict></array></dict></dict></array></dict></plist>`)
	claims, err := DecodeLayerPPPC(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 1 || len(claims[0].Key) < 5 || claims[0].Key[:5] != "pppc/" {
		t.Fatalf("semantic claims: %#v", claims)
	}
	enrolment := uuid.New()
	first, pid, payload, err := CompilePPPC(enrolment, claims)
	if err != nil {
		t.Fatal(err)
	}
	repeat, pid2, payload2, err := CompilePPPC(enrolment, claims)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, repeat) || pid != pid2 || payload != payload2 {
		t.Fatal("same canonical PPPC entries did not reproduce content-derived UUIDs")
	}
	var document map[string]any
	if err := plist.Unmarshal(first, &document); err != nil {
		t.Fatal(err)
	}
	if document["PayloadIdentifier"] != "com.brewmdm.layer.pppc" {
		t.Fatalf("unit identifier %v", document["PayloadIdentifier"])
	}
	changed := append([]LayerPPPCEntry(nil), claims...)
	changed[0].Value = append([]byte(nil), claims[0].Value...)
	changed[0].Value = bytes.Replace(changed[0].Value, []byte(`"Allow"`), []byte(`"Deny"`), 1)
	_, other, _, err := CompilePPPC(enrolment, changed)
	if err != nil {
		t.Fatal(err)
	}
	if other == pid {
		t.Fatal("changed content reused ProfileList UUID")
	}
}
