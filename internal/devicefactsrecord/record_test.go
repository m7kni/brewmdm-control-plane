package devicefactsrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

const commonMembers = `"collectedAt":"2026-10-01T12:00:00Z","operatingSystem":{"name":"macOS","version":"26.1","build":"25B78"},` +
	`"hardware":{"modelIdentifier":null,"marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"SERIAL"},` +
	`"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},` +
	`"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null}`

func document(revision, tail string) []byte {
	return []byte(`{"hashRevision":"` + revision + `",` + commonMembers + tail + `}`)
}

func TestDecodeSelectsExactlyOneRevision(t *testing.T) {
	v1, err := Decode(document(RevisionV1, ""))
	if err != nil || v1.Revision() != RevisionV1 || v1.PrefixObservations() != nil {
		t.Fatalf("Decode(v1) = %#v, %v", v1, err)
	}
	if _, ok := v1.V2(); ok {
		t.Fatal("v1 record exposed a v2 alternative")
	}
	v2, err := Decode(document(RevisionV2, `,"homebrewPrefixObservations":{"optHomebrew":"absent","usrLocal":"present"}`))
	if err != nil || v2.Revision() != RevisionV2 {
		t.Fatalf("Decode(v2) = %#v, %v", v2, err)
	}
	pair := v2.PrefixObservations()
	if pair == nil || pair.OptHomebrew != "absent" || pair.UsrLocal != "present" {
		t.Fatalf("pair = %#v", pair)
	}
	if _, ok := v2.V1(); ok {
		t.Fatal("v2 record exposed a v1 alternative")
	}
	common, ok := v2.Common()
	if !ok || common.Hardware.SerialNumber == nil || *common.Hardware.SerialNumber != "SERIAL" || common.CollectedAt != "2026-10-01T12:00:00Z" {
		t.Fatalf("common = %#v", common)
	}
	omitted, err := Decode(document(RevisionV2, ""))
	if err != nil || omitted.PrefixObservations() != nil {
		t.Fatalf("Decode(v2 without pair) = %#v, %v", omitted, err)
	}
}

func TestDecodeMacV3RetainsNativeFacts(t *testing.T) {
	raw := []byte(`{"hashRevision":"brewmdm.device-facts/v3","platform":"macos",` + commonMembers +
		`,"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"undetermined"}}`)
	record, err := Decode(raw)
	if err != nil || record.Revision() != RevisionV3 || record.CollectedAt() != "2026-10-01T12:00:00Z" {
		t.Fatalf("Decode(v3) = %#v, %v", record, err)
	}
	if _, ok := record.V2(); ok {
		t.Fatal("Mac v3 was downgraded to a v2 alternative")
	}
	common, ok := record.Common()
	if !ok || common.Hardware.SerialNumber == nil || *common.Hardware.SerialNumber != "SERIAL" {
		t.Fatalf("Mac v3 projection = %#v", common)
	}
	if pair := record.PrefixObservations(); pair == nil || pair.OptHomebrew != "present" || pair.UsrLocal != "undetermined" {
		t.Fatalf("Mac v3 prefix pair = %#v", pair)
	}
	encoded, err := json.Marshal(record)
	if err != nil || !bytes.Equal(encoded, raw) {
		t.Fatalf("Marshal() = %s, %v; want %s", encoded, err, raw)
	}
}

func TestUbuntuV5HasNoMacProjection(t *testing.T) {
	raw := []byte(`{"hashRevision":"brewmdm.device-facts/v5","platform":"linux","collectedAt":"2026-11-30T12:00:00Z",` +
		`"operatingSystem":{"name":"Linux","distributionId":"ubuntu","version":"24.04","kernelRelease":"6.8.0-generic"},` +
		`"hardware":{"modelIdentifier":null,"marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":null},` +
		`"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},` +
		`"security":{"uefiSecureBoot":"unknown","kernelLockdown":"unknown","selinux":"unknown","appArmor":"unknown","rootVolumeEncryption":"unknown"},` +
		`"ubuntuSecurityUpdates":{"state":"unavailable"}}`)
	record, err := Decode(raw)
	if err != nil || record.Revision() != RevisionV5 || record.CollectedAt() != "2026-11-30T12:00:00Z" {
		t.Fatalf("Decode(v5) = %#v, %v", record, err)
	}
	linux, mac := "linux", "macos"
	if !record.AllowsEndpointPlatform(&linux) || record.AllowsEndpointPlatform(&mac) || record.AllowsEndpointPlatform(nil) {
		t.Fatal("v5 must serve only classified Linux endpoints")
	}
	_, common := record.Common()
	_, tools := record.CommandLineTools()
	if common || tools || record.PrefixObservations() != nil {
		t.Fatal("Ubuntu report exposed Mac evidence")
	}
}

func TestDecodeRefusesWithoutFallback(t *testing.T) {
	for name, raw := range map[string][]byte{
		"empty":              nil,
		"not an object":      []byte(`[]`),
		"missing revision":   bytes.Replace(document(RevisionV1, ""), []byte(`"hashRevision":"brewmdm.device-facts/v1",`), nil, 1),
		"unknown revision":   document("brewmdm.device-facts/v999", ""),
		"revision not text":  bytes.Replace(document(RevisionV1, ""), []byte(`"brewmdm.device-facts/v1"`), []byte(`1`), 1),
		"case folded member": bytes.Replace(document(RevisionV2, ""), []byte(`"hashRevision"`), []byte(`"HashRevision"`), 1),
		"v1 with pair":       document(RevisionV1, `,"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}`),
		"v2 null pair":       document(RevisionV2, `,"homebrewPrefixObservations":null`),
		"v2 unknown state":   document(RevisionV2, `,"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"maybe"}`),
		"duplicate revision": append([]byte(`{"hashRevision":"brewmdm.device-facts/v1",`), document(RevisionV2, "")[1:]...),
	} {
		if record, err := Decode(raw); !errors.Is(err, ErrInvalid) || record.valid() {
			t.Errorf("Decode(%s) = %#v, %v; want ErrInvalid", name, record, err)
		}
	}
}

func TestMarshalEmitsOnlyTheDecodedAlternative(t *testing.T) {
	if _, err := json.Marshal(Record{}); err == nil {
		t.Fatal("zero record marshalled")
	}
	for _, raw := range [][]byte{
		document(RevisionV1, ""),
		document(RevisionV2, ""),
		document(RevisionV2, `,"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"undetermined"}`),
	} {
		record, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(record)
		if err != nil || !bytes.Equal(encoded, raw) {
			t.Fatalf("Marshal() = %s, %v; want %s", encoded, err, raw)
		}
	}
}
