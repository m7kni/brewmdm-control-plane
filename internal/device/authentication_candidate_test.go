package device

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestDecodeV6AuthenticationCandidate(t *testing.T) {
	// Wire literals let the test-only patch run even before the protocol repin.
	const (
		v6       = "urn:brewmdm:protocol:reader-capability-candidate:v6"
		local    = "local-homebrew-writes-reader/v1"
		scripts  = deviceauthv2.ManagedScriptsReaderCapabilityV2
		tap      = deviceauthv2.ManagedTapTrustReaderCapabilityV1
		safety   = deviceauthv2.UpgradeSafetyReaderCapabilityV1
		ceilings = deviceauthv2.VersionCeilingsEnforcementCapabilityV1
		lock     = "version-locking-visibility/v1"
		deviceID = "00000000-0000-4000-8000-000000000001"
		keyID    = "00000000-0000-4000-8000-000000000002"
	)
	body := func(tag string, readers []string) []byte {
		t.Helper()
		raw, err := json.Marshal(struct {
			KeyID    string   `json:"keyId"`
			DeviceID string   `json:"deviceId"`
			Tag      string   `json:"schemaId,omitempty"`
			Readers  []string `json:"readerCapabilities"`
		}{keyID, deviceID, tag, readers})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, test := range []struct {
		name string
		set  []string
	}{
		{"local-only", []string{local}},
		{"shipped-mac", []string{local, safety}},
		{"independent-v9-readers", []string{local, scripts, safety, ceilings, lock}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, err := DecodeAuthenticationCandidate(body(v6, test.set))
			if err != nil || candidate.DeviceID != deviceID || candidate.KeyID != keyID || !slices.Equal(candidate.ReaderCapabilities, test.set) {
				t.Fatalf("v6 candidate = %+v, %v; want original identity and readers %v", candidate, err, test.set)
			}
		})
	}
	for _, test := range []struct {
		name, tag string
		set       []string
	}{
		{"missing-local", v6, []string{safety, lock}},
		{"tap-trust-combination", v6, []string{local, tap}},
		{"unknown-reader", v6, []string{"example-reader/v1", local}},
		{"duplicate-reader", v6, []string{local, local}},
		{"unordered-readers", v6, []string{safety, local}},
		{"untagged", "", []string{local}},
		{"older-tag", deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, []string{local, lock}},
		{"inexact-tag", v6 + " ", []string{local}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := DecodeAuthenticationCandidate(body(test.tag, test.set)); err == nil {
				t.Fatal("accepted an invalid v6 reader claim")
			}
		})
	}
	t.Run("duplicate-schema-tag", func(t *testing.T) {
		raw := strings.Replace(string(body(v6, []string{local})), `"schemaId":`, `"schemaId":"`+v6+`","schemaId":`, 1)
		if _, err := DecodeAuthenticationCandidate([]byte(raw)); err == nil {
			t.Fatal("accepted a duplicate schema tag")
		}
	})
}

func TestDecodeAuthenticationCandidateStrictDispatch(t *testing.T) {
	legacy := `{"deviceId":"00000000-0000-4000-8000-000000000001","keyId":"00000000-0000-4000-8000-000000000002"}`
	tagged := strings.Replace(legacy, `{`, `{"schemaId":"`+deviceauthv2.ReaderCapabilityCandidateSchemaIDV2+`",`, 1)
	taggedV3 := strings.Replace(legacy, `{`, `{"schemaId":"`+deviceauthv2.ReaderCapabilityCandidateSchemaIDV3+`","readerCapabilities":["`+deviceauthv2.ManagedTapTrustReaderCapabilityV1+`"],`, 1)
	taggedV4 := strings.Replace(legacy, `{`, `{"schemaId":"`+deviceauthv2.ReaderCapabilityCandidateSchemaIDV4+`","readerCapabilities":["`+deviceauthv2.ManagedScriptsReaderCapabilityV2+`","`+deviceauthv2.UpgradeSafetyReaderCapabilityV1+`"],`, 1)
	for _, raw := range []string{legacy, tagged} {
		candidate, err := DecodeAuthenticationCandidate([]byte(raw))
		if err != nil || candidate.DeviceID != "00000000-0000-4000-8000-000000000001" || len(candidate.ReaderCapabilities) != 0 {
			t.Fatalf("decode %s: %+v %v", raw, candidate, err)
		}
	}
	if candidate, err := DecodeAuthenticationCandidate([]byte(taggedV3)); err != nil || len(candidate.ReaderCapabilities) != 1 || candidate.ReaderCapabilities[0] != deviceauthv2.ManagedTapTrustReaderCapabilityV1 {
		t.Fatalf("decode v3: %+v %v", candidate, err)
	}
	if candidate, err := DecodeAuthenticationCandidate([]byte(taggedV4)); err != nil || len(candidate.ReaderCapabilities) != 2 || candidate.ReaderCapabilities[0] != deviceauthv2.ManagedScriptsReaderCapabilityV2 || candidate.ReaderCapabilities[1] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
		t.Fatalf("decode v4: %+v %v", candidate, err)
	}
	for _, raw := range []string{
		strings.Replace(tagged, `"schemaId":`, `"schemaId":null,"schemaId":`, 1),
		strings.Replace(tagged, `"schemaId":`, `"schemaId":"unknown","schemaId":`, 1),
		strings.Replace(tagged, `"schemaId":`, `"schemaId":`, 1) + `{}`,
		strings.Replace(tagged, `"`+deviceauthv2.ReaderCapabilityCandidateSchemaIDV2+`"`, `null`, 1),
		strings.Replace(tagged, `"`+deviceauthv2.ReaderCapabilityCandidateSchemaIDV2+`"`, `"unknown"`, 1),
		strings.Replace(tagged, `"`+deviceauthv2.ReaderCapabilityCandidateSchemaIDV2+`"`, `[]`, 1),
		strings.Replace(tagged, `"schemaId"`, `"SCHEMAID"`, 1),
		strings.Replace(tagged, `"keyId":`, `"readerCapabilities":[],"keyId":`, 1),
		strings.Replace(legacy, `"keyId":`, `"readerCapabilities":["`+deviceauthv2.VersionCeilingsEnforcementCapabilityV1+`"],"keyId":`, 1),
		strings.Replace(tagged, `"keyId":`, `"readerCapabilities":["`+deviceauthv2.ManagedTapTrustReaderCapabilityV1+`"],"keyId":`, 1),
		strings.Replace(tagged, `"keyId":`, `"readerCapabilities":["`+deviceauthv2.ManagedScriptsReaderCapabilityV2+`"],"keyId":`, 1),
		strings.Replace(legacy, `{`, `{"schemaId":"`+deviceauthv2.ReaderCapabilityCandidateSchemaIDV3+`","readerCapabilities":["`+deviceauthv2.ManagedScriptsReaderCapabilityV2+`"],`, 1),
		strings.Repeat(" ", int(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)) + tagged,
	} {
		if _, err := DecodeAuthenticationCandidate([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid candidate: %.200s", raw)
		}
	}
}

func TestDecodeV10AuthenticationCandidate(t *testing.T) {
	const (
		v10      = "urn:brewmdm:protocol:reader-capability-candidate:v10"
		deviceID = "00000000-0000-4000-8000-000000000001"
		keyID    = "00000000-0000-4000-8000-000000000002"
	)
	set := []string{
		"local-homebrew-writes-reader/v1", "managed-scripts-reader/v3", "managed-tap-trust-reader/v3", "upgrade-safety-reader/v1",
		"version-ceilings-enforcement/v1", "version-locking-projection-reader/v1", "version-locking-visibility/v1",
	}
	decode := func(tag string, readers []string) (deviceauthv2.ReaderCapabilityCandidateV1, error) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"schemaId": tag, "deviceId": deviceID, "keyId": keyID, "readerCapabilities": readers})
		if err != nil {
			t.Fatal(err)
		}
		return DecodeAuthenticationCandidate(raw)
	}
	candidate, err := decode(v10, set)
	if err != nil || candidate.DeviceID != deviceID || candidate.KeyID != keyID || !slices.Equal(candidate.ReaderCapabilities, set) {
		t.Fatalf("v10 candidate = %+v, %v; want the original identity and readers", candidate, err)
	}
	for index := range set {
		if _, err := decode(v10, slices.Delete(slices.Clone(set), index, index+1)); err == nil {
			t.Errorf("accepted a v10 set without %s", set[index])
		}
	}
	if _, err := decode(v10, append(slices.Clone(set), "version-locking-visibility/v2")); err == nil {
		t.Error("accepted a v10 set with an extra reader")
	}
	for _, tag := range []string{deviceauthv2.ReaderCapabilityCandidateSchemaIDV9, deviceauthv2.ReaderCapabilityCandidateSchemaIDV8, deviceauthv2.ReaderCapabilityCandidateSchemaIDV6} {
		if _, err := decode(tag, set); err == nil {
			t.Errorf("accepted the combined set under %s", tag)
		}
	}
}

func TestDecodeV8AuthenticationCandidate(t *testing.T) {
	const (
		v8       = deviceauthv2.ReaderCapabilityCandidateSchemaIDV8
		deviceID = "00000000-0000-4000-8000-000000000001"
		keyID    = "00000000-0000-4000-8000-000000000002"
	)
	set := []string{
		deviceauthv2.LocalHomebrewWritesReaderCapabilityV1, deviceauthv2.UpgradeSafetyReaderCapabilityV1,
		deviceauthv2.VersionLockProjectionReaderCapabilityV1, "version-locking-visibility/v1",
	}
	decode := func(tag string, readers []string) (deviceauthv2.ReaderCapabilityCandidateV1, error) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"schemaId": tag, "deviceId": deviceID, "keyId": keyID, "readerCapabilities": readers})
		if err != nil {
			t.Fatal(err)
		}
		return DecodeAuthenticationCandidate(raw)
	}
	candidate, err := decode(v8, set)
	if err != nil || candidate.DeviceID != deviceID || candidate.KeyID != keyID || !slices.Equal(candidate.ReaderCapabilities, set) {
		t.Fatalf("v8 candidate = %+v, %v; want the original identity and readers", candidate, err)
	}
	for _, test := range []struct {
		name, tag string
		set       []string
	}{
		{"partial-set", v8, set[1:]},
		{"extra-reader", v8, append([]string{"example-reader/v1"}, set...)},
		{"unordered-readers", v8, []string{set[1], set[0], set[2], set[3]}},
		{"v6-tag", deviceauthv2.ReaderCapabilityCandidateSchemaIDV6, set},
		{"v5-tag", deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, set},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decode(test.tag, test.set); err == nil {
				t.Fatal("accepted a group projection claim outside its exact v8 set")
			}
		})
	}
}
