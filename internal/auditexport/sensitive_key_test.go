package auditexport

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func normalisedKey(key string) string {
	return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
}

func TestSensitiveKeyRulesFileIsWellFormed(t *testing.T) {
	for _, fragment := range sensitiveKeyRules.Fragments {
		if fragment != strings.ToLower(fragment) || strings.ContainsAny(fragment, "_- ") || len(fragment) < 5 {
			t.Errorf("fragment %q must be lower case, without separators, at least five letters (shorter words belong in tailWords)", fragment)
		}
	}
	lists := [][]string{sensitiveKeyRules.TailWords, sensitiveKeyRules.Exact, sensitiveKeyRules.NonSecret}
	byKind := []string{}
	for _, names := range sensitiveKeyRules.NonSecretByKind {
		lists = append(lists, names)
		byKind = append(byKind, names...)
	}
	for _, list := range lists {
		for _, name := range list {
			if name != strings.ToLower(name) || strings.ContainsAny(name, "_- ") {
				t.Errorf("%q must be a normalised name", name)
			}
		}
	}

	// An exclusion the rule would not have masked anyway is dead weight. Each
	// one must be the normalised name of a catalogue key that the rule masks
	// without it.
	catalogue, err := schema.LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	wireKeys := map[string][]string{}
	valueTypes := map[string]map[string]bool{}
	for _, summary := range catalogue.Types {
		descriptor, found, err := schema.LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil || !found {
			t.Fatalf("descriptor %s/%s: found=%t err=%v", summary.Family, summary.Schema, found, err)
		}
		for _, field := range descriptor.Type.Fields {
			wireKeys[normalisedKey(field.WireKey)] = append(wireKeys[normalisedKey(field.WireKey)], field.WireKey)
			if valueTypes[normalisedKey(field.WireKey)] == nil {
				valueTypes[normalisedKey(field.WireKey)] = map[string]bool{}
			}
			valueTypes[normalisedKey(field.WireKey)][field.ValueType] = true
		}
	}
	for _, name := range append(append([]string{}, sensitiveKeyRules.NonSecret...), byKind...) {
		keys := wireKeys[name]
		if len(keys) == 0 {
			t.Errorf("nonSecret %q is not a catalogue key", name)
			continue
		}
		for _, key := range keys {
			if !maskedByName(key, normalisedKey(key)) {
				t.Errorf("nonSecret %q (catalogue key %s) would not be masked without the exclusion; remove it", name, key)
			}
		}
	}

	// BMC-0431, R56: a kind-specific exemption names a key that the catalogue
	// gives exactly that JSON kind everywhere, and an unconditional one names a
	// key that is a string somewhere (else it belongs in nonSecretByKind,
	// where any other kind under it stays masked).
	stringLike := func(valueType string) bool {
		return valueType == "string" || valueType == "data" || valueType == "any" || valueType == "date"
	}
	catalogueKind := map[string]string{"boolean": KindBoolean, "integer": KindNumber, "real": KindNumber, "array": KindArray, "dictionary": KindObject}
	seen := map[string]bool{}
	for kind, names := range sensitiveKeyRules.NonSecretByKind {
		for _, name := range names {
			if seen[name] {
				t.Errorf("%q is listed twice", name)
			}
			seen[name] = true
			if len(valueTypes[name]) == 0 {
				t.Errorf("nonSecretByKind %q is not a catalogue key", name)
			}
			for valueType := range valueTypes[name] {
				if catalogueKind[valueType] != kind {
					t.Errorf("nonSecretByKind lists %q as %s but the catalogue has it as %s", name, kind, valueType)
				}
			}
		}
	}
	for _, name := range sensitiveKeyRules.NonSecret {
		if seen[name] {
			t.Errorf("%q is listed in both nonSecret and nonSecretByKind", name)
		}
		anyString := false
		for valueType := range valueTypes[name] {
			anyString = anyString || stringLike(valueType)
		}
		if !anyString {
			t.Errorf("nonSecret %q is never a string in the catalogue; move it to nonSecretByKind", name)
		}
	}
}

func TestSensitiveKeyWidenedNames(t *testing.T) {
	for _, key := range []string{"Challenge", "ScepChallenge", "Passphrase", "WPA-Passphrase", "wpa_psk", "WiFiPSK", "WPAPSK", "PreSharedKey", "SharedKey", "PIN", "SIM_PIN", "simPin", "PinCode", "PPK", "ppk", "client_secret", "access_token", "PrivateKey", "password", "CertificatePassword", "Identity", "UnlockPwd", "ApiKey", "api_key", "x-api-key", "StorageAccessKey"} {
		if !SensitiveKey(key) {
			t.Errorf("%s must be masked", key)
		}
	}
	for _, key := range []string{"AllowPasswordSync", "TokenRequestURL", "forcePIN", "Mapping", "Shipping", "PinningCertificateUUIDs", "Ping", "safe", "PayloadIdentifier", "pinIncluded", "challengeId", "BackupSkipSys", "AppKit", "DesktopSkin", "pinHistory", "ppkIdentifier", "pwdLastSet", "Pinned"} {
		if SensitiveKey(key) {
			t.Errorf("%s must stay visible", key)
		}
	}
}

// AccessKey is also an Apple dictionary of non-secret wallet configuration, so
// only a scalar under that name is masked.
func TestAccessKeyIsMaskedAsAScalarOnly(t *testing.T) {
	for kind, want := range map[string]bool{KindString: true, KindNull: true, KindObject: false} {
		if got := SensitiveMember("AccessKey", kind); got != want {
			t.Errorf("AccessKey as %s masked = %v, want %v", kind, got, want)
		}
	}
}

// The audit export is a surface that shows stored data: an API key or access
// key in a vendor dictionary is redacted there, whatever its separators, and
// Apple's AccessKey dictionary and the identifiers beside a key stay visible.
func TestRedactMasksAPIKeyAndAccessKeyMembers(t *testing.T) {
	const secret = "synthetic-value"
	for _, key := range []string{"ApiKey", "APIKey", "apiKey", "api_key", "X-API-Key", "AccessKey", "accessKey", "access_key", "ACCESSKEY", "StorageAccessKey"} {
		raw, err := json.Marshal(map[string]any{"VendorConfig": map[string]any{"Upstream": []any{map[string]any{key: secret}}}})
		if err != nil {
			t.Fatal(err)
		}
		if redacted := string(Redact(raw)); strings.Contains(redacted, secret) {
			t.Errorf("%s was not redacted: %s", key, redacted)
		}
	}
	raw := `{"AccessKey":{"AllowExpressMode":true},"AccessKeyID":"visible-id","ApiKeyRotationDays":30}`
	if redacted := string(Redact(json.RawMessage(raw))); redacted != raw {
		t.Errorf("a non-secret member was redacted: %s", redacted)
	}
}

func TestKeyWords(t *testing.T) {
	cases := map[string][]string{
		"maxPINAgeInDays": {"max", "pin", "age", "in", "days"},
		"SIM_PIN":         {"sim", "pin"},
		"forcePIN":        {"force", "pin"},
		"WiFiPSK":         {"wi", "fi", "psk"},
		"Mapping":         {"mapping"},
		"a.b-c":           {"a", "b", "c"},
	}
	for key, want := range cases {
		if got := keyWords(key); !reflect.DeepEqual(got, want) {
			t.Errorf("keyWords(%q) = %v, want %v", key, got, want)
		}
	}
}
