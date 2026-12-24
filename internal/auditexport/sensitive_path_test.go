package auditexport

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// BMC-0431. Certificate and key data is masked by payload type plus key, so a
// profile's PayloadContent array stays visible while the PKCS #12 payload
// inside it has its PayloadContent redacted.
func TestRedactMasksCertificateDataByPathAndKeepsPayloadArrays(t *testing.T) {
	raw := `{"PayloadType":"Configuration","PayloadContent":[` +
		`{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"SYNTHETIC-P12","PayloadUUID":"u1"},` +
		`{"PayloadType":"com.apple.eas.account","Certificate":"SYNTHETIC-EAS","Host":"mail.example.test"},` +
		`{"PayloadType":"com.apple.security.root","PayloadContent":"SYNTHETIC-ROOT"},` +
		`{"PayloadType":"com.apple.wifi.managed","SSID":"corp","Certificate":"visible-elsewhere"}],` +
		`"OneTimeUserPassword":"SYNTHETIC-FREEFORM","forcePIN":true}`
	out := string(redact(json.RawMessage(raw)))
	for _, leak := range []string{"SYNTHETIC-P12", "SYNTHETIC-EAS", "SYNTHETIC-ROOT", "SYNTHETIC-FREEFORM"} {
		if strings.Contains(out, leak) {
			t.Errorf("audit export leaked %s: %s", leak, out)
		}
	}
	for _, visible := range []string{`"SSID":"corp"`, `"Host":"mail.example.test"`, `"PayloadUUID":"u1"`, `"forcePIN":true`, `"Certificate":"visible-elsewhere"`, `"PayloadType":"com.apple.security.pkcs12"`} {
		if !strings.Contains(out, visible) {
			t.Errorf("audit export hid %s: %s", visible, out)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatal(err)
	}
	if payloads, ok := decoded["PayloadContent"].([]any); !ok || len(payloads) != 4 {
		t.Fatalf("the profile's payload array must stay visible: %s", out)
	}
}

// R56: an array or a dictionary under a boolean name is redacted; real array
// and dictionary exemptions keep theirs, with their members still checked.
func TestRedactExemptsOnlyTheCatalogueKind(t *testing.T) {
	raw := `{"App":{"OneTimeUserPassword":["SYNTHETIC-ARRAY"]},"Prefs":{"OneTimeUserPassword":{"v":"SYNTHETIC-DICT"}},"forcePIN":true,` +
		`"CredentialBundleIDACL":["com.example.app"],"AuthorizationGroups":{"system.preferences":"admin","Password":"SYNTHETIC-NESTED"}}`
	out := string(redact(json.RawMessage(raw)))
	for _, leak := range []string{"SYNTHETIC-ARRAY", "SYNTHETIC-DICT", "SYNTHETIC-NESTED"} {
		if strings.Contains(out, leak) {
			t.Errorf("audit export leaked %s: %s", leak, out)
		}
	}
	for _, visible := range []string{`"forcePIN":true`, `"CredentialBundleIDACL":["com.example.app"]`, `"system.preferences":"admin"`} {
		if !strings.Contains(out, visible) {
			t.Errorf("audit export hid %s: %s", visible, out)
		}
	}
}

// R46: the boolean, number, array and dictionary exemptions hold only for a
// value that is not a string.
func TestSensitiveMemberGatesNonStringExemptions(t *testing.T) {
	for _, key := range []string{"OneTimeUserPassword", "forcePIN", "allowPasswordAutoFill", "TokenCard", "AuthorizationGroups", "SafariPasswordAutoFillDomains"} {
		if !SensitiveMember(key, KindString) {
			t.Errorf("%s with a string value must be masked", key)
		}
	}
	// R56: each exemption holds only for the kind the catalogue gives it.
	cases := []struct {
		key     string
		visible string
		masked  []string
	}{
		{"OneTimeUserPassword", KindBoolean, []string{KindString, KindArray, KindObject, KindNumber, KindNull}},
		{"forcePIN", KindBoolean, []string{KindString, KindArray, KindObject}},
		{"allowPasswordAutoFill", KindBoolean, []string{KindArray, KindObject}},
		{"TokenCard", KindNumber, []string{KindString, KindBoolean, KindArray, KindObject}},
		{"CredentialBundleIDACL", KindArray, []string{KindString, KindObject, KindBoolean}},
		{"SafariPasswordAutoFillDomains", KindArray, []string{KindString, KindObject}},
		{"AuthorizationGroups", KindObject, []string{KindString, KindArray}},
		{"TokenToUserMapping", KindObject, []string{KindString, KindArray}},
		{"passwordContentDescription", KindObject, []string{KindString, KindArray}},
	}
	for _, tc := range cases {
		if SensitiveMember(tc.key, tc.visible) || SensitiveMember(tc.key, KindUnknown) {
			t.Errorf("%s holding a %s must stay visible", tc.key, tc.visible)
		}
		for _, kind := range tc.masked {
			if !SensitiveMember(tc.key, kind) {
				t.Errorf("%s holding a %s must be masked", tc.key, kind)
			}
		}
	}
	for _, key := range []string{"TokenRequestURL", "PasswordEncryption", "AcceptCookies", "CredentialAssetReference"} {
		if SensitiveMember(key, KindString) || SensitiveMember(key, KindUnknown) {
			t.Errorf("%s is a string setting and must stay visible", key)
		}
	}
	if SensitiveKey("forcePIN") || !SensitiveKey("Password") {
		t.Error("SensitiveKey must answer for a key on its own")
	}
}

func TestSensitivePathRulesNameCatalogueDataFields(t *testing.T) {
	catalogue, err := schema.LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	topLevelData := map[string]bool{}
	for _, summary := range catalogue.Types {
		descriptor, found, err := schema.LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil || !found {
			t.Fatalf("descriptor %s/%s: found=%t err=%v", summary.Family, summary.Schema, found, err)
		}
		for _, field := range descriptor.Type.Fields {
			if field.ValueType == "data" && field.Path == field.WireKey {
				topLevelData[descriptor.Type.PayloadType+"\x00"+field.WireKey] = true
			}
		}
	}
	seen := map[string]bool{}
	for _, rule := range sensitiveKeyRules.Paths {
		id := rule.PayloadType + "\x00" + rule.Key
		if seen[id] {
			t.Errorf("path rule %s %s is listed twice", rule.PayloadType, rule.Key)
		}
		seen[id] = true
		if !topLevelData[id] {
			t.Errorf("path rule %s %s does not name a top-level data field of that catalogue payload type", rule.PayloadType, rule.Key)
		}
		if strings.TrimSpace(rule.Holds) == "" {
			t.Errorf("path rule %s %s says nothing about what it holds", rule.PayloadType, rule.Key)
		}
		if !SensitivePath(rule.PayloadType, rule.Key) || !SensitivePath(strings.ToUpper(rule.PayloadType), strings.ToLower(rule.Key)) {
			t.Errorf("path rule %s %s does not mask", rule.PayloadType, rule.Key)
		}
	}
	if SensitivePath("", "PayloadContent") || SensitivePath("Configuration", "PayloadContent") || SensitivePath("com.apple.security.pkcs12", "PayloadType") {
		t.Error("path masking reaches past its rules")
	}
}
