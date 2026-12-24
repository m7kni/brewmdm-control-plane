package builderread

import (
	"encoding/json"
	"strings"
	"testing"
)

// BMC-0431. The Owner diff-with-values masks certificate and key data by
// payload type plus key path: the declaration type for the top-level payload,
// an object's own PayloadType below it. Secret-containing arrays are withheld
// on both sides.
func TestDiffPayloadsWithValuesMasksCertificateDataByPath(t *testing.T) {
	type shown struct {
		from, to string
		masked   bool
	}
	cases := []struct {
		name        string
		payloadType string
		from, to    string
		want        map[string]shown
	}{
		{
			name:        "top-level payload of a certificate type",
			payloadType: "com.apple.security.pkcs12",
			from:        `{"PayloadContent":"SYNTHETIC-OLD","PayloadDisplayName":"a"}`,
			to:          `{"PayloadContent":"SYNTHETIC-NEW","PayloadDisplayName":"b"}`,
			want: map[string]shown{
				"PayloadContent":     {"null", "null", true},
				"PayloadDisplayName": {`"a"`, `"b"`, false},
			},
		},
		{
			name:        "payload array containing PKCS #12 data is withheld on both sides",
			payloadType: "com.apple.configuration.example",
			from:        `{"PayloadType":"Configuration","PayloadContent":[{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"SYNTHETIC-OLD"},{"PayloadType":"com.apple.wifi.managed","SSID":"corp"}]}`,
			to:          `{"PayloadType":"Configuration","PayloadContent":[{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"SYNTHETIC-NEW"},{"PayloadType":"com.apple.wifi.managed","SSID":"corp-2"}]}`,
			want: map[string]shown{
				"PayloadContent": {"null", "null", true},
			},
		},
		{
			name:        "nested object answers to its own PayloadType",
			payloadType: "",
			from:        `{"Account":{"PayloadType":"com.apple.eas.account","Certificate":"SYNTHETIC-OLD","Host":"a"},"Other":{"Certificate":"pub-a"}}`,
			to:          `{"Account":{"PayloadType":"com.apple.eas.account","Certificate":"SYNTHETIC-NEW","Host":"b"},"Other":{"Certificate":"pub-b"}}`,
			want: map[string]shown{
				"Account.Certificate": {"null", "null", true},
				"Account.Host":        {`"a"`, `"b"`, false},
				"Other.Certificate":   {`"pub-a"`, `"pub-b"`, false},
			},
		},
		{
			name:        "a type that changes between revisions masks when either side is a certificate payload",
			payloadType: "",
			from:        `{"P":{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"SYNTHETIC-OLD"}}`,
			to:          `{"P":{"PayloadType":"com.apple.wifi.managed","PayloadContent":"SYNTHETIC-NEW"}}`,
			want: map[string]shown{
				"P.PayloadContent": {"null", "null", true},
				"P.PayloadType":    {`"com.apple.security.pkcs12"`, `"com.apple.wifi.managed"`, false},
			},
		},
		{
			name:        "a boolean-only exemption does not let a string through",
			payloadType: "com.apple.configuration.app.managed",
			from:        `{"AppConfig":{"OneTimeUserPassword":true,"forcePIN":true}}`,
			to:          `{"AppConfig":{"OneTimeUserPassword":"SYNTHETIC-NEW","forcePIN":false}}`,
			want: map[string]shown{
				"AppConfig.OneTimeUserPassword": {"null", "null", true},
				"AppConfig.forcePIN":            {"true", "false", false},
			},
		},
		{
			name:        "an array or a dictionary under a boolean name is masked; real array and dictionary exemptions are not",
			payloadType: "",
			from:        `{"App":{"OneTimeUserPassword":true,"CredentialBundleIDACL":["a"],"AuthorizationGroups":{"r":"admin"}}}`,
			to:          `{"App":{"OneTimeUserPassword":["SYNTHETIC-ARRAY"],"CredentialBundleIDACL":["b"],"AuthorizationGroups":{"r":"staff"}}}`,
			want: map[string]shown{
				"App.OneTimeUserPassword":   {"null", "null", true},
				"App.CredentialBundleIDACL": {`["a"]`, `["b"]`, false},
				"App.AuthorizationGroups.r": {`"admin"`, `"staff"`, false},
			},
		},
		{
			name:        "a dictionary under a boolean name inside a shown value",
			payloadType: "",
			from:        `{"List":[{"OneTimeUserPassword":{"v":"SYNTHETIC-DICT"},"forcePIN":true}]}`,
			to:          `{"List":[]}`,
			want: map[string]shown{
				"List": {"null", "null", true},
			},
		},
		{
			name:        "a string under a boolean-only exemption inside a shown value",
			payloadType: "",
			from:        `{"List":[{"OneTimeUserPassword":"SYNTHETIC-OLD","forcePIN":true}]}`,
			to:          `{"List":[]}`,
			want: map[string]shown{
				"List": {"null", "null", true},
			},
		},
	}
	for _, tc := range cases {
		changes, truncated, err := DiffPayloadsWithValues([]byte(tc.from), []byte(tc.to), tc.payloadType, ownerMasking, 1<<20)
		if err != nil || truncated {
			t.Fatalf("%s: %v %t", tc.name, err, truncated)
		}
		got := map[string]shown{}
		for _, change := range changes {
			got[change.Path] = shown{string(change.From), string(change.To), change.Masked}
		}
		if len(got) != len(tc.want) {
			t.Errorf("%s: changes = %+v\nwant %+v", tc.name, got, tc.want)
		}
		for path, want := range tc.want {
			if got[path] != want {
				t.Errorf("%s: %s = %+v, want %+v", tc.name, path, got[path], want)
			}
		}
		encoded, _ := json.Marshal(changes)
		if strings.Contains(string(encoded), "SYNTHETIC-") {
			t.Errorf("%s: masked value leaked: %s", tc.name, encoded)
		}
	}
}

func TestDiffPayloadsWithValuesNeedsBothMaskingRules(t *testing.T) {
	for _, mask := range []Masking{{Key: ownerMasking.Key, Path: ownerMasking.Path}, {Key: ownerMasking.Key, Inline: ownerMasking.Inline}, {Path: ownerMasking.Path, Inline: ownerMasking.Inline}} {
		if _, _, err := DiffPayloadsWithValues([]byte(`{}`), []byte(`{"a":1}`), "", mask, 1<<20); err == nil {
			t.Fatal("a half masking rule was accepted")
		}
	}
}
