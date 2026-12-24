package builderread

import (
	"encoding/json"
	"strings"
	"testing"
)

// #1106. The Owner diff-with-values never shows a value under
// PlatformSSO.AdditionalHTTPHeaders: not for a changed header, an added or
// removed dictionary, or a shown PlatformSSO container that holds one.
func TestDiffPayloadsWithValuesMasksPlatformSSOAdditionalHTTPHeaders(t *testing.T) {
	const payloadType = "com.apple.configuration.extensible-sso"
	for name, sides := range map[string][2]string{
		"changed header": {
			`{"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Test":"SYNTHETIC-OLD"}}}`,
			`{"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Test":"SYNTHETIC-NEW"}}}`,
		},
		"added header": {
			`{"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Old":"SYNTHETIC-OLD"}}}`,
			`{"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Old":"SYNTHETIC-OLD","X-New":"SYNTHETIC-NEW"}}}`,
		},
		"added dictionary": {
			`{"PlatformSSO":{"AuthenticationMethod":"Password"}}`,
			`{"PlatformSSO":{"AuthenticationMethod":"Password","AdditionalHTTPHeaders":{"X-Test":"SYNTHETIC-NEW"}}}`,
		},
		"added container": {
			`{"Hosts":[]}`,
			`{"Hosts":[],"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Test":"SYNTHETIC-NEW"}}}`,
		},
		"removed container": {
			`{"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Test":"SYNTHETIC-OLD"}}}`,
			`{"Hosts":[]}`,
		},
		"retyped dictionary": {
			`{"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Test":"SYNTHETIC-OLD"}}}`,
			`{"PlatformSSO":{"AdditionalHTTPHeaders":"SYNTHETIC-NEW"}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			changes, _, err := DiffPayloadsWithValues([]byte(sides[0]), []byte(sides[1]), payloadType, ownerMasking, 1<<16)
			if err != nil {
				t.Fatal(err)
			}
			if len(changes) == 0 {
				t.Fatal("no changes reported")
			}
			encoded, err := json.Marshal(changes)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), "SYNTHETIC-") {
				t.Fatalf("diff leaked a header value: %s", encoded)
			}
			for _, change := range changes {
				if change.Keys[0] == "PlatformSSO" && !change.Masked {
					t.Errorf("%v is not masked: %s", change.Keys, encoded)
				}
			}
		})
	}
}
