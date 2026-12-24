package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestParseProfileListOwnershipMatchesUUIDValue(t *testing.T) {
	t.Parallel()
	const identifier = "com.example.profile"
	const expectedUUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{
		map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": strings.ToUpper(expectedUUID), "Source": declarativeProfileSource},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseProfileListOwnership(raw, identifier, expectedUUID)
	if err != nil || got != ProfileListDDMSource {
		t.Fatalf("uppercase device UUID against lowercase stored UUID: got %q, %v; want %q", got, err, ProfileListDDMSource)
	}
}

func TestParseProfileListOwnershipFailsClosed(t *testing.T) {
	t.Parallel()
	encode := func(t *testing.T, profiles []any) []byte {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{"ProfileList": profiles})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	id, uuid := "com.example.profile", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	for name, test := range map[string]struct {
		raw     []byte
		want    ProfileListOwnership
		invalid bool
	}{
		"absent":                      {raw: encode(t, nil), want: ProfileListAbsent},
		"without source":              {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid}}), want: ProfileListNoSource},
		"ddm":                         {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid, "Source": declarativeProfileSource}}), want: ProfileListDDMSource},
		"unknown source":              {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid, "Source": "Other"}}), invalid: true},
		"duplicate pair":              {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid}, map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid}}), invalid: true},
		"case variant duplicate pair": {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid}, map[string]any{"PayloadIdentifier": id, "PayloadUUID": strings.ToUpper(uuid)}}), invalid: true},
		"case variant UUID conflict":  {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid}, map[string]any{"PayloadIdentifier": "com.example.other", "PayloadUUID": strings.ToUpper(uuid)}}), invalid: true},
		"identifier conflict":         {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": uuid}, map[string]any{"PayloadIdentifier": id, "PayloadUUID": "cccccccc-cccc-4ccc-8ccc-cccccccccccc"}}), invalid: true},
		"different UUID":              {raw: encode(t, []any{map[string]any{"PayloadIdentifier": id, "PayloadUUID": "cccccccc-cccc-4ccc-8ccc-cccccccccccc"}}), want: ProfileListAbsent},
		"different identifier":        {raw: encode(t, []any{map[string]any{"PayloadIdentifier": "com.example.other", "PayloadUUID": uuid}}), want: ProfileListAbsent},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseProfileListOwnership(test.raw, id, uuid)
			if test.invalid {
				if err == nil {
					t.Fatal("accepted invalid witness")
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestParseProfileListOwnershipRejectsNoncanonicalUUIDs(t *testing.T) {
	t.Parallel()
	const identifier = "com.example.profile"
	const canonical = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	for name, value := range map[string]string{
		"malformed":  "zbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		"compact":    strings.ReplaceAll(canonical, "-", ""),
		"URN":        "urn:uuid:" + canonical,
		"braced":     "{" + canonical + "}",
		"whitespace": " " + canonical,
	} {
		t.Run(name, func(t *testing.T) {
			for _, target := range []string{"expected", "device"} {
				t.Run(target, func(t *testing.T) {
					expected, observed := canonical, canonical
					if target == "expected" {
						expected = value
					} else {
						observed = value
					}
					raw, err := plist.Marshal(map[string]any{"ProfileList": []any{
						map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": observed},
					}})
					if err != nil {
						t.Fatal(err)
					}
					got, err := ParseProfileListOwnership(raw, identifier, expected)
					if got != "" || !errors.Is(err, ErrInvalidProfileListWitness) {
						t.Fatalf("got %q, %v; want invalid witness", got, err)
					}
				})
			}
		})
	}
}
