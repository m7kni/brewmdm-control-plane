package builderread

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func secretByName(key string) bool {
	return strings.Contains(strings.ToLower(key), "secret") || strings.Contains(strings.ToLower(key), "password")
}

// nameOnly is secretByName with no path rule, for the tests that predate
// path masking.
var nameOnly = Masking{Key: func(key, _ string) bool { return secretByName(key) }, Path: func(string, string) bool { return false }, Inline: func(string, string) bool { return false }}

func TestDiffPayloadsWithValuesShowsOldAndNewAndMasksByKeyName(t *testing.T) {
	from := []byte(`{"MinimumLength":12,"Note":"my password is here","Wifi":{"Password":"old-pw","SSID":"corp"},"List":[{"SharedSecret":"s1","Name":"a"}],"Gone":{"Inner":1},"Same":{"Password":"keep"}}`)
	to := []byte(`{"MinimumLength":14,"Note":"my secret is here","Wifi":{"Password":"new-pw","SSID":"corp-2"},"List":[{"SharedSecret":"s2","Name":"b"}],"New":{"SharedSecret":"s3"},"Same":{"Password":"keep"}}`)
	changes, truncated, err := DiffPayloadsWithValues(from, to, "", nameOnly, 1<<20)
	if err != nil || truncated {
		t.Fatal(err, truncated)
	}
	type shown struct {
		from, to string
		masked   bool
	}
	got := map[string]shown{}
	for _, change := range changes {
		got[change.Path] = shown{string(change.From), string(change.To), change.Masked}
	}
	want := map[string]shown{
		"MinimumLength": {"12", "14", false},
		// Masking reads key names, never a value's content.
		"Note":          {`"my password is here"`, `"my secret is here"`, false},
		"Wifi.SSID":     {`"corp"`, `"corp-2"`, false},
		"Wifi.Password": {"null", "null", true},
		"List":          {"null", "null", true},
		"Gone":          {`{"Inner":1}`, "null", false},
		"New":           {"null", "null", true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changes = %+v\nwant %+v", got, want)
	}
	encoded, _ := json.Marshal(changes)
	for _, secret := range []string{"old-pw", "new-pw", "s1", "s2", "s3", "keep"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("masked value %q leaked: %s", secret, encoded)
		}
	}
	// Kinds still say which side exists, so a null value is never ambiguous.
	for _, change := range changes {
		switch change.Path {
		case "New":
			if change.FromKind != nil || change.ToKind == nil || *change.ToKind != "object" {
				t.Fatalf("New kinds = %+v", change)
			}
		case "Wifi.Password":
			if change.FromKind == nil || change.ToKind == nil {
				t.Fatalf("masked change lost its kinds: %+v", change)
			}
		}
	}
}

func TestDiffPayloadsWithValuesKeepsNumbersAndTextExact(t *testing.T) {
	changes, _, err := DiffPayloadsWithValues([]byte(`{"N":1.50,"T":"a<b&c"}`), []byte(`{"N":2.25e3,"T":"é\n"}`), "", nameOnly, 1<<20)
	if err != nil || len(changes) != 2 {
		t.Fatalf("%v %+v", err, changes)
	}
	for _, change := range changes {
		var from, to any
		if json.Unmarshal(change.From, &from) != nil || json.Unmarshal(change.To, &to) != nil {
			t.Fatalf("not valid JSON: %+v", change)
		}
	}
	if string(changes[0].From) != `1.50` || string(changes[0].To) != `2.25e3` {
		t.Fatalf("number literal changed: %s -> %s", changes[0].From, changes[0].To)
	}
}

func TestDiffPayloadsWithValuesNeedsAMaskAndAnObject(t *testing.T) {
	if _, _, err := DiffPayloadsWithValues([]byte(`{}`), []byte(`{"a":1}`), "", Masking{}, 1<<20); err == nil {
		t.Fatal("nil mask accepted")
	}
	if _, _, err := DiffPayloadsWithValues([]byte(`[]`), []byte(`{}`), "", nameOnly, 1<<20); err == nil {
		t.Fatal("non-object payload accepted")
	}
}

func TestDiffPayloadsWithValuesStopsAtTheByteBound(t *testing.T) {
	var builder strings.Builder
	builder.WriteString("{")
	for index := 0; index < 50; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`"k` + string(rune('a'+index%26)) + itoa(index) + `":"` + strings.Repeat("v", 60) + `"`)
	}
	builder.WriteString("}")
	all, truncated, err := DiffPayloadsWithValues([]byte(`{}`), []byte(builder.String()), "", nameOnly, 1<<20)
	if err != nil || truncated || len(all) != 50 {
		t.Fatalf("len=%d truncated=%v err=%v", len(all), truncated, err)
	}
	encoded, _ := json.Marshal(all[:10])
	budget := len(encoded) // ten entries and their commas fit; the eleventh does not
	limited, truncated, err := DiffPayloadsWithValues([]byte(`{}`), []byte(builder.String()), "", nameOnly, budget)
	if err != nil || !truncated || len(limited) != 10 || !reflect.DeepEqual(limited, all[:10]) {
		t.Fatalf("len=%d truncated=%v err=%v", len(limited), truncated, err)
	}
	if empty, truncated, _ := DiffPayloadsWithValues([]byte(`{}`), []byte(builder.String()), "", nameOnly, 1); !truncated || len(empty) != 0 {
		t.Fatalf("one-byte bound kept %d changes", len(empty))
	}
}

// #1723: a relay's stored revision holds a reference where a sealed header value
// belongs. No read shows it, whatever the header is called.
func TestDiffPayloadsWithValuesMasksProtectedReferences(t *testing.T) {
	const reference = "BREWMDM-PROTECTED:7b0e5f3a-0c52-4d52-9d5d-0f8d6f3f5f11"
	from := []byte(`{"VisibleName":"a","Relays":[{"HTTP3RelayURL":"https://relay.example.test/","AdditionalHTTPHeaderFields":{"X-Tag":"` + reference + `"}}]}`)
	to := []byte(`{"VisibleName":"b","Relays":[{"HTTP3RelayURL":"https://other.example.test/","AdditionalHTTPHeaderFields":{"X-Tag":"plain"}}]}`)
	changes, truncated, err := DiffPayloadsWithValues(from, to, "com.apple.configuration.network.relay", ownerMasking, 1<<20)
	if err != nil || truncated || len(changes) != 2 {
		t.Fatal(changes, truncated, err)
	}
	for _, change := range changes {
		if strings.Contains(string(change.From)+string(change.To), "BREWMDM-PROTECTED") {
			t.Fatalf("%s shows a protected reference", change.Path)
		}
		if change.Masked != (change.Path == "Relays") {
			t.Fatalf("%s masked = %v", change.Path, change.Masked)
		}
	}
}
