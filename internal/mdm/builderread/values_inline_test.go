package builderread

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// BMC-0434. The Owner diff-with-values decodes the base64 declaration JSON
// items of a com.apple.declarations Declarations member and masks inside them
// with the same rules; an item that does not decode is masked whole.
func inlineItem(declaration string) string {
	return base64.StdEncoding.EncodeToString([]byte(declaration))
}

func marshalPayload(t *testing.T, payload map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func marshalPayloadItems(t *testing.T, items []any) []byte {
	t.Helper()
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func inlineDeclaration(host, secret string) string {
	return `{"Type":"com.apple.configuration.example","Identifier":"example.one","Payload":{"Host":"` + host + `","Password":"` + secret + `","OneTimeUserPassword":"` + secret + `-BOOL","forcePIN":true,` +
		`"Nested":{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"` + secret + `-P12","Label":"corp"}}}`
}

func TestDiffPayloadsWithValuesMasksInsideInlineDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name        string
		payloadType string
		wrap        func(items []any) map[string]any
		keys        string
	}{
		{"top-level payload of the declarations type", "com.apple.declarations", func(items []any) map[string]any { return map[string]any{"Declarations": items} }, "Declarations"},
		{"nested payload with its own type", "", func(items []any) map[string]any {
			return map[string]any{"Wrapper": map[string]any{"PayloadType": "com.apple.declarations", "Declarations": items}}
		}, "Wrapper.Declarations"},
		{"inside a shown value", "", func(items []any) map[string]any {
			return map[string]any{"List": []any{map[string]any{"PayloadType": "com.apple.declarations", "Declarations": items}}}
		}, "List"},
	} {
		from := marshalPayload(t, tc.wrap([]any{inlineItem(inlineDeclaration("old.example.test", "SYNTHETIC-OLD"))}))
		to := marshalPayload(t, tc.wrap([]any{inlineItem(inlineDeclaration("new.example.test", "SYNTHETIC-NEW")), inlineItem(`{"Type":"x","Identifier":"two"}`)}))
		changes, truncated, err := DiffPayloadsWithValues(from, to, tc.payloadType, ownerMasking, 1<<20)
		if err != nil || truncated {
			t.Fatalf("%s: %v %t", tc.name, err, truncated)
		}
		var found bool
		for _, change := range changes {
			if change.Path != tc.keys {
				continue
			}
			found = true
			if !change.Masked {
				t.Errorf("%s: the change is not marked masked", tc.name)
			}
			for _, side := range []string{string(change.From), string(change.To)} {
				for _, leak := range []string{"SYNTHETIC", inlineItem(inlineDeclaration("old.example.test", "SYNTHETIC-OLD")), inlineItem(inlineDeclaration("new.example.test", "SYNTHETIC-NEW"))} {
					if strings.Contains(side, leak) {
						t.Errorf("%s: leaked %q: %s", tc.name, leak, side)
					}
				}
			}
			if string(change.From) != "null" || string(change.To) != "null" {
				t.Errorf("%s: both secret-containing containers must be withheld", tc.name)
			}
		}
		if !found {
			t.Errorf("%s: no change at %s: %+v", tc.name, tc.keys, changes)
		}
	}
}

func TestDiffPayloadsWithValuesMasksUndecodableInlineDeclarationsWhole(t *testing.T) {
	oversized := inlineItem(`{"Type":"x","Payload":{"Note":"` + strings.Repeat("a", 2<<20) + `"}}`)
	items := []any{"SYNTHETIC-NOT-BASE64!!", inlineItem(`not json SYNTHETIC-NOT-JSON`), inlineItem(`["SYNTHETIC-ARRAY"]`), inlineItem(`{"Type":"x"} SYNTHETIC-TRAILING`), oversized, float64(7), nil}
	from := marshalPayload(t, map[string]any{"Declarations": []any{}})
	to := marshalPayload(t, map[string]any{"Declarations": items})
	changes, _, err := DiffPayloadsWithValues(from, to, "com.apple.declarations", ownerMasking, 1<<20)
	if err != nil || len(changes) != 1 {
		t.Fatalf("%v %+v", err, changes)
	}
	if string(changes[0].From) != "null" || string(changes[0].To) != "null" {
		t.Fatal("both containers must be withheld")
	}
	// Keep the decoder's per-item refusal proof below the display boundary.
	masked, _ := maskNested(marshalPayloadItems(t, items), ownerMasking, true)
	var shown []any
	if err := json.Unmarshal(masked, &shown); err != nil || len(shown) != len(items) {
		t.Fatal("inline item masking failed")
	}
	for index, item := range shown {
		if item != MaskedPlaceholder {
			t.Errorf("item %d passed through: %v", index, item)
		}
	}
	if !changes[0].Masked || strings.Contains(string(changes[0].To), "SYNTHETIC") || strings.Contains(string(changes[0].To), "aaaa") {
		t.Errorf("masked=%t to=%.200s", changes[0].Masked, changes[0].To)
	}
}

func TestDiffPayloadsWithValuesMasksAnInlineDeclarationsMemberOfTheWrongShape(t *testing.T) {
	// A string where the array should be: masked whole.
	changes, _, err := DiffPayloadsWithValues([]byte(`{"Declarations":"SYNTHETIC-OLD"}`), []byte(`{"Declarations":"SYNTHETIC-NEW"}`), "com.apple.declarations", ownerMasking, 1<<20)
	if err != nil || len(changes) != 1 || strings.Contains(string(changes[0].From)+string(changes[0].To), "SYNTHETIC") || !changes[0].Masked {
		t.Errorf("%v %+v", err, changes)
	}
	// A dictionary where the array should be: nothing under it is shown.
	changes, _, err = DiffPayloadsWithValues([]byte(`{"Declarations":{"k":"SYNTHETIC-OLD"}}`), []byte(`{"Declarations":{"k":"SYNTHETIC-NEW"}}`), "com.apple.declarations", ownerMasking, 1<<20)
	if err != nil || len(changes) != 1 || strings.Contains(string(changes[0].From)+string(changes[0].To), "SYNTHETIC") || !changes[0].Masked {
		t.Errorf("%v %+v", err, changes)
	}
	// Another payload type keeps its Declarations member.
	changes, _, err = DiffPayloadsWithValues([]byte(`{"Declarations":["a"]}`), []byte(`{"Declarations":["b"]}`), "com.apple.wifi.managed", ownerMasking, 1<<20)
	if err != nil || len(changes) != 1 || string(changes[0].From) != `["a"]` || changes[0].Masked {
		t.Errorf("%v %+v", err, changes)
	}
}

func TestDiffPayloadsWithValuesBoundsInlineDeclarationNesting(t *testing.T) {
	declaration := `{"Level":"level-5","Payload":{"Password":"SYNTHETIC-DEEP"}}`
	for level := 4; level >= 0; level-- {
		declaration = `{"Level":"level-` + string(rune('0'+level)) + `","PayloadType":"com.apple.declarations","Declarations":["` + inlineItem(declaration) + `"]}`
	}
	changes, _, err := DiffPayloadsWithValues([]byte(`{"Wrapper":{}}`), []byte(`{"Wrapper":`+declaration+`}`), "", ownerMasking, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range changes {
		if change.Path == "Wrapper.Declarations" && (!change.Masked || string(change.To) != "null") {
			t.Fatal("bounded inline container must be withheld")
		}
	}
	// The display now withholds the container; retain the depth-bound proof
	// against the same masking walk that classifies it.
	out, _ := maskNested(json.RawMessage(declaration), ownerMasking, false)
	text := string(out)
	for _, visible := range []string{"level-0", "level-1", "level-2", "level-3"} {
		if !strings.Contains(text, visible) {
			t.Errorf("hid %s within the bound: %s", visible, text)
		}
	}
	for _, hidden := range []string{"level-4", "level-5", "SYNTHETIC-DEEP"} {
		if strings.Contains(text, hidden) {
			t.Errorf("read past the bound (%s): %s", hidden, text)
		}
	}
}

// R434: the inline decision is made from both sides, so a payload type that
// changes between revisions never leaves one side's blob shown.
func TestDiffPayloadsWithValuesMasksInlineDeclarationsWhenThePayloadTypeChanges(t *testing.T) {
	secret := inlineItem(`{"Type":"x","Payload":{"Password":"SYNTHETIC-TYPE-CHANGE"}}`)
	other := inlineItem(`{"Type":"y","Payload":{"Password":"SYNTHETIC-OTHER-SIDE"}}`)
	build := func(payloadType, item string) []byte {
		return marshalPayload(t, map[string]any{"Inner": map[string]any{"PayloadType": payloadType, "Declarations": []any{item}}})
	}
	for name, sides := range map[string][2]string{
		"declarations to other": {"com.apple.declarations", "com.apple.wifi.managed"},
		"other to declarations": {"com.apple.wifi.managed", "com.apple.declarations"},
	} {
		changes, _, err := DiffPayloadsWithValues(build(sides[0], secret), build(sides[1], other), "", ownerMasking, 1<<20)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var member *ValueChange
		for index := range changes {
			if changes[index].Path == "Inner.Declarations" {
				member = &changes[index]
			}
		}
		if member == nil {
			t.Fatalf("%s: no change at Inner.Declarations: %+v", name, changes)
		}
		text := string(member.From) + string(member.To)
		if strings.Contains(text, "SYNTHETIC") || strings.Contains(text, secret) || strings.Contains(text, other) || !member.Masked {
			t.Errorf("%s: masked=%t leaked: %s", name, member.Masked, text)
		}
	}
}
