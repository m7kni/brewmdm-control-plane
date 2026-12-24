package auditexport

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// BMC-0434. The audit export masks inside the base64 declaration JSON items of
// a com.apple.declarations Declarations member with the same rules, and masks
// an item it cannot decode, or that is oversized, whole.
const (
	inlineMaxBytes = 1 << 20
	inlineMaxDepth = 3
)

func inlineItem(declaration string) string {
	return base64.StdEncoding.EncodeToString([]byte(declaration))
}

const inlineSecretDeclaration = `{"Type":"com.apple.configuration.example","Identifier":"example.one","Payload":{"Host":"vpn.example.test","Password":"SYNTHETIC-INLINE-PASSWORD","OneTimeUserPassword":"SYNTHETIC-INLINE-BOOLNAME","forcePIN":true,` +
	`"Nested":{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"SYNTHETIC-INLINE-P12","Label":"corp"}}}`

func TestRedactMasksInsideInlineDeclarationItems(t *testing.T) {
	payload := map[string]any{
		"PayloadType": "com.apple.declarations",
		"Declarations": []any{
			inlineItem(inlineSecretDeclaration),
			inlineItem(`{"Type":"com.apple.configuration.plain","Identifier":"example.two","Payload":{"Note":"visible"}}`),
		},
		"PayloadDisplayName": "declarations",
	}
	raw, err := json.Marshal(map[string]any{"payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	out := string(redact(raw))
	for _, leak := range []string{"SYNTHETIC-INLINE-PASSWORD", "SYNTHETIC-INLINE-BOOLNAME", "SYNTHETIC-INLINE-P12", inlineItem(inlineSecretDeclaration)} {
		if strings.Contains(out, leak) {
			t.Errorf("audit export leaked %q: %s", leak, out)
		}
	}
	for _, visible := range []string{"vpn.example.test", `"forcePIN":true`, `"Label":"corp"`, "example.one", `"Note":"visible"`, `"PayloadDisplayName":"declarations"`} {
		if !strings.Contains(out, visible) {
			t.Errorf("audit export hid %s: %s", visible, out)
		}
	}
}

func TestRedactMasksUndecodableAndOversizedInlineDeclarationItems(t *testing.T) {
	oversized := inlineItem(`{"Type":"x","Payload":{"Note":"` + strings.Repeat("a", inlineMaxBytes) + `"}}`)
	items := []any{
		"SYNTHETIC-NOT-BASE64!!",
		inlineItem(`not json SYNTHETIC-NOT-JSON`),
		inlineItem(`["SYNTHETIC-ARRAY-ITEM"]`),
		inlineItem(`{"Type":"x"} SYNTHETIC-TRAILING`),
		oversized,
		float64(7),
		nil,
	}
	raw, err := json.Marshal(map[string]any{"PayloadType": "com.apple.declarations", "Declarations": items})
	if err != nil {
		t.Fatal(err)
	}
	out := string(redact(raw))
	var decoded struct {
		Declarations []any `json:"Declarations"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Declarations) != len(items) {
		t.Fatalf("items = %d, want %d: %s", len(decoded.Declarations), len(items), out)
	}
	for index, item := range decoded.Declarations {
		if item != "[redacted]" {
			t.Errorf("item %d passed through: %v", index, item)
		}
	}
	if strings.Contains(out, "SYNTHETIC") || strings.Contains(out, "aaaa") {
		t.Errorf("audit export leaked: %.200s", out)
	}
}

func TestRedactMasksAnInlineDeclarationsMemberThatIsNotAnArray(t *testing.T) {
	out := string(redact(json.RawMessage(`{"PayloadType":"com.apple.declarations","Declarations":"SYNTHETIC-STRING"}`)))
	if strings.Contains(out, "SYNTHETIC") {
		t.Errorf("audit export leaked: %s", out)
	}
	out = string(redact(json.RawMessage(`{"PayloadType":"com.apple.wifi.managed","Declarations":["visible-elsewhere"]}`)))
	if !strings.Contains(out, "visible-elsewhere") {
		t.Errorf("a Declarations member of another payload type is masked: %s", out)
	}
}

// An inline declaration holding another inline declarations payload is read
// to a bounded depth, then masked whole.
func TestRedactBoundsInlineDeclarationNesting(t *testing.T) {
	declaration := `{"Level":"level-5","Payload":{"Password":"SYNTHETIC-DEEP"}}`
	for level := 4; level >= 0; level-- {
		declaration = `{"Level":"level-` + string(rune('0'+level)) + `","PayloadType":"com.apple.declarations","Declarations":["` + inlineItem(declaration) + `"]}`
	}
	out := string(redact(json.RawMessage(declaration)))
	for _, visible := range []string{"level-0", "level-1", "level-2", "level-3"} {
		if !strings.Contains(out, visible) {
			t.Errorf("audit export hid %s within the bound: %s", visible, out)
		}
	}
	for _, hidden := range []string{"level-4", "level-5", "SYNTHETIC-DEEP"} {
		if strings.Contains(out, hidden) {
			t.Errorf("audit export read past the bound (%s): %s", hidden, out)
		}
	}
	if !strings.Contains(out, "[redacted]") {
		t.Errorf("the item past the bound is not masked whole: %s", out)
	}
}
