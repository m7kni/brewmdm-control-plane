package auditexport

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestSensitiveInlineRulesNameCatalogueDeclarations(t *testing.T) {
	catalogue, err := schema.LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	arrays := map[string]bool{}
	items := map[string]bool{}
	for _, summary := range catalogue.Types {
		descriptor, found, err := schema.LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil || !found {
			t.Fatalf("descriptor %s/%s: found=%t err=%v", summary.Family, summary.Schema, found, err)
		}
		for _, field := range descriptor.Type.Fields {
			switch {
			case field.ValueType == "array" && field.Path == field.WireKey:
				arrays[descriptor.Type.PayloadType+"\x00"+field.WireKey] = true
			case field.ValueType == "data" && field.ArrayItem && strings.Count(field.Path, ".") == 1:
				items[descriptor.Type.PayloadType+"\x00"+strings.SplitN(field.Path, ".", 2)[0]] = true
			}
		}
	}
	if len(sensitiveKeyRules.Inline) == 0 {
		t.Fatal("no inline declaration rule")
	}
	for _, rule := range sensitiveKeyRules.Inline {
		id := rule.PayloadType + "\x00" + rule.Key
		if !arrays[id] || !items[id] {
			t.Errorf("inline rule %s %s does not name a top-level array of data items in the catalogue", rule.PayloadType, rule.Key)
		}
		if strings.TrimSpace(rule.Holds) == "" {
			t.Errorf("inline rule %s %s says nothing about what it holds", rule.PayloadType, rule.Key)
		}
		if !SensitiveInline(rule.PayloadType, rule.Key) || !SensitiveInline(strings.ToUpper(rule.PayloadType), strings.ToLower(rule.Key)) {
			t.Errorf("inline rule %s %s does not match", rule.PayloadType, rule.Key)
		}
	}
	if SensitiveInline("", "Declarations") || SensitiveInline("com.apple.wifi.managed", "Declarations") || SensitiveInline("com.apple.declarations", "PayloadType") {
		t.Error("inline masking reaches past its rules")
	}
}

func TestDecodeInlineDeclaration(t *testing.T) {
	const declaration = `{"Type":"x","Payload":{"N":12345678901234567890}}`
	for name, encoding := range map[string]*base64.Encoding{"std": base64.StdEncoding, "rawstd": base64.RawStdEncoding, "url": base64.URLEncoding, "rawurl": base64.RawURLEncoding} {
		object, ok := DecodeInlineDeclaration(encoding.EncodeToString([]byte(declaration)))
		if !ok || object["Type"] != "x" {
			t.Errorf("%s: %v %v", name, object, ok)
		}
	}
	spaced := base64.StdEncoding.EncodeToString([]byte(declaration))
	if _, ok := DecodeInlineDeclaration(spaced[:8] + "\r\n " + spaced[8:]); !ok {
		t.Error("whitespace inside base64 must be ignored")
	}
	if object, ok := DecodeInlineDeclaration(map[string]any{"a": 1}); !ok || object["a"] != 1 {
		t.Error("an object item must pass through to be masked")
	}
	for name, item := range map[string]any{
		"empty":    "",
		"not b64":  "###",
		"array":    base64.StdEncoding.EncodeToString([]byte(`[1]`)),
		"scalar":   base64.StdEncoding.EncodeToString([]byte(`"x"`)),
		"null":     base64.StdEncoding.EncodeToString([]byte(`null`)),
		"trailing": base64.StdEncoding.EncodeToString([]byte(`{} {}`)),
		"number":   float64(1),
		"nil":      nil,
		"array in": []any{"x"},
		"huge":     strings.Repeat("A", MaxInlineDeclarationBytes*2+1),
		"oversize": base64.StdEncoding.EncodeToString([]byte(`{"a":"` + strings.Repeat("b", MaxInlineDeclarationBytes) + `"}`)),
	} {
		if object, ok := DecodeInlineDeclaration(item); ok {
			t.Errorf("%s decoded to %v", name, object)
		}
	}
}

// The vectors file is read by this test and by the web decoder's test, so the
// two decoders accept and refuse the same items and share the same bounds.
func TestInlineDeclarationVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/inline_declaration_vectors_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		MaxDecodedBytes int `json:"maxDecodedBytes"`
		MaxDepth        int `json:"maxDepth"`
		Accept          []struct{ Name, Item string }
		Refuse          []struct{ Name, Item string }
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.MaxDecodedBytes != MaxInlineDeclarationBytes || vectors.MaxDepth != MaxInlineDeclarationDepth {
		t.Errorf("bounds = %d bytes, depth %d; the vectors say %d, %d", MaxInlineDeclarationBytes, MaxInlineDeclarationDepth, vectors.MaxDecodedBytes, vectors.MaxDepth)
	}
	if len(vectors.Accept) < 5 || len(vectors.Refuse) < 10 {
		t.Fatalf("vectors are thin: %d accept, %d refuse", len(vectors.Accept), len(vectors.Refuse))
	}
	for _, vector := range vectors.Accept {
		if _, ok := DecodeInlineDeclaration(vector.Item); !ok {
			t.Errorf("%s: refused", vector.Name)
		}
	}
	for _, vector := range vectors.Refuse {
		if object, ok := DecodeInlineDeclaration(vector.Item); ok {
			t.Errorf("%s: decoded to %v", vector.Name, object)
		}
	}
}
