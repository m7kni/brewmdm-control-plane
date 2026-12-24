package auditexport

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// BMC-0414 repair. The audit export redacts event data by key name, so a
// widened masking list must not start hiding evidence fields. This pins the
// verdict for every key the audit package writes into event data, and for
// every key the database constraints read, against the rule as it stood before
// BMC-0414. A key whose verdict changed must be listed, with a reason, in
// testdata/audit_key_verdict_changes_v1.json.

// baseSensitiveKey is the masking rule before BMC-0414, kept here verbatim as
// the comparison point.
func baseSensitiveKey(key string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
	for _, fragment := range []string{"secret", "token", "password", "credential", "privatekey", "ciphertext", "wrappedvalue", "authorization", "cookie"} {
		if strings.Contains(normalized, fragment) {
			return true
		}
	}
	return false
}

type auditKeyVerdictChanges struct {
	NewlyMasked   map[string]string `json:"newlyMasked"`
	NewlyUnmasked map[string]string `json:"newlyUnmasked"`
}

// auditDataKeys returns every JSON key the audit package can write into event
// data (struct tags and map-literal keys in its non-test files) and every key
// the database schema reads from event data.
func auditDataKeys(t *testing.T) map[string]string {
	t.Helper()
	keys := map[string]string{}
	files, err := filepath.Glob("../audit/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no audit sources found: %v", err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.Field:
				if typed.Tag == nil {
					return true
				}
				tag, err := strconv.Unquote(typed.Tag.Value)
				if err != nil {
					return true
				}
				for _, part := range strings.Fields(tag) {
					if !strings.HasPrefix(part, "json:\"") {
						continue
					}
					name := strings.Split(strings.TrimSuffix(strings.TrimPrefix(part, "json:\""), "\""), ",")[0]
					if name != "" && name != "-" {
						keys[name] = file
					}
				}
			case *ast.CompositeLit:
				mapType, ok := typed.Type.(*ast.MapType)
				if !ok {
					return true
				}
				if ident, ok := mapType.Key.(*ast.Ident); !ok || ident.Name != "string" {
					return true
				}
				for _, element := range typed.Elts {
					pair, ok := element.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if literal, ok := pair.Key.(*ast.BasicLit); ok && literal.Kind == token.STRING {
						if name, err := strconv.Unquote(literal.Value); err == nil && name != "" {
							keys[name] = file
						}
					}
				}
			}
			return true
		})
	}
	schemaFiles, err := filepath.Glob("../../db/schema/*.sql")
	if err != nil || len(schemaFiles) == 0 {
		t.Fatalf("no schema fragments found: %v", err)
	}
	read := regexp.MustCompile(`(?i)\bdata\s*(\?&|\?\||\?|->>|->|#>>|#>|-)\s*(array\s*\[[^\]]*\]|'[^']*')`)
	quoted := regexp.MustCompile(`'([^']+)'`)
	for _, file := range schemaFiles {
		raw, err := os.ReadFile(filepath.Clean(file))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range read.FindAllStringSubmatch(string(raw), -1) {
			for _, key := range quoted.FindAllStringSubmatch(match[2], -1) {
				keys[key[1]] = file
			}
		}
	}
	return keys
}

func TestAuditEventDataKeysKeepTheirMaskingVerdict(t *testing.T) {
	raw, err := os.ReadFile("testdata/audit_key_verdict_changes_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var allowed auditKeyVerdictChanges
	if err := json.Unmarshal(raw, &allowed); err != nil {
		t.Fatal(err)
	}
	keys := auditDataKeys(t)
	if len(keys) < 120 {
		t.Fatalf("only %d audit keys found; the enumeration is broken", len(keys))
	}
	for _, mustSee := range []string{"pinIncluded", "challengeId", "tokenId", "commandUuid"} {
		if _, found := keys[mustSee]; !found {
			t.Errorf("the audit key enumeration lost %s", mustSee)
		}
	}

	var newlyMasked, newlyUnmasked []string
	for key := range keys {
		before, after := baseSensitiveKey(key), sensitiveKey(key)
		switch {
		case !before && after:
			if _, listed := allowed.NewlyMasked[key]; !listed {
				newlyMasked = append(newlyMasked, key)
			}
		case before && !after:
			if _, listed := allowed.NewlyUnmasked[key]; !listed {
				newlyUnmasked = append(newlyUnmasked, key)
			}
		}
	}
	sort.Strings(newlyMasked)
	sort.Strings(newlyUnmasked)
	if len(newlyMasked) > 0 {
		t.Errorf("audit keys the rule now masks that the base rule showed (narrow the rule, or list them in audit_key_verdict_changes_v1.json with a reason):\n  %s", strings.Join(newlyMasked, "\n  "))
	}
	if len(newlyUnmasked) > 0 {
		t.Errorf("audit keys the rule now shows that the base rule masked:\n  %s", strings.Join(newlyUnmasked, "\n  "))
	}

	// A listed change that no longer happens has rotted.
	for key, reason := range allowed.NewlyMasked {
		if _, found := keys[key]; !found || baseSensitiveKey(key) || !sensitiveKey(key) || strings.TrimSpace(reason) == "" {
			t.Errorf("newlyMasked entry %q is stale, not a real change, or has no reason", key)
		}
	}
	for key, reason := range allowed.NewlyUnmasked {
		if _, found := keys[key]; !found || !baseSensitiveKey(key) || sensitiveKey(key) || strings.TrimSpace(reason) == "" {
			t.Errorf("newlyUnmasked entry %q is stale, not a real change, or has no reason", key)
		}
	}
}
