package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

// TestNavigationCapabilitiesCalledOnlyInSessionProjection ensures
// Principal.NavigationCapabilities is never used as an authority check in a
// service, handler, API token or scheduled job.
func TestNavigationCapabilitiesCalledOnlyInSessionProjection(t *testing.T) {
	t.Parallel()
	root := repotest.Root(t)
	allowed := map[string]bool{
		"internal/auth/browser_sessions.go": true,
	}
	var bad []string
	for _, dir := range []string{"cmd", "internal"} {
		walkNonTestGo(t, root, dir, func(rel string, src []byte) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, rel, src, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", rel, err)
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "NavigationCapabilities" {
					return true
				}
				if !allowed[rel] {
					bad = append(bad, fset.Position(call.Pos()).String())
				}
				return true
			})
		})
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("NavigationCapabilities must only be called from session projection code, found:\n%s", strings.Join(bad, "\n"))
	}
}

// TestDirectPersonalScopeReadsAreAllowlisted enforces AC5: no new production
// Go file may read user_device_group_scopes / user_device_group_scope_groups
// or call the predecessor device_scope_* SQL helpers directly.
func TestDirectPersonalScopeReadsAreAllowlisted(t *testing.T) {
	t.Parallel()
	root := repotest.Root(t)
	allowlist := map[string]string{
		"internal/access/device_scope.go":          "release A personal scope writer and readback",
		"internal/accessread/service.go":           "release A Access user list scope projection",
		"internal/auth/device_group_scope.go":      "release A session principal loader (limited flag)",
		"internal/auth/principal.go":               "release A principal loader (limited flag)",
		"internal/command/command_lifecycle.go":    "delivery-time check migrated in step 06",
		"internal/command/delivery.go":             "delivery-time check migrated in step 06",
		"internal/groups/secret_targets.go":        "secret-target group protection migrated in step 06",
		"internal/mdm/command/postgres.go":         "delivery-time check migrated in step 06",
		"internal/mdm/pkgcatalogue/mac_request.go": "delivery-time check migrated in step 06",
		"internal/secrettarget/access.go":          "secret-target group protection migrated in step 06",
		"internal/secrettarget/name_protection.go": "secret-target name protection migrated in step 06",
		"internal/tap/types.go":                    "delivery-time check migrated in step 06",
	}
	tokens := []string{
		"user_device_group_scopes",
		"user_device_group_scope_groups",
		"device_scope_restricts",
		"device_scope_admits_endpoint",
		"device_scope_admits_enrolment",
	}
	seen := map[string]bool{}
	var violations []string
	for _, dir := range []string{"cmd", "internal"} {
		walkNonTestGo(t, root, dir, func(rel string, src []byte) {
			if strings.HasPrefix(rel, "internal/testdb/") {
				return
			}
			text := string(src)
			matched := false
			for _, tok := range tokens {
				if strings.Contains(text, tok) {
					matched = true
					break
				}
			}
			if !matched {
				return
			}
			if _, ok := allowlist[rel]; ok {
				seen[rel] = true
				return
			}
			violations = append(violations, rel)
		})
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("new direct personal-scope reads must use auth.Decide / public.access_* instead:\n%s", strings.Join(violations, "\n"))
	}
	var stale []string
	for rel := range allowlist {
		if !seen[rel] {
			stale = append(stale, rel)
		}
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		t.Fatalf("stale entries in direct personal-scope allowlist:\n%s", strings.Join(stale, "\n"))
	}
}

func walkNonTestGo(t *testing.T, root, sub string, visit func(rel string, src []byte)) {
	t.Helper()
	base := filepath.Join(root, sub)
	if err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 G122 -- repository source under a fixed root.
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		visit(filepath.ToSlash(rel), src)
		return nil
	}); err != nil {
		t.Fatalf("walk %s: %v", sub, err)
	}
}
