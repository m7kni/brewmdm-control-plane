package deviceread

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestEnrolmentSettingsAvailabilityHasNoPredicateOfItsOwn keeps the Settings
// availability on the shared native Owner predicate. The old read restated the
// session facts in its own SQL (including a redundant oidc_identity_id filter,
// and no expiry or user-state checks), so it could drift from
// auth.RequireFreshNativeOwnerSession. The schema forbids the one session that
// could make the two disagree, so the drift is proved structurally.
func TestEnrolmentSettingsAvailabilityHasNoPredicateOfItsOwn(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "enrolments.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found, shared bool
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "enrolmentSettingsCommands" {
			continue
		}
		found = true
		ast.Inspect(fn, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "readerIsOwner" {
					shared = true
				}
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "QueryRow" || sel.Sel.Name == "Query" || sel.Sel.Name == "Exec") {
					t.Errorf("%s: enrolmentSettingsCommands runs its own SQL; use readerIsOwner", fset.Position(n.Pos()))
				}
			case *ast.BasicLit:
				if n.Kind == token.STRING && (strings.Contains(n.Value, "oidc_identity_id") || strings.Contains(n.Value, "FROM sessions")) {
					t.Errorf("%s: session facts restated in SQL", fset.Position(n.Pos()))
				}
			}
			return true
		})
	}
	if !found || !shared {
		t.Fatalf("enrolmentSettingsCommands found=%t uses readerIsOwner=%t", found, shared)
	}
}
