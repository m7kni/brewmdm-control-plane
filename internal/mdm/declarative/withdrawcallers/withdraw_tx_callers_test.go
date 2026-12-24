// Package withdrawcallers holds one test and no code. The test lists every caller of
// declarative.UnassignInWithdrawalTx by walking the whole repository. It lives apart from the
// declarative package so that package's database tests do not depend on the repository's
// directory listing and on every Go file in it, which would rerun them on every change anywhere.
package withdrawcallers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// UnassignInWithdrawalTx skips the per-unassign update-deadline bracket, so a
// caller must hold the outer deadline read, compare and commit itself. Only the
// cohort withdraw-all operation does. A new call site anywhere else must be
// reviewed against that contract before it joins this list.
func TestUnassignInWithdrawalTxIsCalledOnlyFromTheCohortWithdrawal(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	want := []string{"internal/mdm/cohort/withdraw_all.go:withdrawNativeTargets"}
	var got []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case "node_modules", ".git", "codex", "web", "docs", "backlog":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, declaration := range file.Decls {
			// A reference outside any function (a package-level method
			// value) is keyed "<package>".
			owner, node := "<package>", ast.Node(declaration)
			if function, ok := declaration.(*ast.FuncDecl); ok {
				if function.Body == nil {
					continue
				}
				owner, node = function.Name.Name, function.Body
			}
			// Any reference counts, a call or a method value: a selector's
			// own name is recorded once through the selector, never again as
			// a bare identifier.
			selected := map[*ast.Ident]bool{}
			ast.Inspect(node, func(node ast.Node) bool {
				switch expression := node.(type) {
				case *ast.SelectorExpr:
					selected[expression.Sel] = true
					if expression.Sel.Name == "UnassignInWithdrawalTx" {
						got = append(got, filepath.ToSlash(relative)+":"+owner)
					}
				case *ast.Ident:
					if !selected[expression] && expression.Name == "UnassignInWithdrawalTx" {
						got = append(got, filepath.ToSlash(relative)+":"+owner)
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("UnassignInWithdrawalTx call sites changed (each caller must hold the outer update-deadline bracket):\n got %v\nwant %v", got, want)
	}
}
