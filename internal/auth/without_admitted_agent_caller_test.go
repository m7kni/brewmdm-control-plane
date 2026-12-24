package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// WithoutAdmittedAgent drops the delegated principal that AdmittedAgent
// consumers use to refuse delegated calls. Only the cohort materialiser may
// call it; any other non-test caller fails here.
func TestWithoutAdmittedAgentHasOnlyTheMaterialiserCaller(t *testing.T) {
	root := filepath.Join("..", "..")
	allowed := filepath.ToSlash(filepath.Join("internal", "mdm", "cohort", "choices.go"))
	found := false
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "codex", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := ""
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			case *ast.Ident:
				name = fn.Name
			}
			if name != "WithoutAdmittedAgent" {
				return true
			}
			if rel != allowed {
				t.Errorf("%s calls WithoutAdmittedAgent; only %s may", rel, allowed)
			} else {
				found = true
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("%s no longer calls WithoutAdmittedAgent; update the guard or delete the function", allowed)
	}
}
