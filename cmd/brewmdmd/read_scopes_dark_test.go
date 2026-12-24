package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Only the ordinary serving composition enables the bounded API token reads.
// Other service constructors must keep their default-off behaviour.
func TestReadScopesUseOnlyServingComposition(t *testing.T) {
	var sites []string
	for _, root := range []string{"../../cmd", "../../internal", "../../tools"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			slashed := filepath.ToSlash(path)
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(slashed, "/internal/apitoken/") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok {
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "EnableReadScopes" {
						sites = append(sites, slashed)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	const servingSite = "../../cmd/brewmdmd/api_token_runtime.go"
	if len(sites) != 1 || sites[0] != servingSite {
		t.Fatalf("production read-scope enable sites = %v, want only %s", sites, servingSite)
	}
}
