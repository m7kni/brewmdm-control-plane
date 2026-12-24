package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Scripts reach a Mac only as signed script work, so the serving router must
// mount its routes, with the policy service that signs it. A composition that
// leaves them out would answer 404 and no Mac would run a script.
func TestServingCompositionMountsScriptWork(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	mounted := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			router, ok := node.(*ast.CompositeLit)
			if !ok || qualifiedName(router.Type) != "httpapi.RouterConfig" {
				return true
			}
			if slices.ContainsFunc(router.Elts, func(element ast.Expr) bool {
				field, ok := element.(*ast.KeyValueExpr)
				if !ok {
					return false
				}
				key, ok := field.Key.(*ast.Ident)
				value, isReference := field.Value.(*ast.UnaryExpr)
				if !ok || key.Name != "AgentScriptWork" || !isReference {
					return false
				}
				config, ok := value.X.(*ast.CompositeLit)
				return ok && qualifiedName(config.Type) == "httpapi.AgentScriptWorkRoutesConfig" && len(config.Elts) == 3
			}) {
				mounted++
			}
			return true
		})
	}
	if mounted != 1 {
		t.Fatalf("%d router configurations mount script work, want the serving one", mounted)
	}
}
