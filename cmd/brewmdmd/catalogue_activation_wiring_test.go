package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// The console offers approve-and-activate; a browser service built without the
// policy publisher refuses it at run time, so the serving composition must use
// the activation-capable constructor, with a real publisher, and hand that very
// service to the catalogue routes. The check reads the parsed package, so
// comments, strings and formatting cannot satisfy or break it.
func TestServingCompositionWiresCatalogueActivationIntoTheRoutes(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var activationCalls, plainCalls int
	serviceVars := map[string]bool{}
	routeServices := map[string]bool{}
	routeConfigVars := map[string]bool{}
	routerCatalogueVars := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.AssignStmt:
				if len(node.Rhs) != 1 || len(node.Lhs) == 0 {
					return true
				}
				if call, ok := node.Rhs[0].(*ast.CallExpr); ok && qualifiedName(call.Fun) == "catalogue.NewPostgresBrowserServiceWithActivation" {
					if ident, ok := node.Lhs[0].(*ast.Ident); ok {
						serviceVars[ident.Name] = true
					}
				}
				if lit, ok := node.Rhs[0].(*ast.CompositeLit); ok && qualifiedName(lit.Type) == "httpapi.CatalogueBrowserRoutesConfig" {
					if ident, ok := node.Lhs[0].(*ast.Ident); ok {
						routeConfigVars[ident.Name] = true
					}
				}
			case *ast.CallExpr:
				switch qualifiedName(node.Fun) {
				case "catalogue.NewPostgresBrowserService":
					plainCalls++
				case "catalogue.NewPostgresBrowserServiceWithActivation":
					activationCalls++
					if len(node.Args) != 3 {
						t.Errorf("%s: activation constructor has %d arguments, want 3", fset.Position(node.Pos()), len(node.Args))
					} else if ident, ok := node.Args[2].(*ast.Ident); !ok || ident.Name == "nil" {
						t.Errorf("%s: activation constructor is not given a policy publisher", fset.Position(node.Pos()))
					}
				}
			case *ast.CompositeLit:
				switch qualifiedName(node.Type) {
				case "httpapi.CatalogueBrowserRoutesConfig":
					if value, ok := compositeFieldIdent(node, "Service"); ok {
						routeServices[value] = true
					}
				case "httpapi.RouterConfig":
					if value, ok := compositeFieldAddrIdent(node, "Catalogue"); ok {
						routerCatalogueVars[value] = true
					}
				}
			}
			return true
		})
	}
	if plainCalls != 0 {
		t.Errorf("the serving package builds the catalogue browser service without the policy publisher %d time(s)", plainCalls)
	}
	if activationCalls != 1 {
		t.Fatalf("the serving package builds %d activation-capable catalogue browser services, want 1", activationCalls)
	}
	wired := false
	for name := range serviceVars {
		wired = wired || routeServices[name]
	}
	if !wired {
		t.Error("the activation-capable catalogue browser service is not the Service of httpapi.CatalogueBrowserRoutesConfig")
	}
	routerWired := false
	for name := range routeConfigVars {
		routerWired = routerWired || routerCatalogueVars[name]
	}
	if !routerWired {
		t.Error("httpapi.CatalogueBrowserRoutesConfig is not wired into httpapi.RouterConfig.Catalogue")
	}
}

func compositeFieldIdent(lit *ast.CompositeLit, field string) (string, bool) {
	for _, element := range lit.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := pair.Key.(*ast.Ident); ok && key.Name == field {
			if value, ok := pair.Value.(*ast.Ident); ok {
				return value.Name, true
			}
		}
	}
	return "", false
}

func compositeFieldAddrIdent(lit *ast.CompositeLit, field string) (string, bool) {
	for _, element := range lit.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := pair.Key.(*ast.Ident); ok && key.Name == field {
			if unary, ok := pair.Value.(*ast.UnaryExpr); ok && unary.Op == token.AND {
				if value, ok := unary.X.(*ast.Ident); ok {
					return value.Name, true
				}
			}
		}
	}
	return "", false
}

func qualifiedName(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.SelectorExpr:
		if base, ok := expr.X.(*ast.Ident); ok {
			return base.Name + "." + expr.Sel.Name
		}
	case *ast.Ident:
		return expr.Name
	}
	return ""
}
