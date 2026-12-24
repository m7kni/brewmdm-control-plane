package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The account read can initialise or rewrap the DEK when it prepares custody.
// Check both commands share the guard without opening a pool or contacting ADE.
func TestADEAccountRequiresDurablePreflightBeforeCustody(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "mdm_ade.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runADECommand" {
			continue
		}
		guarded := false
		for _, stmt := range fn.Body.List {
			// Inspect only guards on the common path, not import-only guards.
			if guard, ok := stmt.(*ast.IfStmt); ok && guard.Init != nil && len(guard.Body.List) == 1 {
				if _, returns := guard.Body.List[0].(*ast.ReturnStmt); returns && adeStatementCalls(guard.Init, "preflightCommandWrite") {
					guarded = true
				}
			}
			if adeStatementCalls(stmt, "adeOperatorCustody") {
				if !guarded {
					t.Fatal("ADE account can prepare custody before the common durable preflight")
				}
				return
			}
		}
	}
	t.Fatal("ADE command custody boundary not found")
}

func adeStatementCalls(stmt ast.Stmt, name string) bool {
	found := false
	ast.Inspect(stmt, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == name {
				found = true
			}
		}
		return !found
	})
	return found
}
