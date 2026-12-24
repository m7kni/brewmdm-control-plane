package softwareupdate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// Only an Owner-issued grant passes shared admission today. Pin the separate
// withdrawal role check at its delegated call site without altering admission
// to manufacture a grant for an ineligible issuer.
func TestDelegatedMajorWithdrawalCallsIssuerRoleCheck(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "latest_owner_withdraw.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range file.Decls {
		method, ok := declaration.(*ast.FuncDecl)
		if !ok || method.Recv == nil || method.Name.Name != "WithdrawMajor" {
			continue
		}
		for node := range ast.Preorder(method.Body) {
			branch, ok := node.(*ast.IfStmt)
			if !ok {
				continue
			}
			condition, ok := branch.Cond.(*ast.BinaryExpr)
			if !ok || condition.Op != token.NEQ {
				continue
			}
			grant, grantOK := condition.X.(*ast.SelectorExpr)
			right, nilOK := condition.Y.(*ast.Ident)
			if !grantOK || grant.Sel.Name != "AgentGrant" || !nilOK || right.Name != "nil" {
				continue
			}
			for _, statement := range branch.Body.List {
				check, ok := statement.(*ast.IfStmt)
				if !ok {
					continue
				}
				assignment, ok := check.Init.(*ast.AssignStmt)
				if !ok || len(assignment.Rhs) != 1 {
					continue
				}
				call, ok := assignment.Rhs[0].(*ast.CallExpr)
				if !ok {
					continue
				}
				callee, ok := call.Fun.(*ast.Ident)
				if ok && callee.Name == "requireAgentWithdrawal" {
					return
				}
			}
		}
		t.Fatal("WithdrawMajor does not check the issuer role in the delegated branch")
	}
	t.Fatal("WithdrawMajor declaration not found")
}
