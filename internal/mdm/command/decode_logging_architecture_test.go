package command

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

// NanoMDM decode errors can contain the submitted body. Keep both ingress
// paths' error branches fixed and free of logging or formatting calls. The
// recorder receives only the exact closed decode cause/status, never err/body.
func TestMDMDecodeErrorsUseFixedResponses(t *testing.T) {
	for _, tc := range []struct{ path, decode string }{
		{"handler.go", "DecodeCommandResults"},
		// The check-in wrapper admits ReturnToService before nanomdm decoding.
		{"../checkin/handler.go", "decodeCheckin"},
	} {
		t.Run(tc.decode, func(t *testing.T) {
			source, err := os.ReadFile(filepath.Clean(tc.path)) // #nosec G304 -- fixed in-package source paths.
			if err != nil {
				t.Fatal(err)
			}
			if err := fixedDecodeErrorBranch(source, tc.decode); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func fixedDecodeErrorBranch(source []byte, decode string) error {
	file, err := parser.ParseFile(token.NewFileSet(), "handler.go", source, 0)
	if err != nil {
		return err
	}
	found := false
	for _, declaration := range file.Decls {
		method, ok := declaration.(*ast.FuncDecl)
		if !ok || method.Name.Name != "ServeHTTP" {
			continue
		}
		for index, statement := range method.Body.List {
			assignment, ok := statement.(*ast.AssignStmt)
			if !ok || len(assignment.Rhs) != 1 {
				continue
			}
			call, ok := assignment.Rhs[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			if local, ok := call.Fun.(*ast.Ident); ok && local.Name == decode {
				if found {
					return fmt.Errorf("%s decode site changed", decode)
				}
			} else {
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != decode {
					continue
				}
				packageName, ok := selector.X.(*ast.Ident)
				if !ok || packageName.Name != "mdm" || found {
					return fmt.Errorf("%s decode site changed", decode)
				}
			}
			found = true
			if index+1 >= len(method.Body.List) || !isFixedDecodeFailure(method.Body.List[index+1], decode) {
				return fmt.Errorf("%s error branch must use only closed refusal telemetry, badRequest and return", decode)
			}
		}
	}
	if !found {
		return fmt.Errorf("%s decode site missing", decode)
	}
	return nil
}

func isFixedDecodeFailure(statement ast.Stmt, decode string) bool {
	branch, ok := statement.(*ast.IfStmt)
	if !ok || branch.Init != nil || branch.Else != nil {
		return false
	}
	body := branch.Body.List
	// Exactly the corresponding closed decode refusal is required. No free
	// expression, err, body, formatting or logger call can enter this seam.
	if len(body) < 3 || !isFixedDecodeObservation(body[0], decode) {
		return false
	}
	body = body[1:]
	// The check-in transport retains its existing closed policy counter.
	if decode == "decodeCheckin" {
		if len(body) != 3 || !isFixedPolicyObservation(body[0]) {
			return false
		}
		body = body[1:]
	}
	if len(body) != 2 {
		return false
	}
	condition, ok := branch.Cond.(*ast.BinaryExpr)
	if !ok || condition.Op != token.NEQ {
		return false
	}
	left, leftOK := condition.X.(*ast.Ident)
	right, rightOK := condition.Y.(*ast.Ident)
	if !leftOK || !rightOK || left.Name != "err" || right.Name != "nil" {
		return false
	}
	expression, ok := body[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := expression.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	function, functionOK := call.Fun.(*ast.Ident)
	argument, argumentOK := call.Args[0].(*ast.Ident)
	_, returnOK := body[1].(*ast.ReturnStmt)
	return functionOK && argumentOK && returnOK && function.Name == "badRequest" && argument.Name == "writer"
}

func isFixedDecodeObservation(statement ast.Stmt, decode string) bool {
	expression, ok := statement.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := expression.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 3 {
		return false
	}
	function, ok := call.Fun.(*ast.Ident)
	if !ok {
		return false
	}
	context, ok := call.Args[0].(*ast.Ident)
	if !ok || context.Name != "ctx" {
		return false
	}
	cause, ok := call.Args[1].(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := cause.X.(*ast.Ident)
	if !ok || pkg.Name != "obs" {
		return false
	}
	status, ok := call.Args[2].(*ast.SelectorExpr)
	if !ok || status.Sel.Name != "StatusBadRequest" {
		return false
	}
	pkg, ok = status.X.(*ast.Ident)
	if !ok || pkg.Name != "http" {
		return false
	}
	if decode == "decodeCheckin" {
		return function.Name == "recordCheckinRefusal" && cause.Sel.Name == "CauseCheckinDecodeRefused"
	}
	return decode == "DecodeCommandResults" && function.Name == "recordConnectRefusal" && cause.Sel.Name == "CauseConnectDecodeRefused"
}

func isFixedPolicyObservation(statement ast.Stmt) bool {
	expression, ok := statement.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := expression.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 3 {
		return false
	}
	function, ok := call.Fun.(*ast.Ident)
	if !ok || function.Name != "observeCheckinPolicy" {
		return false
	}
	message, messageOK := call.Args[1].(*ast.Ident)
	reason, reasonOK := call.Args[2].(*ast.BasicLit)
	return messageOK && message.Name == "nil" && reasonOK && reason.Kind == token.STRING && reason.Value == `"decode-refused"`
}
