package main

import (
	"fmt"
	"go/ast"
	"slices"
	"strings"
	"testing"
)

// Any node may run the MDM maintenance pass, and the pass decides retention,
// rotation, custody and inventory deadlines for the whole deployment. Its
// steps therefore take the pass's one database clock read; a node's own clock
// never decides or stamps one, so a node whose clock is wrong cannot delete or
// rotate early. reportTLSChainExpiry is the one exception: it only spaces the
// same process's own handshakes and compares nothing stored.
func TestMDMMaintenancePassNeverReadsTheNodeClock(t *testing.T) {
	paceOnly := map[string]bool{"reportTLSChainExpiry": true}
	methods := 0
	var offenders []string
	for _, file := range parseCommandPackage(t).sources {
		for _, decl := range file.Decls {
			method, ok := decl.(*ast.FuncDecl)
			if !ok || method.Body == nil || !mdmMaintenanceRunnerMethod(method) {
				continue
			}
			methods++
			if paceOnly[method.Name.Name] {
				continue
			}
			reads := 0
			ast.Inspect(method.Body, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "time" && selector.Sel.Name == "Now" {
					reads++
				}
				return true
			})
			if reads > 0 {
				offenders = append(offenders, fmt.Sprintf("%s (%d)", method.Name.Name, reads))
			}
		}
	}
	if methods == 0 {
		t.Fatal("the MDM maintenance runner has no methods to check")
	}
	slices.Sort(offenders)
	if len(offenders) > 0 {
		t.Fatalf("MDM maintenance steps read the node clock instead of the pass's database clock: %s", strings.Join(offenders, ", "))
	}
}

func mdmMaintenanceRunnerMethod(method *ast.FuncDecl) bool {
	if method.Recv == nil || len(method.Recv.List) != 1 {
		return false
	}
	receiver := method.Recv.List[0].Type
	if pointer, ok := receiver.(*ast.StarExpr); ok {
		receiver = pointer.X
	}
	name, ok := receiver.(*ast.Ident)
	return ok && name.Name == "periodicMDMMaintenanceRunner"
}
