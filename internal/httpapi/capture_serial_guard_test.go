package httpapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// obstest.NewCapture replaces the process-wide OpenTelemetry providers, and the
// store and obs code reached from a handler starts spans from those globals. Two
// parallel tests that each install a capture therefore export into one another's
// provider, which made span counts vary under CI load. A test that installs a
// capture must run serially.
func TestCaptureInstallingTestsDoNotRunInParallel(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var capture, parallel bool
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "obstest" && sel.Sel.Name == "NewCapture" {
					capture = true
				}
				if sel.Sel.Name == "Parallel" && len(call.Args) == 0 {
					parallel = true
				}
				return true
			})
			if capture && parallel {
				t.Errorf("%s: %s installs a global capture and calls t.Parallel", name, fn.Name.Name)
			}
		}
	}
}
