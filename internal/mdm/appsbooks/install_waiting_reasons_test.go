package appsbooks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The console shows an install's waiting reason in words (#4448). This reads
// the producer's source, so a reason added there without wording fails here.
func TestEveryInstallWaitingReasonIsWorded(t *testing.T) {
	t.Parallel()
	const console = "../../../web/src/features/mdm-apps-catalogue/"
	words, err := os.ReadFile(console + "install-waiting-reasons.ts")
	if err != nil {
		t.Fatal(err)
	}
	view, err := os.ReadFile(console + "AssignmentDeviceLicences.tsx")
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "install_producer.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]bool{patcherTitleHeld: true}
	// collect reads one expression that becomes a waiting reason. Any form it
	// does not know fails, so that a new source of reasons is not missed.
	collect := func(expr ast.Expr) {
		switch value := expr.(type) {
		case *ast.BasicLit:
			text, err := strconv.Unquote(value.Value)
			if err != nil {
				t.Fatal(err)
			}
			reasons[text] = true
			return
		case *ast.Ident:
			if value.Name == "patcherTitleHeld" {
				return
			}
		case *ast.SelectorExpr:
			if value.Sel.Name == "reason" {
				return
			}
		case *ast.CallExpr:
			if name, ok := value.Fun.(*ast.Ident); ok && (name.Name == "waitingReason" || name.Name == "optionalNeedsOSReason") {
				return
			}
		}
		t.Errorf("unrecognised waiting reason expression %#v: teach this test about it", expr)
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			if name, ok := value.Fun.(*ast.Ident); ok && name.Name == "noteWaiting" {
				collect(value.Args[len(value.Args)-1])
			}
		case *ast.CompositeLit:
			if name, ok := value.Type.(*ast.Ident); ok && name.Name == "waitAfterRollback" {
				for _, element := range value.Elts {
					collect(element)
				}
			}
		case *ast.FuncDecl:
			if value.Name.Name == "waitingReason" {
				ast.Inspect(value.Body, func(inner ast.Node) bool {
					if result, ok := inner.(*ast.ReturnStmt); ok {
						collect(result.Results[0])
					}
					return true
				})
			}
		}
		return true
	})
	if len(reasons) < 8 {
		t.Fatalf("only %d waiting reasons found in the producer: %v", len(reasons), reasons)
	}
	for reason := range reasons {
		if !strings.Contains(string(words), "'"+reason+"':") {
			t.Errorf("the console has no wording for the waiting reason %q", reason)
		}
	}
	if !strings.Contains(string(view), optionalNeedsOSPrefix) {
		t.Errorf("the console does not word the %q reasons", optionalNeedsOSPrefix)
	}
}
