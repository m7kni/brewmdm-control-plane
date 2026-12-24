package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"
	"testing"
)

// An entry type without a case in postgresEvent compiles, and is then refused
// at its first write. The types come from the source, so a new one is covered
// without being listed here.
func TestPostgresEventHasACaseForEveryEntryType(t *testing.T) {
	t.Parallel()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	var encoder *ast.TypeSwitchStmt
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Recv != nil || function.Name.Name != "postgresEvent" {
				continue
			}
			for _, statement := range function.Body.List {
				if found, ok := statement.(*ast.TypeSwitchStmt); ok {
					encoder = found
				}
			}
		}
	}
	if encoder == nil {
		t.Fatal("postgresEvent has no type switch")
	}

	// Imports stay unresolved and their errors are ignored: which types here
	// implement Entry depends on this package alone.
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	config := types.Config{Error: func(error) {}}
	pkg, _ := config.Check("audit", fset, files, info)
	entry, ok := pkg.Scope().Lookup("Entry").Type().Underlying().(*types.Interface)
	if !ok {
		t.Fatal("Entry is not an interface")
	}
	local := types.RelativeTo(pkg)
	cases := map[string]bool{}
	for _, clause := range encoder.Body.List {
		for _, expression := range clause.(*ast.CaseClause).List {
			cases[types.TypeString(info.TypeOf(expression), local)] = true
		}
	}
	entries := 0
	for _, name := range pkg.Scope().Names() {
		object, ok := pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok || object.IsAlias() || types.IsInterface(object.Type()) {
			continue
		}
		implementation := object.Type()
		if !types.Implements(implementation, entry) {
			implementation = types.NewPointer(implementation)
			if !types.Implements(implementation, entry) {
				continue
			}
		}
		entries++
		if want := types.TypeString(implementation, local); !cases[want] {
			t.Errorf("%s: postgresEvent has no case for %s, so Append refuses it", fset.Position(object.Pos()), want)
		}
	}
	if entries == 0 {
		t.Fatal("found no type that implements Entry")
	}
}
