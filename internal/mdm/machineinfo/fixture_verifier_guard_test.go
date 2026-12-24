package machineinfo

import (
	"bytes"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// The fixture verifier trusts a synthetic root with a movable clock. It must
// stay out of every production build. It is compiled only under the
// brewmdm_ade_fixture tag (the Dockerfile builds with http2legacy and
// console_bundle); every other build compiles fixture_absent.go, whose
// fixtureAnchor is constant false, so PolicyID admits only Apple's pinned
// anchor; and the tagged constructor and anchor check both refuse first
// outside a test binary.
func TestFixtureVerifierStaysOutOfProductionBuilds(t *testing.T) {
	const seam, absent = "fixture_verifier.go", "fixture_absent.go"
	files := func(tags ...string) []string {
		t.Helper()
		ctx := build.Default
		ctx.BuildTags = tags
		pkg, err := ctx.ImportDir(".", 0)
		if err != nil {
			t.Fatal(err)
		}
		return pkg.GoFiles
	}
	for _, tags := range [][]string{nil, {"http2legacy"}, {"http2legacy", "console_bundle"}} {
		got := files(tags...)
		if slices.Contains(got, seam) || !slices.Contains(got, absent) {
			t.Fatalf("build with tags %v compiles %v; want %s and not %s", tags, got, absent, seam)
		}
	}
	if got := files("http2legacy", "brewmdm_ade_fixture"); !slices.Contains(got, seam) || slices.Contains(got, absent) {
		t.Fatalf("fixture build compiles %v; want %s and not %s: this guard checks the wrong files", got, seam, absent)
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	statement := func(fn *ast.FuncDecl) string {
		var b bytes.Buffer
		if len(fn.Body.List) == 0 || printer.Fprint(&b, fset, fn.Body.List[0]) != nil {
			return ""
		}
		return b.String()
	}
	want := map[string]string{
		seam + ":NewFixtureVerifier": "if !testing.Testing() {\n\treturn nil, ErrUnavailable\n}",
		seam + ":fixtureAnchor":      "if !testing.Testing() {\n\treturn false\n}",
		absent + ":fixtureAnchor":    "return false",
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			switch fn.Name.Name {
			case "NewFixtureVerifier", "fixtureAnchor", "fixtureNow":
				key := name + ":" + fn.Name.Name
				if name != seam && name != absent {
					t.Fatalf("%s declares the fixture seam %s; only %s and %s may", name, fn.Name.Name, seam, absent)
				}
				if first, ok := want[key]; ok && statement(fn) != first {
					t.Fatalf("%s must start %q, got %q", key, first, statement(fn))
				}
				seen[key] = true
			}
		}
		if slices.ContainsFunc(file.Imports, func(s *ast.ImportSpec) bool { return s.Path.Value == `"testing"` }) && name != seam {
			t.Fatalf("%s imports testing; only %s may", name, seam)
		}
		var expr constraint.Expr
		for _, group := range file.Comments {
			if group.Pos() >= file.Package {
				break
			}
			for _, c := range group.List {
				if constraint.IsGoBuild(c.Text) {
					if expr, err = constraint.Parse(c.Text); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		switch name {
		case seam:
			if expr == nil || expr.String() != "brewmdm_ade_fixture" {
				t.Fatalf("%s build constraint = %v, want exactly brewmdm_ade_fixture", name, expr)
			}
		case absent:
			if expr == nil || expr.String() != "!brewmdm_ade_fixture" {
				t.Fatalf("%s build constraint = %v, want exactly !brewmdm_ade_fixture", name, expr)
			}
		}
	}
	for key := range want {
		if !seen[key] {
			t.Fatalf("%s not found: this guard checks nothing", key)
		}
	}
}
