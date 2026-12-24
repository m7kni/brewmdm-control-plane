package httpapi

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// splitSuites are the test packages under integrationtest/ that hold
// database-backed route tests moved out of this package (BMC-0331). Each is its
// own test binary with its own PostgreSQL container, so the package watchdog
// applies to each one separately instead of to the sum. `just check` and the CI
// race job reach them through `go test ./...`.
var splitSuites = []string{"fleetbrewfilesuite", "mdmcommandsuite", "mdmreadsuite"}

const splitSuiteRoot = "integrationtest"

// TestSplitSuitesStayWiredIntoTheGate fails when a split suite could stop
// running without anything else going red: a suite directory removed or
// renamed, a file Go would ignore, a build constraint, a TestMain other than
// testdb's hook, or a skip.
// It also fails when a helper mirrored into a suite drifts from the original
// it was copied from. It checks the source on disk, not the test runs.
func TestSplitSuitesStayWiredIntoTheGate(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(splitSuiteRoot)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, entry := range entries {
		found = append(found, entry.Name())
		if !entry.IsDir() {
			t.Errorf("%s/%s is not a suite directory", splitSuiteRoot, entry.Name())
		}
	}
	if strings.Join(found, ",") != strings.Join(splitSuites, ",") {
		t.Fatalf("%s holds %v, want exactly %v", splitSuiteRoot, found, splitSuites)
	}
	originals := testDeclSources(t, ".", normaliseSuiteSource)
	for _, suite := range splitSuites {
		dir := filepath.Join(splitSuiteRoot, suite)
		tests := checkSplitSuite(t, dir, suite)
		if tests == 0 {
			t.Errorf("%s defines no Test functions", dir)
		}
		mirrored := testDeclSources(t, dir, normaliseSuiteSource)
		compared := 0
		for key, mirror := range mirrored {
			original, ok := originals[key]
			if !ok {
				if strings.HasPrefix(mirror.file, "shared_") {
					t.Errorf("%s/%s: %s has no original in this package", dir, mirror.file, key)
				}
				continue
			}
			compared++
			if original.source != mirror.source {
				t.Errorf("%s/%s: %s differs from its original in %s; change both copies together", dir, mirror.file, key, original.file)
			}
		}
		if compared == 0 {
			t.Errorf("%s: no mirrored declaration was compared", dir)
		}
	}
}

// checkSplitSuite returns the number of Test functions in a suite directory.
func checkSplitSuite(t *testing.T, dir, suite string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	tests := 0
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
			t.Errorf("%s: only *_test.go files belong in a split suite", path)
			continue
		}
		for _, context := range excludingBuildContexts(t, dir, name) {
			t.Errorf("%s: excluded from the %s build, so the gate would not run it there", path, context)
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		if file.Name.Name != suite {
			t.Errorf("%s: package %s, want %s", path, file.Name.Name, suite)
		}
		for _, group := range file.Comments {
			if group.Pos() > file.Package {
				break
			}
			for _, comment := range group.List {
				if strings.HasPrefix(comment.Text, "//go:build") || strings.HasPrefix(comment.Text, "// +build") {
					t.Errorf("%s: build constraint %q would hide the suite from the gate", path, comment.Text)
				}
			}
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				switch {
				case fn.Name.Name == "TestMain":
					// testdb's hook runs every test and then stops the suite's container;
					// any other TestMain could skip the suite.
					if !isTestdbMainHook(fn) {
						t.Errorf("%s: TestMain is not allowed in a split suite, except `func TestMain(m *testing.M) { testdb.Main(m) }`", path)
					}
				case strings.HasPrefix(fn.Name.Name, "Test"):
					tests++
				}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch selector.Sel.Name {
			case "Skip", "Skipf", "SkipNow", "Short":
				t.Errorf("%s: %s would let the suite stop running quietly", path, selector.Sel.Name)
			}
			return true
		})
	}
	return tests
}

// gateBuildContexts are the platforms the gate and developers build on. A
// suite file must be part of every one of them: a filename constraint such as
// _windows_test.go, _js_test.go or _arm64_test.go excludes it from some and
// would drop its tests there without anything going red.
var gateBuildContexts = []struct{ goos, goarch string }{
	{"linux", "amd64"},
	{"linux", "arm64"},
	{"darwin", "amd64"},
	{"darwin", "arm64"},
}

// excludingBuildContexts names the gate build contexts whose go/build rules
// (filename suffixes and //go:build lines) exclude the test file.
func excludingBuildContexts(t *testing.T, dir, name string) []string {
	t.Helper()
	var excluded []string
	for _, target := range gateBuildContexts {
		context := build.Default
		context.GOOS, context.GOARCH = target.goos, target.goarch
		context.BuildTags = nil
		context.ReleaseTags = nil
		match, err := context.MatchFile(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		if !match {
			excluded = append(excluded, target.goos+"/"+target.goarch)
		}
	}
	return excluded
}

type declSource struct {
	file   string
	source string
}

// testDeclSources maps each top-level declaration in a directory's test files
// to its file and source text, keyed by name (Type.method for methods).
func testDeclSources(t *testing.T, dir string, normalise func(*testing.T, string) string) map[string]declSource {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	sources := map[string]declSource{}
	for _, path := range paths {
		content, err := os.ReadFile(path) // #nosec G304 -- paths come from a glob of this package's own test files.
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, content, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			start := decl.Pos()
			var keys []string
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Doc != nil {
					start = decl.Doc.Pos()
				}
				key := decl.Name.Name
				if decl.Recv != nil && len(decl.Recv.List) == 1 {
					key = receiverTypeName(decl.Recv.List[0].Type) + "." + key
				}
				keys = []string{key}
			case *ast.GenDecl:
				if decl.Tok == token.IMPORT {
					continue
				}
				if decl.Doc != nil {
					start = decl.Doc.Pos()
				}
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						keys = append(keys, spec.Name.Name)
					case *ast.ValueSpec:
						for _, name := range spec.Names {
							keys = append(keys, name.Name)
						}
					}
				}
			}
			source := string(content[fset.Position(start).Offset:fset.Position(decl.End()).Offset])
			if normalise != nil {
				source = normalise(t, source)
			}
			for _, key := range keys {
				if key != "_" {
					sources[key] = declSource{file: filepath.Base(path), source: source}
				}
			}
		}
	}
	return sources
}

// The one repository-path rebase a moved declaration
// carries: its fixtures sit two directories deeper than the original's.
const (
	suiteRebasedFrom = `"../../../../`
	suiteRebasedTo   = `"../../`
)

// normaliseSuiteSource undoes the two mechanical edits a moved declaration
// carries, by syntax rather than by text: a selector qualified by this package
// (httpapi.Name becomes Name) and a string literal opening with the deeper
// repository path. Comments and other text are left exactly as written. The
// source is one declaration, so it parses under a synthetic package clause.
func normaliseSuiteSource(t *testing.T, source string) string {
	t.Helper()
	const header = "package p\n"
	text := header + source
	file, err := parser.ParseFile(token.NewFileSet(), "declaration.go", text, parser.ParseComments)
	if err != nil {
		t.Fatalf("normalising %q: %v", source, err)
	}
	type edit struct {
		start, end int
		with       string
	}
	var edits []edit
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.SelectorExpr:
			if qualifier, ok := node.X.(*ast.Ident); ok && qualifier.Name == "httpapi" && qualifier.Obj == nil {
				edits = append(edits, edit{int(qualifier.Pos()) - 1, int(node.Sel.Pos()) - 1, ""})
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING && strings.HasPrefix(node.Value, suiteRebasedFrom) {
				edits = append(edits, edit{int(node.Pos()) - 1, int(node.Pos()) - 1 + len(suiteRebasedFrom), suiteRebasedTo})
			}
		}
		return true
	})
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	for _, e := range edits {
		text = text[:e.start] + e.with + text[e.end:]
	}
	return text[len(header):]
}

func receiverTypeName(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.StarExpr:
		return receiverTypeName(expr.X)
	case *ast.Ident:
		return expr.Name
	case *ast.IndexExpr:
		return receiverTypeName(expr.X)
	case *ast.IndexListExpr:
		return receiverTypeName(expr.X)
	}
	return ""
}

func TestSplitSuiteGuardHelpers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, want := range map[string]int{
		"plain_test.go":         0,
		"plain_windows_test.go": 4,
		"plain_js_test.go":      4,
		"plain_arm64_test.go":   2,
		"plain_linux_test.go":   2,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("package p\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := excludingBuildContexts(t, dir, name); len(got) != want {
			t.Errorf("%s: excluded from %v, want %d contexts", name, got, want)
		}
	}
	const moved = "// httpapi.Name stays in comments\nfunc f() {\n\t_ = \"httpapi.Name\"\n\t_ = httpapi.Name(os.ReadFile(\"../../../../db/schema\"))\n\thttpapi := 1\n\t_ = httpapi\n}"
	const want = "// httpapi.Name stays in comments\nfunc f() {\n\t_ = \"httpapi.Name\"\n\t_ = Name(os.ReadFile(\"../../db/schema\"))\n\thttpapi := 1\n\t_ = httpapi\n}"
	if got := normaliseSuiteSource(t, moved); got != want {
		t.Errorf("normaliseSuiteSource:\n%s\nwant:\n%s", got, want)
	}
}

// isTestdbMainHook reports whether fn is exactly
// `func TestMain(m *testing.M) { testdb.Main(m) }`.
func isTestdbMainHook(fn *ast.FuncDecl) bool {
	if fn.Body == nil || len(fn.Body.List) != 1 || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
		return false
	}
	param := fn.Type.Params.List[0].Names[0].Name
	stmt, ok := fn.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := stmt.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Main" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	arg, argOK := call.Args[0].(*ast.Ident)
	return ok && pkg.Name == "testdb" && argOK && arg.Name == param
}
