package filevault

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The reveal provenance columns the application role may UPDATE: each has
// exactly one writing statement.
var confirmationStampWriters = map[string]string{
	"confirmed_authentication_generation":             "recordConfirmation",
	"rotation_confirmation_authentication_generation": "completeRotation",
}

var writeStatement = regexp.MustCompile(`(?i)\b(update|insert|merge)\b`)

type stampReference struct {
	file, function string
	call           *ast.CallExpr
}

// stampScan collects every statement text that could write a stamp column,
// by site, and every reference to recordConfirmation.
type stampScan struct {
	writers    map[string][]string
	references []stampReference
}

func newStampScan() *stampScan { return &stampScan{writers: map[string][]string{}} }

// noteText records a site whose text names a stamp column and a write verb.
func (scan *stampScan) noteText(site, text string) {
	for column := range confirmationStampWriters {
		if strings.Contains(strings.ToLower(text), column) && writeStatement.MatchString(text) {
			scan.writers[column] = append(scan.writers[column], site)
		}
	}
}

// scanSQLFile treats each ;-separated statement of a db/queries file as one text.
func (scan *stampScan) scanSQLFile(relative string, raw []byte) {
	for _, statement := range strings.Split(string(raw), ";") {
		scan.noteText(relative, statement)
	}
}

// scanGoPackage scans the non-test files of one Go package: every declaration,
// package level included, so a package-level const, var or func literal is
// scanned like a function body. A string expression is scanned as the
// concatenation of its adjacent pieces: a "+" chain (a package const resolved,
// any other operand dropped so the pieces either side meet), a "+=" sequence on
// one variable, and a string slice literal joined with spaces. A reference to
// recordConfirmation anywhere outside its own body is recorded.
func (scan *stampScan) scanGoPackage(files map[string]*ast.File) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	consts := packageStringConsts(files)
	for _, relative := range names {
		for _, declaration := range files[relative].Decls {
			site, node := "<package>", ast.Node(declaration)
			if function, ok := declaration.(*ast.FuncDecl); ok {
				if function.Body == nil {
					continue
				}
				site, node = function.Name.Name, function.Body
			}
			scan.scanDeclaration(relative, site, node, consts)
		}
	}
}

func (scan *stampScan) scanDeclaration(relative, site string, node ast.Node, consts map[string]string) {
	calls := map[*ast.SelectorExpr]*ast.CallExpr{}
	ast.Inspect(node, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
				calls[selector] = call
			}
		}
		return true
	})
	where := relative + ":" + site
	chained := map[ast.Node]bool{}
	selectorNames := map[*ast.Ident]bool{}
	accumulated := map[string]string{}
	ast.Inspect(node, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.BinaryExpr:
			if value.Op == token.ADD && !chained[value] {
				scan.noteText(where, stringPieces(value, consts, chained))
			}
		case *ast.BasicLit:
			if value.Kind == token.STRING && !chained[value] {
				if text, err := strconv.Unquote(value.Value); err == nil {
					scan.noteText(where, text)
				} else {
					scan.noteText(where, value.Value)
				}
			}
		case *ast.CompositeLit:
			pieces := make([]string, 0, len(value.Elts))
			for _, element := range value.Elts {
				pieces = append(pieces, stringPieces(element, consts, map[ast.Node]bool{}))
			}
			scan.noteText(where, strings.Join(pieces, " "))
		case *ast.AssignStmt:
			if len(value.Lhs) == 1 && len(value.Rhs) == 1 {
				if target, ok := value.Lhs[0].(*ast.Ident); ok {
					piece := stringPieces(value.Rhs[0], consts, map[ast.Node]bool{})
					switch value.Tok {
					case token.DEFINE, token.ASSIGN:
						accumulated[target.Name] = piece
					case token.ADD_ASSIGN:
						accumulated[target.Name] += piece
						scan.noteText(where, accumulated[target.Name])
					}
				}
			}
		case *ast.ValueSpec:
			for index, target := range value.Names {
				if index < len(value.Values) {
					accumulated[target.Name] = stringPieces(value.Values[index], consts, map[ast.Node]bool{})
				}
			}
		case *ast.SelectorExpr:
			selectorNames[value.Sel] = true
			if value.Sel.Name == "recordConfirmation" {
				scan.references = append(scan.references, stampReference{file: relative, function: site, call: calls[value]})
			}
		case *ast.Ident:
			// A bare identifier reference (not a selector) would escape the
			// call-site check; refuse it outright.
			if value.Name == "recordConfirmation" && site != "recordConfirmation" && !selectorNames[value] {
				scan.references = append(scan.references, stampReference{file: relative, function: site})
			}
		}
		return true
	})
}

// stringPieces concatenates the string pieces of expression in order. A
// package string const contributes its value; any other operand contributes
// nothing, so the pieces either side of it meet. Every literal and "+" node it
// consumes is marked, so the chain is scanned once, as a whole.
func stringPieces(expression ast.Expr, consts map[string]string, chained map[ast.Node]bool) string {
	switch value := expression.(type) {
	case *ast.BasicLit:
		if value.Kind != token.STRING {
			return ""
		}
		chained[value] = true
		if text, err := strconv.Unquote(value.Value); err == nil {
			return text
		}
		return value.Value
	case *ast.ParenExpr:
		return stringPieces(value.X, consts, chained)
	case *ast.Ident:
		return consts[value.Name]
	case *ast.BinaryExpr:
		if value.Op != token.ADD {
			return ""
		}
		chained[value] = true
		return stringPieces(value.X, consts, chained) + stringPieces(value.Y, consts, chained)
	}
	return ""
}

// packageStringConsts evaluates the package's string constants, across files,
// until no value changes.
func packageStringConsts(files map[string]*ast.File) map[string]string {
	consts := map[string]string{}
	for range 8 {
		changed := false
		for _, parsed := range files {
			for _, declaration := range parsed.Decls {
				general, ok := declaration.(*ast.GenDecl)
				if !ok || general.Tok != token.CONST {
					continue
				}
				for _, spec := range general.Specs {
					value := spec.(*ast.ValueSpec)
					for index, name := range value.Names {
						if index >= len(value.Values) {
							continue
						}
						if text := stringPieces(value.Values[index], consts, map[ast.Node]bool{}); text != consts[name.Name] {
							consts[name.Name], changed = text, true
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	return consts
}

// TestFileVaultConfirmationStampWritersAndCallSites guards the confirmation
// stamp (docs/design/filevault-recovery-key-reveal.md). The application role's
// column grants would let any package write these columns, so it scans every
// non-test Go file and db/queries: no statement other than recordConfirmation's
// UPDATE and completeRotation's UPDATE may write either column, and
// recordConfirmation has exactly four references, all calls in ingest.go: two
// in accept passing witnessGeneration(input) and one each in completeRotation
// and failNotApplied passing a literal NULL stamp (pgtype.UUID{}).
func TestFileVaultConfirmationStampWritersAndCallSites(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tree.Close() }()
	scan := newStampScan()
	packages := map[string]map[string]*ast.File{}
	files := token.NewFileSet()
	skip := map[string]bool{".git": true, "node_modules": true, ".private-dependencies": true, "codex": true, "web": true, "docs": true}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if skip[entry.Name()] && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		if strings.HasPrefix(relative, "db"+string(filepath.Separator)+"queries") && strings.HasSuffix(path, ".sql") {
			raw, err := tree.ReadFile(relative)
			if err != nil {
				return err
			}
			scan.scanSQLFile(relative, raw)
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := tree.ReadFile(relative)
		if err != nil {
			return err
		}
		parsed, err := parser.ParseFile(files, relative, source, 0)
		if err != nil {
			return err
		}
		directory := filepath.Dir(relative) + "\x00" + parsed.Name.Name
		if packages[directory] == nil {
			packages[directory] = map[string]*ast.File{}
		}
		packages[directory][relative] = parsed
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range packages {
		scan.scanGoPackage(pkg)
	}
	ingest := filepath.Join("internal", "mdm", "filevault", "ingest.go")
	for column, owner := range confirmationStampWriters {
		want := []string{ingest + ":" + owner}
		if got := scan.writers[column]; len(got) != 1 || got[0] != want[0] {
			t.Errorf("%s writers = %v, want exactly %v", column, got, want)
		}
	}
	references := scan.references
	if len(references) != 4 {
		t.Fatalf("recordConfirmation references = %d, want exactly 4 calls", len(references))
	}
	perFunction := map[string]int{}
	for _, ref := range references {
		if ref.file != ingest || ref.call == nil || len(ref.call.Args) != 6 {
			t.Fatalf("recordConfirmation referenced outside a call in %s (%s)", ref.file, ref.function)
		}
		perFunction[ref.function]++
		stamp := ref.call.Args[5]
		switch ref.function {
		case "accept":
			call, ok := stamp.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				t.Errorf("accept passes a stamp that is not witnessGeneration(input)")
				continue
			}
			name, ok := call.Fun.(*ast.Ident)
			argument, argOK := call.Args[0].(*ast.Ident)
			if !ok || name.Name != "witnessGeneration" || !argOK || argument.Name != "input" {
				t.Errorf("accept passes a stamp that is not witnessGeneration(input)")
			}
		case "completeRotation", "failNotApplied":
			literal, ok := stamp.(*ast.CompositeLit)
			selector, selectorOK := func() (*ast.SelectorExpr, bool) {
				if !ok {
					return nil, false
				}
				s, ok := literal.Type.(*ast.SelectorExpr)
				return s, ok
			}()
			if !ok || !selectorOK || len(literal.Elts) != 0 || selector.Sel.Name != "UUID" {
				t.Errorf("%s passes a stamp that is not the literal NULL pgtype.UUID{}", ref.function)
			}
		default:
			t.Errorf("recordConfirmation called from %s", ref.function)
		}
	}
	if perFunction["accept"] != 2 || perFunction["completeRotation"] != 1 || perFunction["failNotApplied"] != 1 {
		t.Fatalf("recordConfirmation call sites = %v", perFunction)
	}
}

// Negative controls: each shape that could hide a stamp writer from a scan of
// single literals inside function bodies is still found, and so is a
// package-level reference to recordConfirmation.
func TestFileVaultConfirmationStampScanFindsEveryBypassShape(t *testing.T) {
	const column = "confirmed_authentication_generation"
	for name, tc := range map[string]struct {
		files map[string]string
		site  string
	}{
		"package-level const": {map[string]string{"a.go": `package x
const stamp = "UPDATE mdm_filevault_prk_escrow SET confirmed_authentication_generation=$1"`}, "a.go:<package>"},
		"package-level var": {map[string]string{"a.go": `package x
var stamp = "UPDATE mdm_filevault_prk_escrow SET confirmed_authentication_generation=$1"`}, "a.go:<package>"},
		"package-level func literal": {map[string]string{"a.go": `package x
var write = func(exec func(string)) { exec("UPDATE mdm_filevault_prk_escrow SET confirmed_authentication_generation=$1") }`}, "a.go:<package>"},
		"plus-split column": {map[string]string{"a.go": `package x
func write(exec func(string)) { exec("UPDATE mdm_filevault_prk_escrow SET confirmed_" + "authentication_generation=$1") }`}, "a.go:write"},
		"plus-split verb": {map[string]string{"a.go": `package x
func write(exec func(string)) { exec("UP" + "DATE mdm_filevault_prk_escrow SET " + "confirmed_authentication_generation=$1") }`}, "a.go:write"},
		"split across package consts in two files": {map[string]string{
			"a.go": `package x
const head = "UPDATE mdm_filevault_prk_escrow SET confirmed_"`,
			"b.go": `package x
func write(exec func(string)) { exec(head + tail) }
const tail = "authentication_generation=$1"`}, "b.go:write"},
		"split by a variable piece": {map[string]string{"a.go": `package x
func write(exec func(string), v string) { exec("UPDATE mdm_filevault_prk_escrow SET confirmed_" + v + "authentication_generation=$1") }`}, "a.go:write"},
		"plus-assign statements": {map[string]string{"a.go": `package x
func write(exec func(string)) {
	query := "UPDATE mdm_filevault_prk_escrow SET "
	query += "confirmed_authentication_generation=$1"
	exec(query)
}`}, "a.go:write"},
		"joined string slice": {map[string]string{"a.go": `package x
import "strings"
func write(exec func(string)) { exec(strings.Join([]string{"UPDATE mdm_filevault_prk_escrow SET", "confirmed_authentication_generation=$1"}, " ")) }`}, "a.go:write"},
		"upsert": {map[string]string{"a.go": `package x
func write(exec func(string)) { exec("INSERT INTO t(id) VALUES($1) ON CONFLICT (id) DO UPDATE SET confirmed_authentication_generation=$2") }`}, "a.go:write"},
	} {
		t.Run(name, func(t *testing.T) {
			scan := scanStampSources(t, tc.files)
			if got := scan.writers[column]; !containsString(got, tc.site) {
				t.Fatalf("writers = %v, want %s found", got, tc.site)
			}
		})
	}
	for name, source := range map[string]string{
		"package-level alias":                  "package x\nvar alias = recordConfirmation\nfunc recordConfirmation() {}",
		"package-level func literal reference": "package x\nvar indirect = func() { recordConfirmation() }\nfunc recordConfirmation() {}",
	} {
		t.Run(name, func(t *testing.T) {
			scan := scanStampSources(t, map[string]string{"a.go": source})
			found := false
			for _, ref := range scan.references {
				found = found || ref.function == "<package>"
			}
			if !found {
				t.Fatalf("package-level reference not found: %+v", scan.references)
			}
		})
	}
	// A read that merely names the column, even under a locking clause, is not
	// a writer.
	scan := scanStampSources(t, map[string]string{"a.go": `package x
const read = "SELECT confirmed_authentication_generation FROM mdm_filevault_prk_escrow"
func lock(query func(string)) { query(read + " FOR SHARE") }`})
	if got := scan.writers[column]; len(got) != 0 {
		t.Fatalf("a read was taken for a writer: %v", got)
	}
}

func scanStampSources(t *testing.T, sources map[string]string) *stampScan {
	t.Helper()
	files := token.NewFileSet()
	pkg := map[string]*ast.File{}
	for name, source := range sources {
		parsed, err := parser.ParseFile(files, name, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg[name] = parsed
	}
	scan := newStampScan()
	scan.scanGoPackage(pkg)
	return scan
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
