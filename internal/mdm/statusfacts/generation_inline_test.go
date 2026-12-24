package statusfacts

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var sqlTokens = regexp.MustCompile(`'(?:''|[^'])*'|[a-zA-Z_][a-zA-Z_0-9]*|[()]`)

func selectScopeAt(body string, offset int) int {
	stack := []int{-1}
	for _, pos := range sqlTokens.FindAllStringIndex(body[:offset], -1) {
		switch strings.ToUpper(body[pos[0]:pos[1]]) {
		case "(":
			stack = append(stack, stack[len(stack)-1])
		case ")":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case "SELECT":
			stack[len(stack)-1] = pos[0]
		}
	}
	return stack[len(stack)-1]
}

// Inspect every enclosing boolean scope, not just the immediately preceding
// AND. SELECT-list expressions, NOT (true AND predicate) and an outer OR must
// never be mistaken for a filter. SQL subqueries establish their own scope.
func predicateIsPositiveCondition(body string, start, end int) bool {
	type frame struct {
		clause  string
		start   int
		negated bool
	}
	stack := []frame{{}}
	previous := ""
	for _, pos := range sqlTokens.FindAllStringIndex(body[:start], -1) {
		word := strings.ToUpper(body[pos[0]:pos[1]])
		top := &stack[len(stack)-1]
		switch word {
		case "(":
			stack = append(stack, frame{clause: top.clause, start: pos[1], negated: previous == "NOT"})
		case ")":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case "SELECT", "FROM", "JOIN", "WHERE", "ON", "GROUP", "ORDER", "HAVING", "UNION", "RETURNING":
			top.clause = word
			top.start = pos[1]
		}
		previous = word
	}
	top := stack[len(stack)-1]
	if top.clause != "WHERE" && top.clause != "ON" {
		return false
	}
	for i, f := range stack {
		if f.negated {
			return false
		}
		if f.clause == "SELECT" || f.clause == "FROM" {
			continue
		}
		// For the scope that owns the predicate include the suffix after it; for
		// enclosing scopes include the whole nested condition as parenthesised SQL.
		rest := body[f.start:]
		if i == len(stack)-1 {
			rest = body[f.start:end] + " " + clauseTail(body[end:])
		} else {
			rest = clauseTail(rest)
		}
		if orAtTopLevel(rest) {
			return false
		}
	}
	return true
}

// Evaluate string composition rather than grepping source text: a predicate in
// a comment, another call or an unrelated literal cannot qualify a SQL reader.
// File-local constants and initializers are resolved with a recursion bound.
// Unknown fragments remain visible placeholders and fail closed if they hide
// the required predicate. Canonical helper calls are expanded for alias checks.
func inlineSQL(expr ast.Expr) string { return inlineSQLDepth(expr, 0) }

func inlineSQLDepth(expr ast.Expr, depth int) string {
	if depth > 32 {
		return " unresolved_fragment "
	}
	child := func(expr ast.Expr) string { return inlineSQLDepth(expr, depth+1) }
	switch x := expr.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			v, _ := strconv.Unquote(x.Value)
			return v
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return child(x.X) + child(x.Y)
		}
	case *ast.ParenExpr:
		return child(x.X)
	case *ast.Ident:
		if x.Obj != nil {
			switch decl := x.Obj.Decl.(type) {
			case *ast.ValueSpec:
				for i, name := range decl.Names {
					if name.Name == x.Name && i < len(decl.Values) {
						return child(decl.Values[i])
					}
				}
			case *ast.AssignStmt:
				for i, left := range decl.Lhs {
					if name, ok := left.(*ast.Ident); ok && name.Name == x.Name && i < len(decl.Rhs) {
						return child(decl.Rhs[i])
					}
				}
			}
		}
	case *ast.CallExpr:
		name := ""
		switch f := x.Fun.(type) {
		case *ast.SelectorExpr:
			name = f.Sel.Name
		case *ast.Ident:
			name = f.Name
		}
		if len(x.Args) == 1 {
			alias := child(x.Args[0])
			if !sqlAliasPattern.MatchString(alias) {
				break
			}
			switch name {
			case "CurrentGenerationFactPredicate":
				return CurrentGenerationFactPredicate(alias)
			case "UsableStatusFactPredicate":
				return UsableStatusFactPredicate(alias)
			case "CurrentCapabilitiesExpression":
				return CurrentCapabilitiesExpression(alias)
			case "CurrentGenerationLastReportPredicate":
				return CurrentGenerationLastReportPredicate(alias)
			case "CurrentGenerationFullReportPredicate":
				return CurrentGenerationFullReportPredicate(alias)
			case "CurrentGenerationManifestFailurePredicate":
				return CurrentGenerationManifestFailurePredicate(alias)
			}
		}
	}
	return " dynamic_fragment "
}

func loadInlineQueries(t *testing.T) map[string]string {
	t.Helper()
	queries := map[string]string{}
	root, err := os.OpenRoot("../../../internal")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	files := root.FS()
	err = fs.WalkDir(files, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path == "store" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := fs.ReadFile(files, path)
		if err != nil {
			return err
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, source, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			expr, ok := node.(ast.Expr)
			if !ok {
				return true
			}
			// Only consume complete string concatenations. The AST visitor skips their
			// children after expansion so a literal fragment is never checked alone.
			switch expr.(type) {
			case *ast.BasicLit, *ast.BinaryExpr, *ast.CallExpr, *ast.ParenExpr:
			default:
				return true
			}
			sql := inlineSQL(expr)
			if !tablePattern.MatchString(sql) {
				return true
			}
			// Plain table-name registries and documentation are not SQL statements.
			if !regexp.MustCompile(`(?i)\b(SELECT|INSERT|UPDATE|DELETE|FROM|JOIN)\b`).MatchString(sql) {
				return false
			}
			queries[set.Position(expr.Pos()).String()] = sql
			return false
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return queries
}

func TestInlineStatusFactReadersCarrySharedGenerationPredicate(t *testing.T) {
	t.Parallel()
	queries := loadInlineQueries(t)
	if len(queries) == 0 {
		t.Fatal("inline reader discovery found no SQL")
	}
	if problems := checkStatusFactReaders(queries); len(problems) > 0 {
		t.Fatalf("inline status readers drifted:\n%s", strings.Join(problems, "\n"))
	}
}

func TestInlineStatusFactGuardEvaluatesComposition(t *testing.T) {
	for _, test := range []struct {
		source string
		bad    bool
	}{
		{"`SELECT 1 FROM mdm_declaration_status_facts f WHERE ` + statusfacts.CurrentGenerationFactPredicate(\"f\")", false},
		{"`SELECT true AND ` + statusfacts.CurrentGenerationFactPredicate(\"f\") + ` FROM mdm_declaration_status_facts f`", true},
		{"`SELECT 1 FROM mdm_declaration_status_facts f WHERE NOT (true AND ` + statusfacts.CurrentGenerationFactPredicate(\"f\") + `)`", true},
		{"`SELECT 1 FROM mdm_declaration_status_facts f WHERE true`", true},
	} {
		expr, err := parser.ParseExpr(test.source)
		if err != nil {
			t.Fatal(err)
		}
		problems := checkStatusFactReaders(map[string]string{"fixture": inlineSQL(expr)})
		if (len(problems) > 0) != test.bad {
			t.Fatalf("%s: %v", test.source, problems)
		}
	}
}
