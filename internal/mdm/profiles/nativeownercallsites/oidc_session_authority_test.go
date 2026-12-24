package nativeownercallsites

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Every session is held to the OIDC rules, so nothing selects them: the context
// selectors are gone (#1670). RouterConfig.OIDCSessionAuthority only picks the
// serving composition's routes. Every mention counts, whatever its form.
func TestOIDCSessionAuthorityIsSelectedOnlyAtServingBoundaries(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	want := []string{
		"cmd/brewmdmd/oidc_serving.go:use OIDCSessionAuthority",
		"internal/httpapi/router.go:field OIDCSessionAuthority",
		"internal/httpapi/router.go:if OIDCSessionAuthority",
	}
	var got []string
	for _, tree := range []string{"api", "cmd", "db", "internal", "tools"} {
		if err := filepath.WalkDir(filepath.Join(root, tree), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			source, err := os.ReadFile(path) // #nosec G304 G122 -- committed source under a fixed repository path.
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			sites, err := oidcSessionAuthoritySites(string(source))
			for _, site := range sites {
				got = append(got, filepath.ToSlash(relative)+":"+site)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("OIDC session authority selections changed:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// Each way to select the composition outside the router is a site.
func TestOIDCSessionAuthoritySitesSeeEveryForm(t *testing.T) {
	for source, want := range map[string][]string{
		"func f() { if auth.OIDCSessionAuthority(ctx) { } }":                                 {"use OIDCSessionAuthority"},
		"func f() { config.OIDCSessionAuthority = true }":                                    {"use OIDCSessionAuthority"},
		"func f() { on := &config.OIDCSessionAuthority; *on = true }":                        {"use OIDCSessionAuthority"},
		"func f() { flag.BoolVar(&config.OIDCSessionAuthority, \"oidc\", true, \"\") }":      {"use OIDCSessionAuthority"},
		"func f() { config.OIDCSessionAuthority, err = read() }":                             {"use OIDCSessionAuthority"},
		"func f() { (config).OIDCSessionAuthority = true }":                                  {"use OIDCSessionAuthority"},
		"func f() { auth := &config; auth.OIDCSessionAuthority = true }":                     {"use OIDCSessionAuthority"},
		"func f() { for _, config.OIDCSessionAuthority = range ons {} }":                     {"use OIDCSessionAuthority"},
		"var c = httpapi.RouterConfig{OIDCSessionAuthority: true}":                           {"use OIDCSessionAuthority"},
		"type other struct { OIDCSessionAuthority bool }":                                    {"field OIDCSessionAuthority"},
		"var f = reflect.ValueOf(&config).Elem().FieldByName(\"OIDCSessionAuthority\")":      {"use OIDCSessionAuthority"},
		"func f() { if config.OIDCSessionAuthority { } }":                                    {"if OIDCSessionAuthority"},
		"var ctx = auth.WithOIDCSessionAuthority(context.Background())":                      {"use WithOIDCSessionAuthority"},
		"var ctx = WithOIDCSessionAuthority(context.Background())":                           {"use WithOIDCSessionAuthority"},
		"var with = auth.WithOIDCSessionAuthority":                                           {"use WithOIDCSessionAuthority"},
		"var ctx = context.WithValue(context.Background(), oidcSessionAuthorityKey{}, true)": {"use oidcSessionAuthorityKey"},
		"func f() { router.Use(oidcSessionAuthorityBoundary) }":                              {"use oidcSessionAuthorityBoundary"},
	} {
		got, err := oidcSessionAuthoritySites("package p\n" + source)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s\n got %v, %v\nwant %v", source, got, err, want)
		}
	}
}

// oidcSessionAuthoritySites lists every mention in source of the names that can
// select OIDC session authority, by identifier or exact string.
func oidcSessionAuthoritySites(source string) ([]string, error) {
	if !strings.Contains(source, "SessionAuthority") {
		return nil, nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), "", source, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	selected := func(expression ast.Expr) *ast.Ident {
		switch expression := expression.(type) {
		case *ast.Ident:
			return expression
		case *ast.SelectorExpr:
			return expression.Sel
		}
		return nil
	}
	forms := map[*ast.Ident]string{}
	var sites []string
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.FuncDecl:
			forms[node.Name] = "func"
		case *ast.TypeSpec:
			forms[node.Name] = "type"
		case *ast.StructType:
			for _, field := range node.Fields.List {
				for _, name := range field.Names {
					forms[name] = "field"
				}
			}
		case *ast.IfStmt:
			if name := selected(node.Cond); name != nil {
				forms[name] = "if"
			}
		case *ast.BasicLit:
			if value, err := strconv.Unquote(node.Value); err == nil && node.Kind == token.STRING && value == "OIDCSessionAuthority" {
				sites = append(sites, "use "+value)
			}
		case *ast.Ident:
			switch node.Name {
			case "OIDCSessionAuthority", "WithOIDCSessionAuthority", "oidcSessionAuthorityKey", "oidcSessionAuthorityBoundary":
				form, known := forms[node]
				if !known {
					form = "use"
				}
				sites = append(sites, form+" "+node.Name)
			}
		}
		return true
	})
	return sites, nil
}
