package nativeownercallsites

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const auditStreamPackage = "github.com/m7kni/brewmdm-control-plane/internal/auditstream"

// auditStreamTestOptions replace the audit stream sender's resolver, dialer and
// TLS trust, so each one can undo the destination checks. They are exported only
// because the composition tests live in another package.
var auditStreamTestOptions = []string{"WithDialer", "WithResolver", "WithTLSConfig"}

// No production file names a test-only option of the audit stream sender. The
// declarations in the package are the only mentions outside tests.
func TestAuditStreamTestOptionsHaveNoProductionCaller(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	want := []string{
		"internal/auditstream/sender.go:func WithDialer",
		"internal/auditstream/sender.go:func WithResolver",
		"internal/auditstream/sender.go:func WithTLSConfig",
	}
	var got []string
	for _, tree := range []string{"api", "cmd", "db", "internal", "tools"} {
		if err := filepath.WalkDir(filepath.Join(root, tree), func(name string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			source, err := os.ReadFile(name) // #nosec G304 G122 -- committed source under a fixed repository path.
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(root, name)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			sites, err := auditStreamOptionSites(path.Dir(relative), string(source))
			for _, site := range sites {
				got = append(got, relative+":"+site)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("audit stream test-only options changed callers:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// Each way a production file could name an option is a site, and the same names
// of another package are not.
func TestAuditStreamOptionSitesSeeEveryForm(t *testing.T) {
	const plain, renamed, dotted = `import "` + auditStreamPackage + `"`, `import stream "` + auditStreamPackage + `"`, `import . "` + auditStreamPackage + `"`
	for _, test := range []struct {
		dir, source string
		want        []string
	}{
		{"cmd/brewmdmd", plain + "\nvar s = auditstream.NewNetSender(x, auditstream.WithDialer(d))", []string{"use WithDialer"}},
		{"cmd/brewmdmd", plain + "\nvar option = auditstream.WithTLSConfig", []string{"use WithTLSConfig"}},
		{"cmd/brewmdmd", plain + "\nvar option = (auditstream).WithTLSConfig", []string{"use WithTLSConfig"}},
		{"internal/other", renamed + "\nvar option = stream.WithResolver(r)", []string{"use WithResolver"}},
		{"internal/other", dotted + "\nvar option = WithResolver(r)", []string{"use WithResolver"}},
		{"internal/auditstream", "func f() SenderOption { return WithDialer(d) }", []string{"use WithDialer"}},
		{"internal/auditstream", "func WithDialer() {}", []string{"func WithDialer"}},
		{"cmd/brewmdmd", plain + "\nvar s = auditstream.NewNetSender(x, auditstream.WithPrivateDestinationPolicy(p))", nil},
		{"cmd/brewmdmd", plain + "\nvar option = otel.WithTLSConfig(c)", nil},
		{"cmd/brewmdmd", "var option = auditstream.WithDialer(d)", nil},
		{"internal/other", "func WithDialer() {}", nil},
	} {
		got, err := auditStreamOptionSites(test.dir, "package p\n"+test.source)
		if err != nil || !slices.Equal(got, test.want) {
			t.Errorf("%s: %s\n got %v, %v\nwant %v", test.dir, test.source, got, err, test.want)
		}
	}
}

// auditStreamOptionSites lists every mention in one file of the options: any
// identifier inside the package or under a dot import, and elsewhere a selector
// on the name the file imports the package under.
func auditStreamOptionSites(dir, source string) ([]string, error) {
	if !slices.ContainsFunc(auditStreamTestOptions, func(name string) bool { return strings.Contains(source, name) }) {
		return nil, nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), "", source, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	bare, qualifier := dir == "internal/auditstream", ""
	for _, spec := range file.Imports {
		if value, err := strconv.Unquote(spec.Path.Value); err != nil || value != auditStreamPackage {
			continue
		}
		switch {
		case spec.Name == nil:
			qualifier = path.Base(auditStreamPackage)
		case spec.Name.Name == ".":
			bare = true
		default:
			qualifier = spec.Name.Name
		}
	}
	declared, qualified := map[*ast.Ident]bool{}, map[*ast.Ident]bool{}
	var sites []string
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.FuncDecl:
			declared[node.Name] = true
		case *ast.SelectorExpr:
			if name, ok := ast.Unparen(node.X).(*ast.Ident); ok && qualifier != "" && name.Name == qualifier {
				qualified[node.Sel] = true
			}
		case *ast.Ident:
			if !slices.Contains(auditStreamTestOptions, node.Name) || !bare && !qualified[node] {
				return true
			}
			form := "use "
			if declared[node] {
				form = "func "
			}
			sites = append(sites, form+node.Name)
		}
		return true
	})
	return sites, nil
}
