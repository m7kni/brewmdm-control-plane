package gaterecipe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

// A test that reads the sources of a package it does not import is in neither the changed packages
// nor their importers when that package changes, so the race scope skips it. The guard list runs on
// every pull request, so each such test is on it (#4780).
//
// A test is judged by its own declaration and every function, constant and variable of its package's
// test files that it names, however deep. It reads another package's sources when that lists the
// tree with git, walks or lists a directory outside its package, or reads a Go, console or SQL file
// of this repository outside its package. A test that starts a database loads the schema as its
// fixture, which is not such a read: race-schema-set.txt says which packages a schema change runs.
func TestSourceReadingTestsAreGuards(t *testing.T) {
	t.Parallel()
	// What the rule matches that need not run on every pull request, by "<package> <test>", or by
	// package where one reason covers all of it.
	exempt := map[string]string{
		"internal/gaterecipe": "tests the gate's own files, which race-repo-readers.txt covers; its tests of other packages' sources are on the guard list",
		"internal/mirrormaterializer TestMirrorReportKeepsObjectsReferencedByCurrentRequests": "builds cmd/brewmdm-mirror to drive it; that command's own tests cover a change to it",
	}

	list, err := os.ReadFile(repoRoot + "/internal/gaterecipe/go-guard-tests.txt") // #nosec G304 -- fixed repository file.
	if err != nil {
		t.Fatal(err)
	}
	guarded := map[string]bool{}
	for _, line := range strings.Split(string(list), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && !strings.HasPrefix(line, "#") {
			guarded[fields[0]+" "+fields[1]] = true
		}
	}
	root := os.DirFS(repoRoot)
	packages := map[string]map[string][]ast.Node{}
	for _, tree := range []string{"cmd", "internal", "tools"} {
		err := fs.WalkDir(root, tree, func(file string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(file, "_test.go") {
				return err
			}
			source, err := fs.ReadFile(root, file)
			if err != nil {
				return err
			}
			_, parsed, err := repotest.ParseFile(path.Join(repoRoot, file), source, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			declarations := packages[path.Dir(file)]
			if declarations == nil {
				declarations = map[string][]ast.Node{}
				packages[path.Dir(file)] = declarations
			}
			for _, declaration := range parsed.Decls {
				switch d := declaration.(type) {
				case *ast.FuncDecl:
					declarations[d.Name.Name] = append(declarations[d.Name.Name], d)
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						if value, ok := spec.(*ast.ValueSpec); ok {
							for _, name := range value.Names {
								declarations[name.Name] = append(declarations[name.Name], value)
							}
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var unlisted []string
	for directory, declarations := range packages {
		for name := range declarations {
			key := directory + " " + name
			if strings.HasPrefix(name, "Test") && name != "TestMain" && !guarded[key] && exempt[key] == "" && exempt[directory] == "" &&
				readsOtherSources(root, directory, name, declarations) {
				unlisted = append(unlisted, key)
			}
		}
	}
	slices.Sort(unlisted)
	if len(unlisted) > 0 {
		t.Errorf("these tests read another package's sources and are not in go-guard-tests.txt:\n%s", strings.Join(unlisted, "\n"))
	}
}

var (
	fileReads  = []string{"ReadFile", "ReadDir", "Open", "OpenRoot", "DirFS", "WalkDir", "Walk", "ParseFile", "ParseDir", "Glob"}
	treeWalks  = []string{"ReadDir", "WalkDir", "Walk", "ParseDir", "Glob"}
	schemaPath = regexp.MustCompile(`^db(/(schema|migrations)(/.*)?)?$`)
	sourceFile = regexp.MustCompile(`\.(go|tsx?|sql)$`)
)

func readsOtherSources(root fs.FS, directory, test string, declarations map[string][]ast.Node) bool {
	var identifiers, paths []string
	seen := map[string]bool{}
	joined := map[ast.Node]bool{}
	literal := func(node ast.Node) (string, bool) {
		lit, ok := node.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		value, err := strconv.Unquote(lit.Value)
		return value, err == nil && value != "" && !strings.ContainsAny(value, " \n")
	}
	for queue := []string{test}; len(queue) > 0; queue = queue[1:] {
		for _, declaration := range declarations[queue[0]] {
			ast.Inspect(declaration, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.Ident:
					identifiers = append(identifiers, n.Name)
					if declarations[n.Name] != nil && !seen[n.Name] && !strings.HasPrefix(n.Name, "Test") {
						seen[n.Name] = true
						queue = append(queue, n.Name)
					}
				case *ast.CallExpr:
					// filepath.Join("..", "audit", "x.go") names one path in pieces.
					if called, ok := n.Fun.(*ast.SelectorExpr); ok && called.Sel.Name == "Join" {
						var parts []string
						for _, argument := range n.Args {
							if value, ok := literal(argument); ok {
								parts = append(parts, value)
								joined[argument] = true
							}
						}
						paths = append(paths, path.Join(parts...))
					}
				case *ast.BasicLit:
					if value, ok := literal(n); ok && !joined[n] {
						paths = append(paths, value)
					}
				}
				return true
			})
		}
	}
	named := func(names []string) bool {
		return slices.ContainsFunc(identifiers, func(name string) bool { return slices.Contains(names, name) })
	}
	if slices.Contains(paths, "ls-files") {
		return true
	}
	if !named(fileReads) {
		return false
	}
	database := slices.Contains(identifiers, "testdb")
	// elsewhere reports the path of an existing file or directory outside the package's own.
	elsewhere := func(target string) (fs.FileInfo, bool) {
		if database && schemaPath.MatchString(target) || target == directory || strings.HasPrefix(target, directory+"/") || !fs.ValidPath(target) {
			return nil, false
		}
		if strings.ContainsAny(target, "*?[") {
			matches, err := fs.Glob(root, target)
			if err != nil || len(matches) == 0 {
				return nil, false
			}
			target = matches[0]
		}
		info, err := fs.Stat(root, target)
		return info, err == nil
	}
	for _, value := range paths {
		// A path is relative to the package, or to the repository root for a test that opens that.
		targets := []string{path.Join(directory, value)}
		if strings.Contains(value, "/") && !strings.HasPrefix(value, "..") {
			targets = append(targets, path.Clean(value))
		}
		for _, target := range targets {
			info, found := elsewhere(target)
			if !found {
				continue
			}
			// A trailing slash marks a prefix a name is added to, and testdata holds no source.
			if info.IsDir() && named(treeWalks) && strings.HasPrefix(value, "..") && !strings.HasSuffix(value, "/") && !strings.Contains(value, "testdata") || !info.IsDir() && sourceFile.MatchString(value) {
				return true
			}
		}
	}
	return false
}
