package testdb_test

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// usesPostgresImage names, with the reason, every file outside internal/testdb
// that may use the PostgreSQL image. None of them starts a database server.
var usesPostgresImage = map[string]string{
	"internal/mdm/ade/custody_file_test.go": "runs a file-ownership check in a shell inside the image; no server starts",
}

// postgresImage matches an image reference, not a postgres:// address or a
// custody reference such as postgres:mdm-ade-token.
var postgresImage = regexp.MustCompile(`^([a-z0-9.-]+(:[0-9]+)?/)*postgres(:([0-9]|latest|alpine)|@sha256:)`)

// serverWords holds one word from each thing that serverStarts looks for.
var serverWords = []string{"modules/postgres", "postgres:", "postgres@", "PostgresImage", "initdb", "pg_ctl"}

// serverStarts returns each way that a file could start its own PostgreSQL
// server: the container module, the image, or the server's own programs.
func serverStarts(file *ast.File) []string {
	var found []string
	_, testdbName := importNames(file)
	ast.Inspect(file, func(node ast.Node) bool {
		if literal, ok := node.(*ast.BasicLit); ok && literal.Kind == token.STRING {
			value, err := strconv.Unquote(literal.Value)
			switch {
			case err != nil:
			case value == "github.com/testcontainers/testcontainers-go/modules/postgres":
				found = append(found, "the PostgreSQL container module")
			case postgresImage.MatchString(value):
				found = append(found, "the image "+value)
			case path.Base(value) == "initdb" || path.Base(value) == "pg_ctl":
				found = append(found, "the program "+value)
			}
		}
		if qualifier, selected, ok := reference(node); ok && testdbName != "" && qualifier == testdbName && selected == "PostgresImage" {
			found = append(found, "testdb.PostgresImage")
		}
		return true
	})
	return found
}

// One server for each test binary keeps the database tests fast. The harness
// owns it and gives each test its own database.
func TestOnlyTheHarnessStartsAPostgreSQLServer(t *testing.T) {
	root := moduleRoot(t)
	module, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = module.Close() }()
	starts := map[string][]string{}
	err = filepath.WalkDir(root, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if full != root && (name == "testdata" || name == "vendor" || name == "node_modules" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		relative, err := filepath.Rel(root, full)
		if err != nil {
			return err
		}
		source, err := module.ReadFile(relative)
		if err != nil {
			return err
		}
		// Most files cannot match. Parse only those that could.
		if !slices.ContainsFunc(serverWords, func(word string) bool { return bytes.Contains(source, []byte(word)) }) {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), relative, source, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if found := serverStarts(file); len(found) != 0 {
			starts[filepath.ToSlash(relative)] = found
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(starts["internal/testdb/harness.go"]) == 0 {
		t.Fatal("the walk did not find the harness's own server; it is blind")
	}
	for file, found := range starts {
		if path.Dir(file) != "internal/testdb" && usesPostgresImage[file] == "" {
			t.Errorf("%s uses %s; get a database from testdb.StartWithSchema or testdb.Start", file, strings.Join(found, ", "))
		}
	}
	for file := range usesPostgresImage {
		if len(starts[file]) == 0 {
			t.Errorf("usesPostgresImage entry %s no longer uses the image; remove it", file)
		}
	}
}

func TestServerStartsAreRecognised(t *testing.T) {
	for source, want := range map[string]bool{
		`import p "github.com/testcontainers/testcontainers-go/modules/postgres"`:                    true,
		`import d "github.com/m7kni/brewmdm-control-plane/internal/testdb"; var _ = d.PostgresImage`: true,
		"var _ = " + strconv.Quote(path.Base(testdb.PostgresImage)):                                  true,
		"var _ = " + strconv.Quote(testdb.PostgresImage):                                             true,
		`var _ = "/usr/lib/postgresql/19/bin/initdb"`:                                                true,
		`var _ = "pg_ctl"`: true,
		`var _ = "postgres://app@db.example.test/brewmdm"`:                                   false,
		`var _ = "postgres:mdm-ade-token"`:                                                   false,
		`import d "github.com/m7kni/brewmdm-control-plane/internal/testdb"; var _ = d.Start`: false,
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "example_test.go", "package example\n"+source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(serverStarts(file)) != 0; got != want {
			t.Errorf("%s: recognised = %t, want %t", source, got, want)
		}
	}
}
