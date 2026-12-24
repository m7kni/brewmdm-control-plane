package mdm

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// TestIssuedRightsPrivilegesArePinned backs the lexical writer inventory with
// effective app-role privileges, including grants inherited through PUBLIC or
// another role. UPDATE could rewrite a channel's live evidence, and TRUNCATE
// could erase it without the retirement/Authenticate archive path.
func TestIssuedRightsPrivilegesArePinned(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	for _, privilege := range []struct {
		name string
		want bool
	}{
		{"SELECT", true}, {"INSERT", true}, {"DELETE", true},
		{"UPDATE", false}, {"TRUNCATE", false},
	} {
		var allowed bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT has_table_privilege(current_user, 'public.mdm_issued_access_rights', $1)`, privilege.name).Scan(&allowed); err != nil {
			t.Fatal(err)
		}
		if allowed != privilege.want {
			t.Errorf("brewmdm_app %s on mdm_issued_access_rights = %t, want %t; re-examine the channel hold before changing privileges", privilege.name, allowed, privilege.want)
		}
	}
	var columnUpdate bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT has_any_column_privilege(current_user, 'public.mdm_issued_access_rights', 'UPDATE')`).Scan(&columnUpdate); err != nil {
		t.Fatal(err)
	}
	if columnUpdate {
		t.Error("brewmdm_app can UPDATE issued-rights columns; re-examine the channel hold before changing privileges")
	}
}

// issuedRightsWrite matches a statement that writes mdm_issued_access_rights
// itself (not its _archive table).
var issuedRightsWrite = regexp.MustCompile(`(?i)\b(insert\s+into|update|delete\s+from|merge\s+into|truncate(?:\s+table)?|copy)\s+(?:only\s+)?(?:public\.)?mdm_issued_access_rights(?:[^a-z0-9_]|$)`)

// ReadDeviceChannelHold counts a live issued rights row
// on a channel as a completed TokenUpdate. That is sound only while rights
// rows are inserted by TokenUpdate alone and removed only through
// ArchiveIssuedRights, which every non-ADE Authenticate runs (pinned by
// checkin.TestEveryNonADEAuthenticateArchivesIssuedRights) and retirement,
// which checks the channel out, also runs. This pins the writers in
// non-test Go and SQL source: a new writer of the table, or a new caller of
// ArchiveIssuedRights, fails here until the hold is re-examined for it.
// This is a lexical inventory, not a SQL parser: concatenated SQL, quoted
// identifiers and CopyFrom can evade it. TestIssuedRightsPrivilegesArePinned
// independently pins the database permissions; allowed INSERT and DELETE still
// require this inventory and the Authenticate/TokenUpdate integration proofs.
func TestIssuedRightsWritersArePinned(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	repository := os.DirFS(root)
	var writers, archivers []string
	fset := token.NewFileSet()
	for _, top := range []string{"cmd", "internal", "tools", "db"} {
		err = filepath.WalkDir(filepath.Join(root, top), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			switch {
			case entry.IsDir():
				if rel == "db/migrations" {
					// Immutable history; db/schema is the current definition.
					return filepath.SkipDir
				}
				return nil
			case strings.HasSuffix(path, ".sql"):
				content, err := fs.ReadFile(repository, rel)
				if err != nil {
					return err
				}
				for _, match := range issuedRightsWrite.FindAllStringSubmatch(string(content), -1) {
					writers = append(writers, rel+" "+strings.ToUpper(strings.Fields(match[1])[0]))
				}
			case strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go"):
				file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
				if err != nil {
					return err
				}
				scope := "<package scope>"
				var visit func(ast.Node) bool
				visit = func(node ast.Node) bool {
					switch n := node.(type) {
					case *ast.BasicLit:
						if n.Kind != token.STRING {
							return true
						}
						text, err := strconv.Unquote(n.Value)
						if err != nil {
							t.Fatalf("%s: %v", fset.Position(n.Pos()), err)
						}
						// Check the unquoted value so escaped SQL still reaches the matcher.
						if !strings.Contains(strings.ToLower(text), "mdm_") {
							return true
						}
						for _, match := range issuedRightsWrite.FindAllStringSubmatch(text, -1) {
							writers = append(writers, rel+" "+scope+" "+strings.ToUpper(strings.Fields(match[1])[0]))
						}
					case *ast.CallExpr:
						name := ""
						switch fn := n.Fun.(type) {
						case *ast.Ident:
							name = fn.Name
						case *ast.SelectorExpr:
							name = fn.Sel.Name
						}
						if name == "ArchiveIssuedRights" {
							archivers = append(archivers, rel+" "+scope)
						}
					}
					return true
				}
				for _, decl := range file.Decls {
					scope = "<package scope>"
					if fn, ok := decl.(*ast.FuncDecl); ok {
						scope = fn.Name.Name
						if fn.Recv != nil && len(fn.Recv.List) == 1 {
							receiver := fn.Recv.List[0].Type
							if star, ok := receiver.(*ast.StarExpr); ok {
								receiver = star.X
							}
							if ident, ok := receiver.(*ast.Ident); ok {
								scope = ident.Name + "." + scope
							}
						}
					}
					ast.Inspect(decl, visit)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(writers)
	slices.Sort(archivers)
	wantWriters := []string{
		"internal/mdm/checkin/owned_token.go PostgresService.tokenUpdateOwnedOnce INSERT",
		"internal/mdm/checkin/postgres.go PostgresService.TokenUpdateWithCertificate INSERT",
		"internal/mdm/enrolment_lifecycle.go ArchiveIssuedRights DELETE",
	}
	wantArchivers := []string{
		"internal/mdm/checkin/postgres.go archiveIssuedRightsForAuthenticate",
		"internal/mdm/enrolmentlife/retirement.go Service.Retire",
	}
	if !slices.Equal(writers, wantWriters) {
		t.Errorf("mdm_issued_access_rights writers changed; ReadDeviceChannelHold treats a live rights row as a completed TokenUpdate, so re-examine the hold before updating this list:\n got  %q\n want %q", writers, wantWriters)
	}
	if !slices.Equal(archivers, wantArchivers) {
		t.Errorf("ArchiveIssuedRights callers changed; ReadDeviceChannelHold treats a live rights row as a completed TokenUpdate, so re-examine the hold before updating this list:\n got  %q\n want %q", archivers, wantArchivers)
	}
}
