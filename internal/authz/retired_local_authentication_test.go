package authz_test

import (
	"bytes"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestRetiredLocalAuthenticationIsAbsent keeps the retired human sign-in code
// out of the module: the passkey ceremony library, and the invitation,
// authenticator-loss recovery, bootstrap, emailed sign-in link and sign-in
// attempt receipt packages (#1670). Human sign-in is internal/oidc only.
func TestRetiredLocalAuthenticationIsAbsent(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	module, err := os.ReadFile(filepath.Join(root, "go.mod")) // #nosec G304 -- fixed module file.
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(module), "github.com/go-webauthn/") {
		t.Error("go.mod still requires the retired WebAuthn library")
	}
	retired := []string{"internal/invitation", "internal/recovery", "internal/bootstrapcmd", "internal/magiclink", "internal/authflowreceipt", "internal/auth/credentialsession"}
	for _, name := range retired {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); !os.IsNotExist(err) {
			t.Errorf("retired package %s is still present", name)
		}
	}
	scanned := 0
	for _, tree := range []string{"api", "cmd", "internal", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			scanned++
			for _, spec := range file.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				if strings.HasPrefix(imported, "github.com/go-webauthn/") {
					t.Errorf("%s imports %s", path, imported)
				}
				for _, name := range retired {
					if strings.HasSuffix(imported, "/"+name) {
						t.Errorf("%s imports the retired package %s", path, name)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned == 0 {
		t.Fatal("no Go source was scanned")
	}
}

// retiredRelations are the tables that only the retired human sign-in used and
// that the storage migration dropped (#1670). A statement that named one would
// fail only at run time.
var retiredRelations = []string{
	"auth_flow_attempts", "auth_flow_charges", "auth_flow_events",
	"authenticator_loss_recovery_deliveries", "authenticator_loss_recovery_tokens",
	"credential_revocation_receipts",
	"email_magic_link_deliveries", "email_magic_link_tokens",
	"instance_bootstrap",
	"invitation_acceptance_receipts", "invitation_admission_buckets",
	"invitation_creation_receipts", "invitation_email_deliveries", "invitations",
	"maintenance_invitation_admission_cursors", "maintenance_invitation_admission_receipts",
	"mdm_activation_lock_reveal_challenges", "mdm_filevault_reveal_challenge_bindings",
	"nonproduction_oidc_seed",
	"owner_recovery_addresses",
	"recovery_code_sets", "recovery_codes",
	"user_credentials", "webauthn_challenges",
}

// retiredCredentialColumn is the link from a session to a local credential.
// The storage migration dropped it with user_credentials.
var retiredCredentialColumn = regexp.MustCompile(`\bfresh_credential_id\b`)

func retiredRelationStatement() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(?:from|join|into|update|table|only|using)\s+(?:public\.)?(` + strings.Join(retiredRelations, "|") + `)\b`)
}

func mayNameRetiredRelation(source []byte) bool {
	// Keep the regexp's Unicode case folding for non-ASCII source.
	if utf8.RuneCount(source) != len(source) {
		return true
	}
	lower := bytes.ToLower(source)
	for _, name := range retiredRelations {
		if bytes.Contains(lower, []byte(name)) {
			return true
		}
	}
	return false
}

// TestRetiredLocalAuthenticationRelationsHaveNoReaderOrWriter requires that no
// served statement names a retired relation or the session column that links to
// one. Migrations and their tests still may.
func TestRetiredLocalAuthenticationRelationsHaveNoReaderOrWriter(t *testing.T) {
	t.Parallel()
	statement := retiredRelationStatement()
	root := filepath.Join("..", "..")
	scanned := map[string]int{}
	for _, tree := range []string{"api", "cmd", "db/queries", "internal", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(tree)), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			extension := filepath.Ext(path)
			if entry.IsDir() || (extension != ".go" && extension != ".sql") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			source, err := os.ReadFile(path) // #nosec G304 G122 -- repository source under a fixed root.
			if err != nil {
				return err
			}
			scanned[extension]++
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			if mayNameRetiredRelation(source) {
				for _, match := range statement.FindAllSubmatch(source, -1) {
					t.Errorf("%s reads or writes the retired relation %s", relative, match[1])
				}
			}
			if bytes.Contains(source, []byte("fresh_credential_id")) && retiredCredentialColumn.Match(source) {
				t.Errorf("%s names the retired column sessions.fresh_credential_id", relative)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned[".go"] == 0 || scanned[".sql"] == 0 {
		t.Fatalf("scanned sources = %v, want Go and SQL", scanned)
	}
}

func TestRetiredRelationStatementMatchesStatementsOnly(t *testing.T) {
	t.Parallel()
	statement := retiredRelationStatement()
	for _, source := range []string{
		"SELECT id FROM invitations WHERE id = $1", "INSERT INTO\n    recovery_codes (id)",
		"update public.instance_bootstrap SET x = 1", "LEFT JOIN email_magic_link_tokens token",
		"LOCK TABLE auth_flow_attempts", "UPDATE user_credentials SET state = 'disabled'",
		"SELECT EXISTS (SELECT 1 FROM webauthn_challenges)", "JOIN user_credentials c ON c.id = $1",
		"INSERT INTO nonproduction_oidc_seed (owner_user_id)", "FROM mdm_filevault_reveal_challenge_bindings",
		"FROM INVITATIONS", "FROM u\u017fer_credentials",
	} {
		if !mayNameRetiredRelation([]byte(source)) || !statement.MatchString(source) {
			t.Errorf("statement %q was not recognised", source)
		}
	}
	for _, source := range []string{
		`"/api/v1/invitations"`, "invitations have no ambient actor", "FROM recovery_codes_archive", "FROM maintenance_domain_runs",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER", "FROM user_credentials_archive", "disable the user_credentials row",
	} {
		if statement.MatchString(source) {
			t.Errorf("text %q was taken for a statement", source)
		}
	}
}
