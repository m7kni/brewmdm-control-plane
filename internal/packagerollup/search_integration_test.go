package packagerollup

import (
	"context"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The console renders a package as its identity, "<tap>/<token>", and offers that text
// as the thing to search for (the palette, the Packages search box, a shared link).
// Searching the identity exactly as rendered must find the package.
func TestListSearchMatchesTheRenderedPackageIdentity(t *testing.T) {
	ctx := context.Background()
	harness := startPackageRollupSchema(t)
	session := seedPackageRollupOwner(ctx, t, harness)
	for _, row := range []struct{ kind, tap, token string }{
		{"formula", "homebrew/core", "hello"},
		{"formula", "acme/tools", "hello"},
		{"formula", "homebrew/core", "lib_x"},
		{"formula", "homebrew/core", "libyx"},
		{"formula", "homebrew/core", "pct%x"},
		{"formula", "homebrew/core", "pctyx"},
		{"formula", "homebrew/core", `back\slash`},
		{"formula", "homebrew/core", "backslash"},
		{"formula", "", "local-only"},
		{"cask", "homebrew/cask", "kitty@nightly"},
	} {
		seedPackageRollup(ctx, t, harness, row.kind, row.tap, row.token)
	}
	service := NewService(harness.ApplicationPool(), 50)

	for _, test := range []struct {
		kind, search string
		want         []string
	}{
		// The full rendered identity, as the palette and the Packages search box send it.
		{"formula", "homebrew/core/hello", []string{"homebrew/core/hello"}},
		{"formula", "HOMEBREW/CORE/HELLO", []string{"homebrew/core/hello"}},
		{"cask", "homebrew/cask/kitty@nightly", []string{"homebrew/cask/kitty@nightly"}},
		// A fragment spanning the tap and the token.
		{"formula", "core/hel", []string{"homebrew/core/hello"}},
		// Token-only and tap-only searches keep working.
		{"formula", "hello", []string{"acme/tools/hello", "homebrew/core/hello"}},
		{"formula", "acme/tools", []string{"acme/tools/hello"}},
		// A package with no tap renders as its bare token.
		{"formula", "local-only", []string{"local-only"}},
		// LIKE metacharacters in a search are literal text.
		{"formula", "lib_x", []string{"homebrew/core/lib_x"}},
		{"formula", "pct%x", []string{"homebrew/core/pct%x"}},
		{"formula", "homebrew/core/lib_x", []string{"homebrew/core/lib_x"}},
		{"formula", `back\slash`, []string{`homebrew/core/back\slash`}},
		{"formula", "no-such-package", nil},
	} {
		page, err := service.List(ctx, session, test.kind, test.search, "", false, false, false)
		if err != nil {
			t.Fatalf("List(%q, %q) error = %v", test.kind, test.search, err)
		}
		var got []string
		for _, item := range page.Items {
			got = append(got, item.Identity)
		}
		slices.Sort(got)
		if !slices.Equal(got, test.want) {
			t.Errorf("List(%q, search %q) identities = %q, want %q", test.kind, test.search, got, test.want)
		}
	}
}

func startPackageRollupSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedPackageRollupOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("package-rollup-token-" + sessionID))
	csrf := sha256.Sum256([]byte("package-rollup-csrf-" + sessionID))
	db := harness.ApplicationPool()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, db, sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedPackageRollup(ctx context.Context, t *testing.T, harness *testdb.Harness, kind, tap, token string) {
	t.Helper()
	at := time.Date(2026, time.October, 25, 2, 0, 0, 0, time.UTC)
	db := harness.ApplicationPool()
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_package_rollups (kind, tap_key, token, devices_installed, outdated_devices, as_of) VALUES ($1, $2, $3, 1, 0, $4)`, kind, tap, token, at); err != nil {
		t.Fatalf("seed rollup %s %s/%s: %v", kind, tap, token, err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation) VALUES ($1, $2, $3, 'explicit')`, kind, tap, token); err != nil {
		t.Fatalf("seed installation %s %s/%s: %v", kind, tap, token, err)
	}
}
