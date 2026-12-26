package testdb_test

import (
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Signing in names one identity per person, however many sessions they hold and
// whichever form the fixture keeps its ids in, and touches no other session.
func TestSignInBindsOnlyTheNamedSessions(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).MigrationPool()
	ctx := t.Context()
	user := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	session := func() uuid.UUID {
		t.Helper()
		id := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, id, user, []byte("token"+id.String()), []byte("csrf"+id.String())); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second, untouched := session(), session(), session()
	identity := testdb.SignIn(ctx, t, pool, first)
	if again := testdb.SignIn(ctx, t, pool, second.String()); again != identity {
		t.Fatalf("second session names identity %s, want %s", again, identity)
	}
	if held := testdb.EnsureIdentity(ctx, t, pool, user.String()); held != identity {
		t.Fatalf("EnsureIdentity = %s, want %s", held, identity)
	}
	var bound, unbound bool
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) = 2 FROM sessions WHERE oidc_identity_id = $1), (SELECT oidc_identity_id IS NULL FROM sessions WHERE id = $2)`, identity, untouched).Scan(&bound, &unbound); err != nil || !bound || !unbound {
		t.Fatalf("both sessions bound = %t, third left alone = %t, %v", bound, unbound, err)
	}
}
