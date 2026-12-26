package deviceread

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The device read's action offers mirror the mutation checks (#1668): a
// signed-in session is offered what its role may do at any proof age, because
// step-up happens when the action is chosen, and a session that names no
// identity is offered nothing.
func TestActionOffersUnderOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := t.Context()
	user, session := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256('t'),sha256('c'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, session, user)
	browser := auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
	offers := func() (destructive, owner bool) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		principal, err := auth.ResolveSessionPrincipal(ctx, tx, user, session, now, auth.LockNone)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			// The resolver refused the session outright, so the read offers nothing.
			if isOwner, err := readerIsOwner(ctx, tx, browser); isOwner || !errors.Is(err, auth.ErrSessionUnavailable) {
				t.Fatalf("refused session = owner %t, %v", isOwner, err)
			}
			return false, false
		}
		if err != nil {
			t.Fatal(err)
		}
		isOwner, err := readerIsOwner(ctx, tx, browser)
		if err != nil {
			t.Fatal(err)
		}
		return principal.HasCompleteCapability(authz.DeviceDestructive), isOwner
	}
	if destructive, owner := offers(); destructive || owner {
		t.Fatalf("Owner session without an identity = %t %t, want neither", destructive, owner)
	}
	identity := testdb.SignIn(ctx, t, h.MigrationPool(), session)
	exec(`UPDATE sessions SET fresh_at = clock_timestamp() - interval '30 minutes' WHERE id = $1`, session)
	if destructive, owner := offers(); !destructive || !owner {
		t.Fatalf("OIDC Owner half an hour after sign-in = %t %t, want both offered", destructive, owner)
	}
	exec(`UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`, user)
	if destructive, owner := offers(); destructive || owner {
		t.Fatalf("OIDC Operator = %t %t, want neither offer", destructive, owner)
	}
	exec(`UPDATE access_assignments SET role = 'admin' WHERE user_id = $1`, user)
	if destructive, owner := offers(); !destructive || owner {
		t.Fatalf("OIDC Admin = %t %t, want the destructive offer only", destructive, owner)
	}
	exec(`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identity)
	if destructive, owner := offers(); destructive || owner {
		t.Fatalf("ended identity = %t %t, want neither", destructive, owner)
	}
}
