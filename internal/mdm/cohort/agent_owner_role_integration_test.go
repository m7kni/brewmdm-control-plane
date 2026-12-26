package cohort

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// issuerRoleTx restores the test role at the grant expiry check, after the
// grant has resolved an Owner but before the separate write restriction.
type issuerRoleTx struct {
	pgx.Tx
	setRole func(string)
	role    string
}

func (tx issuerRoleTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if sql == "SELECT clock_timestamp()" {
		tx.setRole(tx.role)
	}
	return tx.Tx.QueryRow(ctx, sql, args...)
}

// seedIssuedGrant stores one delegated use of a credential user issued.
func seedIssuedGrant(t *testing.T, h *testdb.Harness, user string) auth.Session {
	t.Helper()
	token, use := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(token.String()))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'issuer role',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, []any{token, digest[:], user}},
		{`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, []any{token}},
		{`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'PUT /test',clock_timestamp())`, []any{use, user, token}},
	} {
		if _, err := h.ApplicationPool().Exec(t.Context(), statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return auth.Session{UserID: user, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.OperationsCreate}}
}

// A delegated write that a browser session needs the Owner role for asserts it
// on the issuer itself, so a grant issued by another role never exceeds that
// issuer's browser. A preview or publication keeps the browser's bar.
func TestDelegatedOwnerWritesRequireTheIssuersOwnerRole(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	for _, test := range []struct {
		role string
		want error
	}{{"owner", nil}, {"admin", ErrForbidden}, {"operator", ErrForbidden}} {
		t.Run(test.role, func(t *testing.T) {
			session := seedIssuedGrant(t, h, cohortSession(t, h, test.role).UserID)
			tx, err := h.ApplicationPool().Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
			actor := uuid.MustParse(session.UserID)
			setRole := func(role string) {
				t.Helper()
				if tag, err := tx.Exec(t.Context(), `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, actor, role); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("assign %s: %v, %v", role, tag, err)
				}
			}
			issued := func() pgx.Tx {
				setRole("owner")
				return issuerRoleTx{tx, setRole, test.role}
			}
			// The control: the grant itself is good, so only the role can refuse.
			if _, err := requireAgentWriter(t.Context(), issued(), session); err != nil {
				t.Fatalf("grant of a %s: %v", test.role, err)
			}
			if _, err := requirePublisherOrAgent(t.Context(), issued(), session, actor, uuid.Nil); err != nil {
				t.Fatalf("delegated publisher issued by a %s: %v", test.role, err)
			}
			now, err := requireOwnerOrAgent(t.Context(), issued(), session, actor, uuid.Nil)
			if !errors.Is(err, test.want) || (err == nil) == now.IsZero() {
				t.Fatalf("delegated Owner write issued by a %s = %v, %v; want %v", test.role, now, err, test.want)
			}
			// Check the live assignment without the simulated role change.
			if _, err := requireOwnerOrAgent(t.Context(), tx, session, actor, uuid.Nil); !errors.Is(err, test.want) {
				t.Fatalf("delegated Owner write by a live %s issuer = %v; want %v", test.role, err, test.want)
			}
		})
	}
}
