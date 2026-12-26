package softwareupdate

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
// grant has resolved an Owner but before the separate acknowledgement check.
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

// A delegated major withdrawal asserts the acknowledging role on the issuer
// itself, so a grant issued by another role never exceeds that issuer's browser.
func TestDelegatedMajorWithdrawalRequiresTheIssuersAcknowledgingRole(t *testing.T) {
	t.Parallel()
	h := updateHarness(t.Context(), t)
	for _, test := range []struct {
		role string
		want error
	}{{"owner", nil}, {"admin", nil}, {"operator", ErrLatestForbidden}} {
		t.Run(test.role, func(t *testing.T) {
			session := seedIssuedGrant(t, h, latestOwnerSession(t, h, test.role).UserID)
			tx, err := h.ApplicationPool().Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
			setRole := func(role string) {
				t.Helper()
				if tag, err := tx.Exec(t.Context(), `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, session.UserID, role); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("assign %s: %v, %v", role, tag, err)
				}
			}
			issued := func() pgx.Tx {
				setRole("owner")
				return issuerRoleTx{tx, setRole, test.role}
			}
			// The control: the grant itself is good, so only the role can refuse.
			if err := auth.RequireAgentGrant(t.Context(), issued(), session, authz.OperationsCreate, true); err != nil {
				t.Fatalf("grant of a %s: %v", test.role, err)
			}
			now, err := requireAgentWithdrawal(t.Context(), issued(), session, uuid.MustParse(session.UserID))
			if !errors.Is(err, test.want) || (err == nil) == now.IsZero() {
				t.Fatalf("delegated withdrawal issued by a %s = %v, %v; want %v", test.role, now, err, test.want)
			}
			// Issue #89 (07-credential-lifecycle.md): Owners and Admins may
			// issue and back agent credentials; Operators may not.
			if _, err := requireAgentWithdrawal(t.Context(), tx, session, uuid.MustParse(session.UserID)); (err == nil) != (test.role == "owner" || test.role == "admin") {
				t.Fatalf("delegated withdrawal by a live %s issuer = %v", test.role, err)
			}
		})
	}
}
