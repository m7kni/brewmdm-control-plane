package fleetbrewfilesuite

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A SCIM-style caller can revoke against its prospective role before persisting
// that role. Current DB authority must not keep a token the proposed role loses.
func TestS1cProspectiveRoleRevokesBeforePersistingRole(t *testing.T) {
	t.Parallel()
	f := newMinterLifecycleFixture(t)
	minted := f.mint(f.minter, "prospective-role", apitoken.FleetConfigPlan)
	f.expectStatus("current owner", apitoken.FleetConfigPlan, minted.Secret, http.StatusNoContent)
	actor, minter := uuid.MustParse(f.actor.UserID), uuid.MustParse(f.minter.UserID)

	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstTx := tx
	defer func() { _ = firstTx.Rollback(f.ctx) }()
	if err := apitoken.RevokeMintedTokensInTx(f.ctx, tx, actor, minter, authz.Operator, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.expectNotRevoked(minted)
	f.expectStatus("rolled back prospective demotion", apitoken.FleetConfigPlan, minted.Secret, http.StatusNoContent)

	tx, err = f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := apitoken.RevokeMintedTokensInTx(f.ctx, tx, actor, minter, authz.Owner, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var revoked bool
	if err := tx.QueryRow(f.ctx, `SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id=$1`, minted.Token.ID).Scan(&revoked); err != nil || revoked {
		t.Fatalf("prospective Owner lost allowed scope: revoked=%t err=%v", revoked, err)
	}
	if err := apitoken.RevokeMintedTokensInTx(f.ctx, tx, actor, minter, authz.Operator, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var currentRole string
	if err := tx.QueryRow(f.ctx, `SELECT role FROM access_assignments WHERE user_id=$1`, minter).Scan(&currentRole); err != nil || currentRole != "owner" {
		t.Fatalf("prospective check changed/read back role: %q %v", currentRole, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.expectStatus("prospective role revoked while DB still Owner", apitoken.FleetConfigPlan, minted.Secret, http.StatusUnauthorized)
	f.expectLifecycleRevocation(minted)
}
