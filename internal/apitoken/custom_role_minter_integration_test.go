package apitoken_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A token whose minter now holds a custom role is re-gated on every use by
// that role's current capability set, never by what the minter held when it
// was minted (#253 design slice S9, threat T7; #3336). Unlike the resolver
// stand-in in TestReadScopedTokenCapabilityLossIsRefusedOnNextUse, this goes
// through the real custom-role resolver: the first admission passes only if a
// custom minter resolves to its stored set, and each later refusal only if the
// set is read live.
func TestTokenOfACustomRoleMinterFollowsTheRolesCurrentGrants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	service := newAdmissionService(t, pool, 1000).EnableReadScopes()
	fleet := mintAdmission(ctx, t, service, session, apitoken.FleetRead)
	policyToken := mintAdmission(ctx, t, service, session, apitoken.PolicyRead)
	vulnerabilities := mintAdmission(ctx, t, service, session, apitoken.VulnerabilitiesRead)

	// Only the minting path a custom-role holder can have: tokens minted under a
	// preset, then the minter given a custom role. A custom role never holds
	// access.mutate, so its holder cannot mint at all.
	roleID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1,'Read desk',1,$2,clock_timestamp(),$2,clock_timestamp())`, roleID, session.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1,'fleet.read'),($1,'policy.read')`, roleID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='custom', custom_role_id=$2 WHERE user_id=$1`, session.UserID, roleID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Mint(ctx, session, apitoken.MintInput{Name: "custom minter", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: fleet.Token.ExpiresAt}); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("mint by a custom-role holder = %v, want ErrForbidden", err)
	}

	admitRead := func(minted apitoken.Minted, scope apitoken.Scope) (apitoken.Actor, error) {
		t.Helper()
		return service.AdmitRead(ctx, minted.Secret, scope, "GET /api/v1/devices")
	}
	fleetUse, err := admitRead(fleet, apitoken.FleetRead)
	if err != nil {
		t.Fatalf("fleet:read while the custom role holds fleet.read: %v", err)
	}
	if _, err := admitRead(policyToken, apitoken.PolicyRead); err != nil {
		t.Fatalf("policy:read while the custom role holds policy.read: %v", err)
	}
	if _, err := admitRead(vulnerabilities, apitoken.VulnerabilitiesRead); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("vulnerabilities:read outside the custom role = %v, want ErrForbidden", err)
	}

	// Narrow the role: the admitted fleet use fails its domain recheck, the next
	// fleet use is refused, and policy, still granted, is admitted.
	if _, err := pool.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability='fleet.read'`, roleID); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read := auth.Session{UserID: fleetUse.MintedByUserID, ReadGrant: &auth.ReadGrant{TokenID: uuid.MustParse(fleetUse.TokenID), UseID: fleetUse.UseID, Scope: string(apitoken.FleetRead), Capability: authz.FleetRead}}
	err = auth.RequireReadGrant(ctx, tx, read, authz.FleetRead)
	_ = tx.Rollback(ctx)
	if !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("admitted fleet use after the role lost fleet.read = %v, want ErrSessionUnavailable", err)
	}
	if _, err := admitRead(fleet, apitoken.FleetRead); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("fleet:read after the role lost fleet.read = %v, want ErrForbidden", err)
	}
	if _, err := admitRead(policyToken, apitoken.PolicyRead); err != nil {
		t.Fatalf("policy:read the narrowed role still grants: %v", err)
	}

	// Retire the role: it grants nothing, so policy is refused too.
	if _, err := pool.Exec(ctx, `UPDATE custom_roles SET retired_at=clock_timestamp(), retired_by_user_id=created_by_user_id, revision=revision+1, updated_at=clock_timestamp() WHERE id=$1`, roleID); err != nil {
		t.Fatal(err)
	}
	if _, err := admitRead(policyToken, apitoken.PolicyRead); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("policy:read after the role retired = %v, want ErrForbidden", err)
	}

	// Re-gated, not revoked: the rows stay live, as for a preset minter.
	var live int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1 AND revoked_at IS NULL`, session.UserID).Scan(&live); err != nil || live != 3 {
		t.Fatalf("live tokens = %d (%v), want 3", live, err)
	}
}
