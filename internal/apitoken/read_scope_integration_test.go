package apitoken_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestReadScopeVocabularyIsClosedAndMapsToOneCapability(t *testing.T) {
	want := map[apitoken.Scope]authz.Capability{
		apitoken.FleetRead: authz.FleetRead, apitoken.VulnerabilitiesRead: authz.VulnerabilitiesRead, apitoken.PolicyRead: authz.PolicyRead,
	}
	ordered := []apitoken.Scope{apitoken.FleetRead, apitoken.VulnerabilitiesRead, apitoken.PolicyRead}
	if got := apitoken.ReadScopes(); !slices.Equal(got, ordered) {
		t.Fatalf("read scopes = %v, want %v", got, ordered)
	}
	for scope, capability := range want {
		got, ok := apitoken.CapabilityForScope(scope)
		if !ok || got != capability || !apitoken.IsReadScope(scope) {
			t.Fatalf("%s maps to %q (%v), want %q", scope, got, ok, capability)
		}
	}
	for _, scope := range []apitoken.Scope{"catalogue-requests:read", "devices:read", "fleet:write", "", apitoken.FleetConfigExport, apitoken.AgentOperations} {
		if apitoken.IsReadScope(scope) {
			t.Fatalf("%q is a read scope", scope)
		}
	}
	if _, ok := apitoken.CapabilityForScope("catalogue-requests:read"); ok {
		t.Fatal("catalogue-requests:read maps to a capability in this cut")
	}
}

func TestReadScopesAreOffUnlessTheServiceEnablesThem(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	off := newAdmissionService(t, pool, 100)
	on := newAdmissionService(t, pool, 100).EnableReadScopes()
	if off.ReadScopesEnabled() || !on.ReadScopesEnabled() {
		t.Fatal("service switch is not what the constructors say")
	}
	if _, err := off.Mint(ctx, session, apitoken.MintInput{Name: "off", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, apitoken.ErrInvalidInput) {
		t.Fatalf("mint on a default-off service: %v, want ErrInvalidInput", err)
	}
	minted := mintAdmission(ctx, t, on, session, apitoken.FleetRead)
	// The default-off service refuses the credential on every admission path.
	if _, err := off.AdmitRead(ctx, minted.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("AdmitRead on a default-off service: %v", err)
	}
	if _, err := off.AdmitAgent(ctx, minted.Secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("AdmitAgent with a read token: %v", err)
	}
	for _, scope := range apitoken.ReadScopes() {
		if _, err := on.Authorize(ctx, minted.Secret, scope); !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("Authorize(%s) is a generic bearer entry point: %v", scope, err)
		}
	}
	actor, err := on.AdmitRead(ctx, minted.Secret, apitoken.FleetRead, "GET /api/v1/devices")
	if err != nil || actor.Scope != apitoken.FleetRead || actor.UseID == uuid.Nil || actor.MintedByUserID != session.UserID {
		t.Fatalf("admitted read = %+v, %v", actor, err)
	}
}

func TestReadScopedAdmissionIsExactScopeOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	service := newAdmissionService(t, pool, 100).EnableReadScopes()
	fleet := mintAdmission(ctx, t, service, session, apitoken.FleetRead)
	if _, err := service.AdmitRead(ctx, fleet.Secret, apitoken.PolicyRead, "GET /api/v1/devices/x/effective-policy"); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("fleet token on a policy route: %v", err)
	}
	if _, err := service.AdmitRead(ctx, fleet.Secret, apitoken.FleetConfigExport, "POST /api/v1/fleet-config/export"); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("a non-read scope through AdmitRead: %v", err)
	}
	if _, err := service.AdmitRead(ctx, fleet.Secret, apitoken.FleetRead, ""); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("AdmitRead without a named operation: %v", err)
	}
	// A legacy scope token has no read scope.
	export := mintAdmission(ctx, t, service, session, apitoken.FleetConfigExport)
	if _, err := service.AdmitRead(ctx, export.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("fleet-config token on a read route: %v", err)
	}
	// An Owner agent credential keeps working on a read route, as an agent.
	agent := mintAdmission(ctx, t, service, session, apitoken.AgentOperations)
	if actor, err := service.AdmitRead(ctx, agent.Secret, apitoken.FleetRead, "GET /api/v1/devices"); err != nil || actor.Scope != apitoken.AgentOperations {
		t.Fatalf("agent credential on a read route = %+v, %v", actor, err)
	}
	// Mixed, duplicate, unknown and empty sets are refused and leave no token.
	var before int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, scopes := range [][]apitoken.Scope{
		{}, {apitoken.FleetRead, apitoken.FleetRead}, {apitoken.FleetRead, apitoken.FleetConfigExport}, {apitoken.FleetRead, apitoken.AgentOperations}, {"catalogue-requests:read"},
	} {
		if _, err := service.Mint(ctx, session, apitoken.MintInput{Name: "bad", Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, apitoken.ErrInvalidInput) {
			t.Fatalf("mint %v: %v, want ErrInvalidInput", scopes, err)
		}
	}
	var after int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens`).Scan(&after); err != nil || after != before {
		t.Fatalf("refused mints left rows: %d -> %d (%v)", before, after, err)
	}
	// All three read scopes can be held together.
	if _, err := service.Mint(ctx, session, apitoken.MintInput{Name: "all", Scopes: apitoken.ReadScopes(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("mint all read scopes: %v", err)
	}
}

// The minter's mapped capability is rechecked on every use, with the token row
// still live. All current presets hold the three mapped reads, so the loss is
// simulated at the resolver seam; this proves the use-time recheck, not the
// custom-role resolver, which TestTokenOfACustomRoleMinterFollowsTheRolesCurrentGrants
// covers with a real custom-role minter.
func TestReadScopedTokenCapabilityLossIsRefusedOnNextUse(t *testing.T) {
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	service := newAdmissionService(t, pool, 100).EnableReadScopes()
	fleet := mintAdmission(ctx, t, service, session, apitoken.FleetRead)
	policyToken := mintAdmission(ctx, t, service, session, apitoken.PolicyRead)
	if _, err := service.AdmitRead(ctx, fleet.Secret, apitoken.FleetRead, "GET /api/v1/devices"); err != nil {
		t.Fatal(err)
	}
	var usesBefore int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='use'`).Scan(&usesBefore); err != nil {
		t.Fatal(err)
	}
	apitoken.SetMinterResolverForTest(t, func(ctx context.Context, tx pgx.Tx, user uuid.UUID, mode auth.LockMode) (auth.Principal, error) {
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, user, mode)
		if len(principal.Assignments) > 0 {
			principal.Assignments[0].Capabilities = authz.SingleCapability(authz.PolicyRead) // fleet.read is gone; policy.read remains.
		}
		return principal, err
	})
	var revokedBefore int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE revoked_at IS NOT NULL`).Scan(&revokedBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AdmitRead(ctx, fleet.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("token whose minter lost fleet.read: %v, want ErrForbidden", err)
	}
	var live int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NULL`, fleet.Token.ID).Scan(&live); err != nil || live != 1 || revokedBefore != 0 {
		t.Fatalf("the token row must stay live: live=%d revoked=%d (%v)", live, revokedBefore, err)
	}
	var usesAfter int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='use'`).Scan(&usesAfter); err != nil || usesAfter != usesBefore {
		t.Fatalf("the refused use wrote %d use events (%v)", usesAfter-usesBefore, err)
	}
	// The other token, whose mapped capability remains, is still admitted.
	if _, err := service.AdmitRead(ctx, policyToken.Secret, apitoken.PolicyRead, "GET /api/v1/devices/x/effective-policy"); err != nil {
		t.Fatalf("token whose minter kept policy.read: %v", err)
	}
	// And a revoked token is 401, not 403.
	if err := service.Revoke(ctx, session, policyToken.Token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AdmitRead(ctx, policyToken.Secret, apitoken.PolicyRead, "GET /api/v1/devices/x/effective-policy"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("revoked token: %v, want ErrUnauthorized", err)
	}
}

// RequireReadGrant is the domain read's own recheck. It must hold without the
// admission path: each case admits a read, then changes authority, then asks the
// read snapshot to confirm the same admitted use.
func TestRequireReadGrantRechecksBetweenAdmissionAndRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	admin := harness.AdminPool()
	service := newAdmissionService(t, pool, 1000).EnableReadScopes()
	check := func(grantSession auth.Session, capability authz.Capability) error {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return auth.RequireReadGrant(ctx, tx, grantSession, capability)
	}
	admit := func(role string) (session auth.Session, minted apitoken.Minted, read auth.Session) {
		t.Helper()
		session = seedAdmissionOwner(ctx, t, pool)
		minted = mintAdmission(ctx, t, service, session, apitoken.FleetRead)
		if role != "" {
			if _, err := admin.Exec(ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, session.UserID, role); err != nil {
				t.Fatal(err)
			}
		}
		actor, err := service.AdmitRead(ctx, minted.Secret, apitoken.FleetRead, "GET /api/v1/devices")
		if err != nil {
			t.Fatal(err)
		}
		token := uuid.MustParse(actor.TokenID)
		read = auth.Session{UserID: actor.MintedByUserID, ReadGrant: &auth.ReadGrant{TokenID: token, UseID: actor.UseID, Scope: string(actor.Scope), Capability: authz.FleetRead}}
		return session, minted, read
	}

	_, _, read := admit("")
	if err := check(read, authz.FleetRead); err != nil {
		t.Fatalf("admitted use refused before any change: %v", err)
	}
	// The grant is bound to its capability, its use event and its scope row.
	if err := check(read, authz.PolicyRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("a different capability: %v", err)
	}
	other := read
	grant := *read.ReadGrant
	grant.UseID = uuid.New()
	other.ReadGrant = &grant
	if err := check(other, authz.FleetRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("an unknown use event: %v", err)
	}
	grant = *read.ReadGrant
	grant.Scope = string(apitoken.PolicyRead)
	grant.Capability = authz.PolicyRead
	other.ReadGrant = &grant
	if err := check(other, authz.PolicyRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("a scope the token does not hold: %v", err)
	}
	if err := check(auth.Session{UserID: read.UserID, ID: uuid.NewString(), Scope: authz.GeneralSession, ReadGrant: read.ReadGrant}, authz.FleetRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("a read grant on a browser-shaped session: %v", err)
	}

	// Revoked between admission and the read.
	session, minted, read := admit("")
	if err := service.Revoke(ctx, session, minted.Token.ID); err != nil {
		t.Fatal(err)
	}
	if err := check(read, authz.FleetRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("revoked token: %v", err)
	}
	// Minter disabled between admission and the read.
	session, _, read = admit("")
	if _, err := admin.Exec(ctx, `UPDATE users SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, session.UserID); err != nil {
		t.Fatal(err)
	}
	if err := check(read, authz.FleetRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("disabled minter: %v", err)
	}
	// Token expired between admission and the read.
	_, minted, read = admit("")
	if _, err := admin.Exec(ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 hours', expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, minted.Token.ID); err != nil {
		t.Fatal(err)
	}
	if err := check(read, authz.FleetRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("expired token: %v", err)
	}
	// The domain binds the stored scope to its own capability, even when both
	// the session and caller agree on a different capability the minter holds.
	session, _, read = admit("")
	capGrant := *read.ReadGrant
	capGrant.Capability = authz.AccessMutate
	other = read
	other.ReadGrant = &capGrant
	if err := check(other, authz.AccessMutate); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Errorf("capability not mapped to the persisted scope: %v, want ErrSessionUnavailable", err)
	}

	// Assign a synthetic role that keeps fleet.read but not access.mutate.
	// Every preset has fleet.read, so use the custom role to remove that read
	// capability without changing the token or its recorded use.
	roleID := uuid.New()
	if _, err := admin.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, 'Fleet Readers', 1, $2, clock_timestamp(), $2, clock_timestamp())`, roleID, session.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, roleID, authz.FleetRead); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE access_assignments SET role='custom', custom_role_id=$2 WHERE user_id=$1`, session.UserID, roleID); err != nil {
		t.Fatal(err)
	}
	if err := check(read, authz.FleetRead); err != nil {
		t.Fatalf("mapped read still held after losing mint capability: %v", err)
	}
	if _, err := admin.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability=$2`, roleID, authz.FleetRead); err != nil {
		t.Fatal(err)
	}
	if err := check(read, authz.FleetRead); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("mapped read capability dropped after admission: %v", err)
	}
}
