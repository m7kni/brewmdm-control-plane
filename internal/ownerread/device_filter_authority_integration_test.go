package ownerread

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedOwnerReadCustomRole is a live session of a user whose custom role holds
// exactly the given capabilities.
func seedOwnerReadCustomRole(ctx context.Context, t *testing.T, harness *testdb.Harness, owner auth.Session, capabilities ...authz.Capability) auth.Session {
	t.Helper()
	session := seedOwnerReadSession(ctx, t, harness, "operator", "general", "active", false)
	role := uuid.New()
	tx, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1::uuid, $1::text, 1, $2, clock_timestamp(), $2, clock_timestamp())`, role, owner.UserID)
	for _, capability := range capabilities {
		exec(`INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, role, capability)
	}
	exec(`UPDATE access_assignments SET role='custom', custom_role_id=$2 WHERE user_id=$1`, session.UserID, role)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return session
}

// A device list filter answers, device by device, whatever it tests. The
// release mismatch is the dashboard tile endpoint.update.read gates, and which
// device an advisory affects is what vulnerabilities.read gates, so a holder of
// fleet.read alone may not ask either through the list.
func TestDeviceListFiltersNeedTheirOwnReadAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Filter Mac", "lab", time.Now().UTC())

	release := map[string]string{"agentReleaseMismatch": "true"}
	vulnerable := map[string]string{"vulnerabilityKind": "formula", "vulnerabilityIdentity": "homebrew/core/zsh"}
	advisory := map[string]string{"vulnerabilityKind": "formula", "vulnerabilityIdentity": "homebrew/core/zsh", "vulnerabilityAdvisoryId": "OSV-TEST"}
	combined := map[string]string{"agentReleaseMismatch": "true", "vulnerabilityKind": "formula", "vulnerabilityIdentity": "homebrew/core/zsh"}
	// Per-device compliance, liveness and licences are fleet.read answers.
	fleet := map[string]string{"policyDeviation": "true", "liveness": "stale", "licenseUnknown": "true"}

	filters := map[string]map[string]string{"release mismatch": release, "vulnerable package": vulnerable, "advisory": advisory, "both": combined, "fleet": fleet}
	for _, actor := range []struct {
		name    string
		session auth.Session
		allowed map[string]bool
	}{
		{"owner", owner, map[string]bool{"release mismatch": true, "vulnerable package": true, "advisory": true, "both": true, "fleet": true}},
		{"admin", seedOwnerReadSession(ctx, t, harness, "admin", "general", "active", false), map[string]bool{"release mismatch": true, "vulnerable package": true, "advisory": true, "both": true, "fleet": true}},
		{"auditor", seedOwnerReadSession(ctx, t, harness, "auditor", "general", "active", false), map[string]bool{"release mismatch": true, "vulnerable package": true, "advisory": true, "both": true, "fleet": true}},
		{"operator", seedOwnerReadSession(ctx, t, harness, "operator", "general", "active", false), map[string]bool{"vulnerable package": true, "advisory": true, "fleet": true}},
		{"fleet.read", seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead), map[string]bool{"fleet": true}},
		{"fleet.read and vulnerabilities.read", seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead, authz.VulnerabilitiesRead), map[string]bool{"vulnerable package": true, "advisory": true, "fleet": true}},
		{"fleet.read and endpoint.update.read", seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead, authz.EndpointUpdateRead), map[string]bool{"release mismatch": true, "fleet": true}},
	} {
		// The unfiltered list stays readable, so a refusal below is the filter's.
		if page, err := service.ListDevicesQuery(ctx, actor.session, ListQuery{}); err != nil || len(page.Items) != 1 {
			t.Fatalf("%s: unfiltered list = %d items, %v", actor.name, len(page.Items), err)
		}
		for name, filter := range filters {
			_, err := service.ListDevicesQuery(ctx, actor.session, ListQuery{Filters: filter})
			if actor.allowed[name] && err != nil || !actor.allowed[name] && !errors.Is(err, ErrForbidden) {
				t.Errorf("%s: %s filter = %v, want allowed %t", actor.name, name, err, actor.allowed[name])
			}
		}
	}
}
