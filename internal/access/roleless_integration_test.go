package access

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// An Owner can grant a local person their first role or disable them without granting one.
func TestLifecycleManagesAUserWithNoRole(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	roleOf := func(id string) *string {
		t.Helper()
		var role *string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1)`, id).Scan(&role); err != nil {
			t.Fatal(err)
		}
		return role
	}

	given := seedLifecycleSession(ctx, t, harness, authz.Operator)
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM access_assignments WHERE user_id=$1`, given.UserID); err != nil {
		t.Fatal(err)
	}
	if err := assignChoice(ctx, t, service, owner, given.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("give a role-less user a role: %v", err)
	}
	if role := roleOf(given.UserID); role == nil || *role != "auditor" {
		t.Fatalf("role after the change = %v, want auditor", role)
	}

	disabled := seedLifecycleSession(ctx, t, harness, authz.Operator)
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM access_assignments WHERE user_id=$1`, disabled.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.ChangeLifecycle(ctx, owner, disabled.UserID, Disable); err != nil {
		t.Fatalf("disable a role-less user: %v", err)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM users WHERE id=$1`, disabled.UserID).Scan(&state); err != nil || state != "disabled" {
		t.Fatalf("state = %q, err = %v, want disabled", state, err)
	}
	if role := roleOf(disabled.UserID); role != nil {
		t.Fatalf("disable gave the user a role: %v", *role)
	}
}
