package access

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// An Owner can manage a user who holds no console role (a SCIM user with no
// mapped group): give it a role, then disable it, and the lifecycle step reads
// the empty role instead of failing on NULL. The lifecycle test schema is
// narrow, so the one column change the full schema makes is applied here.
func TestLifecycleManagesAUserWithNoRole(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	if _, err := harness.AdminPool().Exec(ctx, `ALTER TABLE users ALTER COLUMN role DROP NOT NULL`); err != nil {
		t.Fatal(err)
	}
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	roleOf := func(id string) *string {
		t.Helper()
		var role *string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT role FROM users WHERE id=$1`, id).Scan(&role); err != nil {
			t.Fatal(err)
		}
		return role
	}

	given := seedLifecycleSession(ctx, t, harness, authz.Operator)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET role=NULL WHERE id=$1`, given.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.Mutate(ctx, owner, given.UserID, ChangeRole, authz.Auditor); err != nil {
		t.Fatalf("give a role-less user a role: %v", err)
	}
	if role := roleOf(given.UserID); role == nil || *role != "auditor" {
		t.Fatalf("role after the change = %v, want auditor", role)
	}

	disabled := seedLifecycleSession(ctx, t, harness, authz.Operator)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET role=NULL WHERE id=$1`, disabled.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.Mutate(ctx, owner, disabled.UserID, Disable, ""); err != nil {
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
