package accessread

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A user with no console role (a SCIM user with no mapped group) is listed with
// a null role, and the cursor neither drops nor repeats it.
func TestAccessReadListsUsersWithNoRoleAndPagesPastThem(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	owner := seedAccessReadSession(ctx, t, harness, "owner", time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC))
	service := NewService(harness.ApplicationPool(), 2)
	want := map[string]*authz.Role{}
	for i, role := range []string{"admin", "", "operator", "", "auditor"} {
		id := uuid.NewString()
		created := time.Date(2026, time.January, 1+i, 0, 0, 0, 0, time.UTC)
		if role == "" {
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users (id, state, created_at) VALUES ($1, 'active', $2)`, id, created); err != nil {
				t.Fatal(err)
			}
			want[id] = nil
			continue
		}
		seeded := authz.Role(role)
		if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,created_at) VALUES($1,$3) RETURNING id) INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, id, role, created); err != nil {
			t.Fatal(err)
		}
		want[id] = &seeded
	}
	for _, query := range []UserQuery{{Sort: "createdAt", Direction: "asc"}, {Sort: "createdAt", Direction: "desc"}} {
		seen := map[string]User{}
		cursor := ""
		for pages := 0; pages < 10; pages++ {
			query.Cursor = cursor
			page, err := service.ListUsersForConsole(ctx, owner, query)
			if err != nil {
				t.Fatalf("%+v: %v", query, err)
			}
			for _, item := range page.Items {
				if _, again := seen[item.ID]; again {
					t.Fatalf("%+v: user %s repeated across pages", query, item.ID)
				}
				seen[item.ID] = item
			}
			if page.NextCursor == nil {
				break
			}
			cursor = *page.NextCursor
		}
		for id, role := range want {
			item, ok := seen[id]
			if !ok {
				t.Fatalf("%+v: user %s (role %v) missing from the traversal", query, id, role)
			}
			if role == nil && (item.Assignments == nil || len(item.Assignments) != 0 || len(item.Version) != 64) {
				t.Fatalf("roleless assignments for %s: %+v", id, item)
			}
			if (item.Role == nil) != (role == nil) || (role != nil && *item.Role != *role) {
				t.Fatalf("%+v: user %s role = %v, want %v", query, id, item.Role, role)
			}
		}
	}
	// A role filter never matches a user with no role.
	filtered, err := service.ListUsersForConsole(ctx, owner, UserQuery{Role: "auditor"})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range filtered.Items {
		if item.Role == nil || *item.Role != authz.Auditor {
			t.Fatalf("auditor filter returned %+v", item)
		}
	}
}
