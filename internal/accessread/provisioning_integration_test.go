package accessread

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A custom-role user is listed, with its role provenance, instead of failing
// the whole Access list; a removed user shows its tombstone (#1667).
func TestAccessReadListsCustomRoleUsersAndExposesProvenance(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	owner := seedAccessReadSession(ctx, t, harness, "owner", time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC))
	roleID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1,'Fleet reader',1,$2,clock_timestamp(),$2,clock_timestamp())`, roleID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	type seeded struct{ role, source, custom string }
	want := map[string]seeded{}
	insert := func(day int, role, source, custom string) string {
		id := uuid.NewString()
		created := time.Date(2026, time.January, day, 0, 0, 0, 0, time.UTC)
		if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,created_at) VALUES($1,$5) RETURNING id) INSERT INTO access_assignments(user_id,role,custom_role_id,role_source,limited) SELECT id,$2,NULLIF($3,'')::uuid,NULLIF($4,''),false FROM person`, id, role, custom, source, created); err != nil {
			t.Fatal(err)
		}
		want[id] = seeded{role, source, custom}
		return id
	}
	insert(1, "operator", "", "") // a role that predates provenance stays NULL
	insert(2, "custom", "local", roleID)
	insert(3, "auditor", "jit", "")
	insert(4, "auditor", "scim", "")
	insert(5, "owner", "emergency", "")
	removed := insert(6, "operator", "local", "")
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM access_assignments WHERE user_id=$1`, removed); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled', disabled_at=clock_timestamp(), removed_at=clock_timestamp() WHERE id=$1`, removed); err != nil {
		t.Fatal(err)
	}

	service := NewService(harness.ApplicationPool(), 3)
	lists := map[string]func(cursor string) (UserPage, error){
		"ListUsers": func(cursor string) (UserPage, error) { return service.ListUsers(ctx, owner, cursor) },
		"ListUsersForConsole": func(cursor string) (UserPage, error) {
			return service.ListUsersForConsole(ctx, owner, UserQuery{Cursor: cursor, Sort: "createdAt", Direction: "asc"})
		},
	}
	for name, list := range lists {
		seen := map[string]User{}
		cursor := ""
		for pages := 0; pages < 10; pages++ {
			page, err := list(cursor)
			if err != nil {
				t.Fatalf("%s: a custom-role user must not fail the list: %v", name, err)
			}
			for _, item := range page.Items {
				seen[item.ID] = item
			}
			if page.NextCursor == nil {
				break
			}
			cursor = *page.NextCursor
		}
		for id, expected := range want {
			item, ok := seen[id]
			if !ok {
				t.Fatalf("%s: user %s missing", name, id)
			}
			if len(item.Version) != 64 || item.Assignments == nil {
				t.Fatalf("%s: incomplete versioned projection: %+v", name, item)
			}
			if id == removed {
				if item.RemovedAt == nil || item.State != "disabled" || item.Lifecycle.Reinstate.Allowed || len(item.Assignments) != 0 || item.Role != nil || item.RoleSource != nil {
					t.Fatalf("%s: removed user = %+v, want only a terminal tombstone", name, item)
				}
				continue
			}
			if len(item.Assignments) != 1 {
				t.Fatalf("%s: assignments for %s: %+v", name, id, item.Assignments)
			}
			assignment := item.Assignments[0]
			if assignment.ID == "" || assignment.ID == id || (assignment.Source == nil) != (expected.source == "") || assignment.Source != nil && *assignment.Source != expected.source || assignment.CustomRoleID != expected.custom || expected.custom != "" && assignment.Role != "" || expected.custom == "" && string(assignment.Role) != expected.role {
				t.Fatalf("%s: unexpected assignment: %+v", name, assignment)
			}
			if item.Role == nil || string(*item.Role) != expected.role {
				t.Fatalf("%s: user %s role = %v, want %s", name, id, item.Role, expected.role)
			}
			if (item.RoleSource == nil) != (expected.source == "") || (item.RoleSource != nil && *item.RoleSource != expected.source) {
				t.Fatalf("%s: user %s role source = %v, want %q", name, id, item.RoleSource, expected.source)
			}
			if (item.CustomRoleID == nil) != (expected.custom == "") || (item.CustomRoleID != nil && *item.CustomRoleID != expected.custom) {
				t.Fatalf("%s: user %s custom role = %v, want %q", name, id, item.CustomRoleID, expected.custom)
			}
			if expected.custom != "" && (item.CustomRoleName == nil || *item.CustomRoleName != "Fleet reader") {
				t.Fatalf("%s: custom role name = %v", name, item.CustomRoleName)
			}
			if item.RemovedAt != nil {
				t.Fatalf("%s: user %s has a tombstone", name, id)
			}
		}
	}
}

func TestPeopleListPagesAndFiltersPeopleNotAssignments(t *testing.T) {
	t.Parallel()
	h := startAccessReadSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	at := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	admin := seedAccessReadSession(ctx, t, h, "admin", at)
	person := seedAccessReadUser(ctx, t, h, "operator", "active", at.Add(time.Hour), nil)
	if _, err := pool.Exec(ctx, `INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES ($1,'auditor','local',false),($1,'admin','local',false),($2,'operator','local',true)`, person, admin.UserID); err != nil {
		t.Fatal(err)
	}
	svc := NewService(pool, 2)
	check := func(page UserPage, err error) {
		t.Helper()
		if err != nil || len(page.Items) != 2 || page.NextCursor != nil || page.Items[0].ID != person || page.Items[1].ID != admin.UserID {
			t.Fatalf("people page: %+v %v", page, err)
		}
		item := page.Items[0]
		if len(item.Assignments) != 3 || item.Role != nil || item.RoleSource != nil || !item.Lifecycle.Disable.Allowed || !item.Lifecycle.Remove.Allowed || !slices.Equal(item.Lifecycle.ChangeRoleOptions, []authz.Role{authz.Admin, authz.Operator, authz.Auditor}) || !item.DeviceGroupScopeEditable {
			t.Fatalf("wrong options for another multi-role Admin: %+v", item)
		}
	}
	check(svc.ListUsers(ctx, admin, ""))
	check(svc.ListUsersForConsole(ctx, admin, UserQuery{}))
	check(svc.ListUsersForConsole(ctx, admin, UserQuery{Role: "operator"}))
	for _, query := range []UserQuery{{Role: "auditor"}, {Search: "auditor"}} {
		page, err := svc.ListUsersForConsole(ctx, admin, query)
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != person || len(page.Items[0].Assignments) != 3 {
			t.Fatalf("filter %+v: %+v %v", query, page, err)
		}
	}
}

// Access marks a user the directory provisions in the active namespace, so the
// console can advise that the directory may reinstate it (#1667).
func TestAccessReadMarksDirectoryManagedUsers(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	owner := seedAccessReadSession(ctx, t, harness, "owner", time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC))
	// The Owner signed in through the active namespace; an earlier one is retired.
	var current uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM oidc_connections WHERE state='active'`).Scan(&current); err != nil {
		t.Fatal(err)
	}
	retired := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_connections (
 id, issuer, client_id, client_secret_reference, client_secret_version_locator, token_endpoint_auth_method, redirect_uri,
 discovery_document_uri, discovery_document_digest, authorization_endpoint, token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest, state, disabled_at)
VALUES ($1, 'https://idp.example.test', 'retired', 'secret://oidc/console', 'version/1', 'client_secret_basic', 'https://control.example.test/cb',
 'https://idp.example.test/.well-known/openid-configuration', $2, 'https://idp.example.test/a', 'https://idp.example.test/t', 'https://idp.example.test/k', false, 1, $2, 'disabled', clock_timestamp())`, retired, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	day := 1
	seed := func(state string, namespace uuid.UUID, managed, directoryActive bool) string {
		t.Helper()
		day++
		var disabledAt *time.Time
		if state == "disabled" {
			at := time.Date(2026, time.February, day, 0, 0, 0, 0, time.UTC)
			disabledAt = &at
		}
		user := seedAccessReadUser(ctx, t, harness, "operator", state, time.Date(2026, time.January, day, 0, 0, 0, 0, time.UTC), disabledAt)
		subject := "subject-" + user
		var identity uuid.UUID
		if err := pool.QueryRow(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id) SELECT id, issuer, $2::text, $3::uuid FROM oidc_connections WHERE id=$1 RETURNING id`, namespace, subject, user).Scan(&identity); err != nil {
			t.Fatal(err)
		}
		if managed {
			if _, err := pool.Exec(ctx, `INSERT INTO scim_identities (id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at,deactivated_at) SELECT gen_random_uuid(),$1::uuid,$2::text,$2::text,$3::uuid,$4::uuid,issuer,$2::text,$5::boolean,clock_timestamp(),clock_timestamp(),CASE WHEN $5::boolean THEN NULL ELSE clock_timestamp() END FROM oidc_connections WHERE id=$1`, namespace, subject, user, identity, directoryActive); err != nil {
				t.Fatal(err)
			}
		}
		return user
	}
	active := seed("active", current, true, true)
	want := map[string]bool{
		active:                                 true,
		seed("disabled", current, true, true):  true,
		seed("disabled", current, true, false): true,
		seed("active", current, false, false):  false,
		seed("active", retired, true, true):    false,
	}
	page, err := NewService(pool, 20).ListUsers(ctx, owner, "")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, item := range page.Items {
		managed, seeded := want[item.ID]
		if !seeded {
			continue
		}
		seen++
		if item.DirectoryManaged != managed {
			t.Errorf("user %s in state %s: directoryManaged = %t, want %t", item.ID, item.State, item.DirectoryManaged, managed)
		}
	}
	if seen != len(want) {
		t.Fatalf("listed %d of %d seeded users", seen, len(want))
	}

	t.Run("picker", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `INSERT INTO access_assignments(user_id,role,limited) VALUES($1,'auditor',false)`, active); err != nil {
			t.Fatal(err)
		}
		const username = "directory.person@fixture.example.test"
		if _, err := pool.Exec(ctx, `UPDATE scim_identities SET user_name=$1 WHERE active`, username); err != nil {
			t.Fatal(err)
		}
		var query UserQuery
		if err := json.Unmarshal([]byte(`{"DirectoryOnly":true,"Search":"DIRECTORY.PERSON","State":"active"}`), &query); err != nil {
			t.Fatal(err)
		}
		found, err := NewService(pool, 1).ListUsersForConsole(ctx, owner, query)
		if err != nil || len(found.Items) != 1 || found.Items[0].ID != active || len(found.Items[0].Assignments) != 2 || found.NextCursor != nil {
			t.Fatalf("directory lookup did not return only the active provisioned person: %v", err)
		}
		encoded, err := json.Marshal(found.Items[0])
		var person map[string]any
		if err != nil || json.Unmarshal(encoded, &person) != nil || person["directoryUsername"] != username {
			t.Fatal("directory result did not identify the picked account by username")
		}
	})
}
