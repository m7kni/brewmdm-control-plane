package accessread

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store/authdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAccessReadUsesCurrentRoleAndReturnsClosedLifecycleProjections(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()

	owner := seedAccessReadSession(ctx, t, harness, "owner", time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC))
	admin := seedAccessReadSession(ctx, t, harness, "admin", time.Date(2025, time.January, 2, 0, 0, 0, 0, time.UTC))
	auditor := seedAccessReadSession(ctx, t, harness, "auditor", time.Date(2025, time.January, 3, 0, 0, 0, 0, time.UTC))
	operator := seedAccessReadSession(ctx, t, harness, "operator", time.Date(2025, time.January, 4, 0, 0, 0, 0, time.UTC))
	service := NewService(harness.ApplicationPool(), 2)

	oldest := seedAccessReadUser(ctx, t, harness, "operator", "active", time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC), nil)
	tieA := seedAccessReadUser(ctx, t, harness, "admin", "disabled", time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC), pointerTime(time.Date(2026, time.January, 3, 0, 0, 0, 0, time.UTC)))
	tieB := seedAccessReadUser(ctx, t, harness, "auditor", "active", time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC), nil)
	newest := seedAccessReadUser(ctx, t, harness, "owner", "active", time.Date(2026, time.January, 3, 0, 0, 0, 0, time.UTC), nil)

	firstUsers, err := service.ListUsers(ctx, owner, "")
	if err != nil {
		t.Fatalf("ListUsers first page: %v", err)
	}
	if len(firstUsers.Items) != 2 || firstUsers.NextCursor == nil || firstUsers.Items[0].ID != newest {
		t.Fatalf("first users page = %#v", firstUsers)
	}
	secondUsers, err := service.ListUsers(ctx, owner, *firstUsers.NextCursor)
	if err != nil {
		t.Fatalf("ListUsers second page: %v", err)
	}
	if len(secondUsers.Items) != 2 || secondUsers.Items[1].ID != oldest {
		t.Fatalf("second users page = %#v", secondUsers)
	}
	seenUsers := map[string]User{}
	for _, user := range append(firstUsers.Items, secondUsers.Items...) {
		seenUsers[user.ID] = user
	}
	for _, id := range []string{oldest, tieA, tieB, newest} {
		if _, ok := seenUsers[id]; !ok {
			t.Fatalf("user %s missing from cursor traversal", id)
		}
	}
	if disabled := seenUsers[tieA]; disabled.Lifecycle.Reinstate.Allowed || len(disabled.Lifecycle.Reinstate.Reasons) != 1 || disabled.Lifecycle.Reinstate.Reasons[0] != "no-retained-authority" || disabled.Lifecycle.Disable.Allowed || disabled.Lifecycle.Remove.Allowed {
		t.Fatalf("disabled account policy = %#v", disabled)
	}
	if disabled := seenUsers[tieA]; disabled.Role == nil || *disabled.Role != authz.Admin || disabled.State != "disabled" || disabled.DisabledAt == nil {
		t.Fatalf("user lifecycle projection = %#v", disabled)
	}

	operatorUsers, err := service.ListUsersForConsole(ctx, owner, UserQuery{Role: "operator", Sort: "createdAt", Direction: "asc"})
	if err != nil || len(operatorUsers.Items) == 0 || operatorUsers.Items[0].Role == nil || *operatorUsers.Items[0].Role != authz.Operator {
		t.Fatalf("operator console users = %#v, %v", operatorUsers, err)
	}
	adminOwners, err := service.ListUsersForConsole(ctx, admin, UserQuery{Role: "owner"})
	if err != nil || len(adminOwners.Items) != 2 {
		t.Fatalf("admin Owner rows=%#v err=%v", adminOwners, err)
	}
	for _, row := range adminOwners.Items {
		if row.Lifecycle.Disable.Allowed || row.Lifecycle.Remove.Allowed || len(row.Lifecycle.ChangeRoleOptions) != 0 || row.Lifecycle.Disable.Reasons[0] != "protected-role" {
			t.Fatalf("Admin structural policy=%#v", row)
		}
	}
	selfPage, err := service.ListUsersForConsole(ctx, owner, UserQuery{Search: owner.UserID})
	if err != nil || len(selfPage.Items) != 1 || selfPage.Items[0].Lifecycle.Disable.Reasons[0] != "self" || len(selfPage.Items[0].Lifecycle.ChangeRoleOptions) != 0 {
		t.Fatalf("self policy=%#v err=%v", selfPage, err)
	}

	for _, session := range []auth.Session{admin, auditor} {
		if _, err := service.ListUsers(ctx, session, ""); err != nil {
			t.Fatalf("ListUsers role=%q: %v", session.UserID, err)
		}
	}
	for _, read := range []func() error{
		func() error { _, err := service.ListUsers(ctx, operator, ""); return err },
		func() error { _, err := service.ListUsersForConsole(ctx, operator, UserQuery{}); return err },
	} {
		if err := read(); !errors.Is(err, ErrForbidden) {
			t.Fatalf("operator access read error = %v, want forbidden", err)
		}
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`, owner.UserID); err != nil {
		t.Fatalf("change current database role: %v", err)
	}
	if _, err := service.ListUsers(ctx, owner, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ListUsers after database role change = %v, want forbidden", err)
	}
}

func TestAccessReadAssignmentVersionControlsReplacement(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAccessReadSchema(t)
	owner := seedAccessReadSession(ctx, t, h, "owner", time.Now().UTC())
	auditor := seedAccessReadSession(ctx, t, h, "auditor", time.Now().UTC())
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET limited=true WHERE user_id=$1`, auditor.UserID); err != nil {
		t.Fatal(err)
	}
	reader := NewService(pool, 10)
	if _, err := reader.ListUsers(ctx, auditor, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("limited auditor read the global directory: %v", err)
	}
	read := func() User {
		t.Helper()
		page, err := reader.ListUsersForConsole(ctx, owner, UserQuery{Search: auditor.UserID})
		if err != nil || len(page.Items) != 1 || len(page.Items[0].Assignments) != 1 {
			t.Fatalf("read assignment: %+v %v", page, err)
		}
		return page.Items[0]
	}
	before := read()
	writer := access.NewService(pool, audit.NewPostgresAppender())
	request := access.AssignmentSet{ExpectedVersion: before.Version, Assignments: []access.RoleChoice{{Role: authz.Auditor, Scope: access.Scope{Kind: "fleet"}}}}
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET role_source='local' WHERE user_id=$1`, auditor.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.SetAssignments(ctx, owner, auditor.UserID, request); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("stale source: %v", err)
	}
	request.ExpectedVersion = read().Version
	saved, err := writer.SetAssignments(ctx, owner, auditor.UserID, request)
	if err != nil {
		t.Fatal(err)
	}
	after := read()
	if saved.Version != after.Version || saved.Version == request.ExpectedVersion || after.Assignments[0].ID != before.Assignments[0].ID || after.Assignments[0].Scope.Kind != "fleet" || after.DeviceGroupScope != nil {
		t.Fatalf("replacement readback: %+v vs %+v", saved, after)
	}
	if _, err := reader.ListUsers(ctx, auditor, ""); err != nil {
		t.Fatalf("fleet auditor: %v", err)
	}
}

func TestAccessReadAuthorizationAndProjectionShareOneSnapshot(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	owner := seedAccessReadSession(ctx, t, harness, "owner", time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC))
	service := NewService(harness.ApplicationPool(), 2)

	err := service.withAuthorized(ctx, owner, func(tx pgx.Tx, _ uuid.UUID) error {
		writer, beginErr := harness.AdminPool().Begin(ctx)
		if beginErr != nil {
			return beginErr
		}
		defer func() { _ = writer.Rollback(ctx) }()
		updated, updateErr := writer.Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, owner.ID)
		if updateErr != nil {
			return updateErr
		}
		if updated.RowsAffected() != 1 {
			return errors.New("concurrent writer did not revoke the authorized session")
		}
		committedUserID := uuid.NewString()
		if _, insertErr := writer.Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id) INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, committedUserID); insertErr != nil {
			return insertErr
		}
		if commitErr := writer.Commit(ctx); commitErr != nil {
			return commitErr
		}
		rows, queryErr := authdb.New(tx).ListAccessUsers(ctx, service.queryLimit())
		if queryErr != nil {
			return queryErr
		}
		for _, row := range rows {
			if uuid.UUID(row.ID.Bytes).String() == committedUserID {
				return errors.New("access projection observed data committed after session revocation")
			}
		}
		if len(rows) != 1 || uuid.UUID(rows[0].ID.Bytes).String() != owner.UserID {
			return errors.New("access projection did not retain the authorized snapshot")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAccessReadRejectsNoncanonicalCursorsAndRecoverySessions(t *testing.T) {
	t.Parallel()
	for _, cursor := range []string{"%", base64URL(`{"createdAt":"2026-01-01T00:00:00+00:00","id":"00000000-0000-4000-8000-000000000001"}`), base64URL(`{"createdAt":"2026-01-01T00:00:00Z","id":"not-a-uuid"}`)} {
		if _, err := parseUserCursor(cursor); err == nil {
			t.Fatalf("parseUserCursor(%q) accepted noncanonical cursor", cursor)
		}
	}

	harness := startAccessReadSchema(t)
	ctx := context.Background()
	session := seedAccessReadSession(ctx, t, harness, "owner", time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC))
	session.Scope = authz.SessionScope("recovery")
	if _, err := NewService(harness.ApplicationPool(), 2).ListUsers(ctx, session, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ListUsers recovery session = %v, want forbidden", err)
	}
}

func startAccessReadSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	// Enrichment now depends on OIDC availability and the auth-owned summary.
	// Use the real catalog rather than maintaining a stale partial schema.
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("build access-read schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedAccessReadSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string, createdAt time.Time) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,created_at) VALUES($1,$3) RETURNING id) INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role, createdAt); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	identityID := uuid.NewString()
	testdb.SeedStartupBoundIdentity(ctx, t, harness.ApplicationPool(), identityID, userID)
	tokenDigest, csrfDigest := sha256.Sum256([]byte("session:"+sessionID)), sha256.Sum256([]byte("csrf:"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, oidc_identity_id, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, $5, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, identityID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedAccessReadUser(ctx context.Context, t *testing.T, harness *testdb.Harness, role, state string, createdAt time.Time, disabledAt *time.Time) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at,disabled_at) VALUES($1,$3,$4,$5) RETURNING id) INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, id, role, state, createdAt, disabledAt); err != nil {
		t.Fatalf("seed projected user: %v", err)
	}
	return id
}

func pointerTime(value time.Time) *time.Time { return &value }

func base64URL(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }

// ListUsers projects each person's device-group scope (omitted when fleet-wide,
// ordered group list when scoped, empty array when every scope group has been
// deleted, never scoped on an Owner) and marks deviceGroupScopeEditable under
// the same role-change ceiling enforced on write (#2927).
func TestAccessReadProjectsDeviceGroupScopeAndEditability(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	base := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

	owner := seedAccessReadSession(ctx, t, harness, "owner", base)
	secondOwner := seedAccessReadUser(ctx, t, harness, "owner", "active", base.Add(time.Minute), nil)
	admin := seedAccessReadSession(ctx, t, harness, "admin", base.Add(2*time.Minute))
	scopedOp := seedAccessReadUser(ctx, t, harness, "operator", "active", base.Add(3*time.Minute), nil)
	emptyScopedOp := seedAccessReadUser(ctx, t, harness, "operator", "active", base.Add(4*time.Minute), nil)
	disabledOp := seedAccessReadUser(ctx, t, harness, "operator", "disabled", base.Add(5*time.Minute), pointerTime(base.Add(6*time.Minute)))

	seedGroup := func(name string) string {
		t.Helper()
		id := uuid.NewString()
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, id, name, owner.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, id, name, make([]byte, 32), owner.UserID); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return id
	}
	groupZulu := seedGroup("Zulu Fleet")
	groupAlpha := seedGroup("Alpha Fleet")

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id IN ($1,$3)`, scopedOp, owner.UserID, emptyScopedOp)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,unnest(ARRAY[$2::uuid,$3::uuid]) FROM access_assignments WHERE user_id=$1`, scopedOp, groupZulu, groupAlpha)
	for _, person := range []string{secondOwner, admin.UserID} {
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET limited=true WHERE user_id=$1`, person); err == nil {
			t.Fatal("structural role accepted a scope")
		}
	}

	service := NewService(harness.ApplicationPool(), 20)
	byID := func(session auth.Session) map[string]User {
		t.Helper()
		page, err := service.ListUsers(ctx, session, "")
		if err != nil {
			t.Fatalf("ListUsers: %v", err)
		}
		out := make(map[string]User, len(page.Items))
		for _, item := range page.Items {
			out[item.ID] = item
		}
		return out
	}

	asOwner := byID(owner)
	if got := asOwner[scopedOp]; got.DeviceGroupScope == nil || len(*got.DeviceGroupScope) != 2 ||
		(*got.DeviceGroupScope)[0] != (DeviceGroupScopeGroup{ID: groupAlpha, Name: "Alpha Fleet"}) ||
		(*got.DeviceGroupScope)[1] != (DeviceGroupScopeGroup{ID: groupZulu, Name: "Zulu Fleet"}) ||
		!got.DeviceGroupScopeEditable {
		t.Fatalf("scopedOp as Owner = %+v", got)
	}
	if got := asOwner[emptyScopedOp]; got.DeviceGroupScope == nil || len(*got.DeviceGroupScope) != 0 || !got.DeviceGroupScopeEditable {
		t.Fatalf("emptyScopedOp as Owner = %+v, want non-nil empty slice and editable", got)
	}
	rawEmpty, err := json.Marshal(asOwner[emptyScopedOp])
	if err != nil {
		t.Fatal(err)
	}
	var decodedEmpty map[string]any
	if err := json.Unmarshal(rawEmpty, &decodedEmpty); err != nil {
		t.Fatal(err)
	}
	if groups, ok := decodedEmpty["deviceGroupScope"].([]any); !ok || len(groups) != 0 {
		t.Fatalf("emptyScopedOp JSON deviceGroupScope = %#v, want []", decodedEmpty["deviceGroupScope"])
	}
	if got := asOwner[emptyScopedOp]; len(got.Assignments) != 1 || got.Assignments[0].Scope.Kind != "groups" || got.Assignments[0].Scope.DeviceGroupIDs == nil || len(got.Assignments[0].Scope.DeviceGroupIDs) != 0 {
		t.Fatalf("empty limit became fleet: %+v", got)
	}
	if got := asOwner[admin.UserID]; got.DeviceGroupScope != nil || got.DeviceGroupScopeEditable || len(got.Assignments) != 1 || got.Assignments[0].Scope.Kind != "fleet" {
		t.Fatalf("fleet-wide admin as Owner = %+v, want nil scope and not editable", got)
	}
	if got := asOwner[secondOwner]; got.DeviceGroupScope != nil || got.DeviceGroupScopeEditable {
		t.Fatalf("secondOwner as Owner = %+v, want nil scope and not editable", got)
	}
	if got := asOwner[owner.UserID]; got.DeviceGroupScope != nil || got.DeviceGroupScopeEditable {
		t.Fatalf("self Owner = %+v, want nil scope and not editable", got)
	}
	if got := asOwner[disabledOp]; got.DeviceGroupScopeEditable {
		t.Fatalf("disabledOp as Owner = %+v, want not editable", got)
	}

	asAdmin := byID(admin)
	if !asAdmin[scopedOp].DeviceGroupScopeEditable {
		t.Fatalf("scopedOp as Admin must be editable")
	}
	if asAdmin[admin.UserID].DeviceGroupScopeEditable || asAdmin[owner.UserID].DeviceGroupScopeEditable || asAdmin[secondOwner].DeviceGroupScopeEditable {
		t.Fatalf("Admin must not be able to edit self or Owners")
	}
}
