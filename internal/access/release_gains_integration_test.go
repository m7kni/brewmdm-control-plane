package access

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestApplyReleaseGainsRechecksAfterWaitingForAnotherNode(t *testing.T) {
	t.Parallel()
	h := startAccessLifecycleCompleteSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(t.Context()) }()
	if _, err := writer.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.access.release-gains',0))`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ApplyReleaseGains(ctx, h.ApplicationPool()) }()
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, writer.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("startup crossed the release lock: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := writer.Exec(ctx, `INSERT INTO access_release_gains(release,gains,applied_at) VALUES ('10','[]',now())`); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrNewerAccessRelease) {
		t.Fatalf("startup missed a marker committed while waiting: %v", err)
	}
}

func TestReleaseGainsProjectsOnlyNewRolesWithoutApplyingThem(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAccessLifecycleCompleteSchema(t)
	pool := h.ApplicationPool()
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	member := seedLifecycleSession(ctx, t, h, authz.Admin)
	service := NewService(pool, audit.NewPostgresAppender())
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := ApplyReleaseGains(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, caller := range []auth.Session{{}, member} {
		if _, err := service.ReleaseGains(ctx, caller); !errors.Is(err, ErrForbidden) {
			t.Fatalf("non-Owner read: %v", err)
		}
	}
	read := func() ReleaseGain {
		t.Helper()
		view, err := service.ReleaseGains(ctx, owner)
		if err != nil || len(view.Releases) != 1 || view.Releases[0].Release != "09" || view.Releases[0].RecordedAt != nil {
			t.Fatalf("release projection: %+v, %v", view, err)
		}
		return view.Releases[0]
	}
	if empty := read(); empty.Gains == nil || len(empty.Gains) != 0 {
		t.Fatalf("fresh installation: %+v", empty)
	}
	exec(`UPDATE access_assignments SET role_source='scim' WHERE user_id=$1`, member.UserID)
	identity := uuid.New()
	exec(`INSERT INTO scim_identities(id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
		SELECT $1,connection_id,'fixture-member','fixture-user',user_id,id,issuer,subject,true,now(),now() FROM oidc_identities WHERE user_id=$2`, identity, member.UserID)
	mapRole := func(key, role string, limited bool) {
		t.Helper()
		exec(`INSERT INTO scim_groups(connection_id,external_group_id,display_name,created_at,updated_at)
			SELECT connection_id,$2,$2,now(),now() FROM scim_identities WHERE id=$1`, identity, key)
		exec(`INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at,limited)
			SELECT connection_id,$2,$3,$4,now(),now(),$5 FROM scim_identities WHERE id=$1`, identity, key, role, owner.UserID, limited)
		exec(`INSERT INTO scim_group_memberships(connection_id,external_group_id,scim_identity_id,created_at)
			SELECT connection_id,$2,id,now() FROM scim_identities WHERE id=$1`, identity, key)
	}
	mapRole("winner", "admin", false)
	mapRole("empty", "auditor", true)
	groups := []string{seedScopeGroup(ctx, t, h, owner.UserID), seedScopeGroup(ctx, t, h, owner.UserID)}
	slices.Sort(groups)
	for i, key := range []string{"office", "lab", "duplicate"} {
		mapRole(key, "operator", true)
		exec(`INSERT INTO access_mapping_groups(connection_id,external_group_id,group_id)
			SELECT connection_id,$2,$3 FROM scim_identities WHERE id=$1`, identity, key, groups[i%2])
	}
	projected := func() []Assignment {
		t.Helper()
		gains := read().Gains
		if len(gains) != 1 || gains[0].UserID != member.UserID || len(gains[0].Assignments) != 2 {
			t.Fatalf("unexpected additions: %+v", gains)
		}
		return gains[0].Assignments
	}
	additions := projected()
	auditor, operator := additions[0], additions[1]
	if auditor.Role != authz.Auditor || operator.Role != authz.Operator || auditor.Source == nil || *auditor.Source != "scim" || operator.Source == nil || *operator.Source != "scim" || auditor.ID == operator.ID || uuid.Validate(operator.ID) != nil {
		t.Fatalf("wrong roles: %+v", additions)
	}
	if raw, err := json.Marshal(auditor.Scope); err != nil || string(raw) != `{"kind":"groups","deviceGroupIds":[]}` {
		t.Fatalf("empty scope: %s, %v", raw, err)
	}
	if operator.Scope.Kind != "groups" || operator.Scope.DeviceGroupIDs == nil || !slices.Equal(operator.Scope.DeviceGroupIDs, groups) {
		t.Fatalf("operator group union: %+v", operator.Scope)
	}
	mapRole("fleet", "operator", false)
	fleet := projected()[1]
	if fleet.ID != operator.ID || fleet.Scope.Kind != "fleet" || fleet.Scope.DeviceGroupIDs != nil {
		t.Fatalf("fleet mapping did not win: %+v", fleet)
	}
	var unchanged bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM access_release_gains)
		AND NOT EXISTS(SELECT FROM audit_events WHERE event_type='access.release.gains')
		AND (SELECT array_agg(role) FROM access_assignments WHERE user_id=$1)=ARRAY['admin']`, member.UserID).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("startup or preview applied the transition: %v", err)
	}
	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, owner.UserID)
	if _, err := service.ReleaseGains(ctx, owner); !errors.Is(err, ErrForbidden) {
		t.Fatalf("former Owner read: %v", err)
	}
}
