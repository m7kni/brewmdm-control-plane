package scim

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func setFleetMapping(ctx context.Context, service *Service, session auth.Session, group string, role ProvisionedRole) error {
	choice := GroupMappingChoice{Role: role}
	preview, err := service.PreviewGroupMapping(ctx, group, choice)
	if err != nil {
		return err
	}
	return service.SetGroupMapping(ctx, session, group, choice, preview.Version)
}

func TestScopedMappingKeepsDisabledDirectoryPersonInactive(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	owner := seedSCIMOwnerSession(d.ctx, t, d.h, d.owner, true)
	person := d.mustUpsert("disabled-person")
	user := d.userOf(person.ID)
	d.mapping("team", "auditor")
	d.members("team", person.ID)
	session := d.session(user)
	if err := d.svc.DeactivateUser(d.ctx, d.actor, person.ID); err != nil {
		t.Fatal(err)
	}
	choice := GroupMappingChoice{Role: RoleOperator, Scope: MappingScope{Limited: true}}
	p, err := d.svc.PreviewGroupMapping(d.ctx, "team", choice)
	if err != nil || len(p.Changes) != 1 || p.Changes[0].Active || p.Changes[0].UserID != user {
		t.Fatalf("disabled preview: %+v, %v", p, err)
	}
	if err := d.svc.SetGroupMapping(d.ctx, owner, "team", choice, p.Version); err != nil {
		t.Fatal(err)
	}
	if d.sessionLive(session) || d.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id JOIN scim_identities s ON s.user_id=u.id
 WHERE u.id=$1 AND NOT s.active AND u.state='disabled' AND a.limited AND a.role='operator' AND NOT EXISTS(SELECT FROM access_assignment_groups WHERE assignment_id=a.id)`, user) != 1 {
		t.Fatal("mapping restored access or failed to reconcile a disabled member")
	}
	d.members("team")
	d.wantRole(user, "")
	d.mustUpsert("disabled-person")
	d.wantRole(user, "")
	if d.sessionLive(session) {
		t.Fatal("reinstatement revived a revoked session")
	}
}

func TestScopedMappingPreviewAndReconciliation(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	owner := seedSCIMOwnerSession(d.ctx, t, d.h, d.owner, true)
	person := d.mustUpsert("mapped-person")
	user := d.userOf(person.ID)
	lab, office := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{lab, office} {
		d.exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Scope',$4,$3,clock_timestamp() FROM g`, id, "Scope "+id.String(), d.owner, make([]byte, 32))
	}
	limited := func(ids ...uuid.UUID) GroupMappingChoice {
		return GroupMappingChoice{Role: RoleOperator, Scope: MappingScope{Limited: true, GroupIDs: ids}}
	}
	preview := func(group string, choice GroupMappingChoice) GroupMappingPreview {
		t.Helper()
		p, err := d.svc.PreviewGroupMapping(d.ctx, group, choice)
		if err != nil || len(p.Version) != 64 {
			t.Fatalf("preview %s: %+v, %v", group, p, err)
		}
		return p
	}
	set := func(group string, choice GroupMappingChoice) {
		t.Helper()
		p := preview(group, choice)
		if err := d.svc.SetGroupMapping(d.ctx, owner, group, choice, p.Version); err != nil {
			t.Fatalf("save %s: %v", group, err)
		}
	}
	var stable uuid.UUID
	check := func(role ProvisionedRole, limited bool, ids ...uuid.UUID) {
		t.Helper()
		var id uuid.UUID
		var gotRole ProvisionedRole
		var gotLimited bool
		var got []uuid.UUID
		if err := d.h.ApplicationPool().QueryRow(d.ctx, `SELECT a.id,a.role,a.limited,ARRAY(SELECT group_id FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY group_id)
 FROM access_assignments a WHERE a.user_id=$1 AND a.role_source='scim'`, user).Scan(&id, &gotRole, &gotLimited, &got); err != nil {
			t.Fatal(err)
		}
		if stable == uuid.Nil {
			stable = id
		}
		slices.SortFunc(ids, compareUUID)
		if id == user || id != stable || gotRole != role || gotLimited != limited || !slices.Equal(got, ids) || d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1`, user) != 1 {
			t.Fatalf("assignment %s %s limited=%t groups=%v, want %s %s limited=%t groups=%v", id, gotRole, gotLimited, got, stable, role, limited, ids)
		}
	}
	if _, err := d.svc.PreviewGroupMapping(d.ctx, "lab", limited(lab, lab)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("duplicate groups: %v", err)
	}
	if _, err := d.svc.PreviewGroupMapping(d.ctx, "lab", limited(uuid.New())); !errors.Is(err, ErrConflict) {
		t.Fatalf("missing group: %v", err)
	}
	stale := preview("lab", limited(lab))
	d.members("lab", person.ID)
	if err := d.svc.SetGroupMapping(d.ctx, owner, "lab", limited(lab), stale.Version); !errors.Is(err, ErrConflict) || d.count(`SELECT count(*) FROM scim_group_role_mappings WHERE external_group_id='lab'`) != 0 {
		t.Fatalf("stale membership changed mapping: %v", err)
	}
	set("lab", limited(lab))
	check(RoleOperator, true, lab)
	d.members("office", person.ID)
	p := preview("office", limited(office))
	if len(p.Changes) != 1 || p.Changes[0].UserID != user || !p.Changes[0].NextScope.Equal(limited(lab, office).Scope) {
		t.Fatalf("scope-only preview: %+v", p)
	}
	set("office", limited(office))
	check(RoleOperator, true, lab, office)
	if err := d.svc.SetGroupMapping(d.ctx, owner, "office", limited(), p.Version); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale scope: %v", err)
	}
	if p := preview("office", limited(office)); len(p.Changes) != 0 {
		t.Fatalf("unchanged mapping: %+v", p)
	}
	d.exec(`UPDATE access_assignments SET current_role_event_id=NULL WHERE user_id=$1`, user)
	set("office", limited(office))
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND current_role_event_id IS NULL`, user) != 1 {
		t.Fatal("replay recreated first-use evidence")
	}
	set("other", GroupMappingChoice{Role: RoleAuditor})
	d.members("other", person.ID)
	check(RoleOperator, true, lab, office)
	set("other", GroupMappingChoice{Role: RoleOperator})
	check(RoleOperator, false)
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND current_role_event_id IS NULL`, user) != 1 {
		t.Fatal("a scope-only change recreated first-use evidence")
	}
	if _, err := d.svc.PreviewGroupMapping(d.ctx, "other", GroupMappingChoice{Role: RoleAdmin, Scope: limited().Scope}); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("limited Admin: %v", err)
	}
	set("other", GroupMappingChoice{Role: RoleAdmin})
	check(RoleAdmin, false)
	token := d.token(user, "fleet:read")
	d.members("other")
	if !d.tokenRevoked(token) {
		t.Fatal("limited mapping retained an unrestricted token")
	}
	d.members("lab")
	check(RoleOperator, true, office)
	set("office", limited())
	check(RoleOperator, true)
	session := d.session(user)
	if !d.sessionLive(session) {
		t.Fatal("missing session before last membership removal")
	}
	d.members("office")
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1`, user) != 0 || d.sessionLive(session) {
		t.Fatal("last membership left an assignment or live session")
	}
}
