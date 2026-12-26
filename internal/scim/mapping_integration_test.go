package scim

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
)

func setFleetMapping(ctx context.Context, service *Service, session auth.Session, group string, role ProvisionedRole) error {
	choice := GroupMappingChoice{Role: role}
	preview, err := service.PreviewGroupMapping(ctx, group, choice)
	if err != nil {
		return err
	}
	return service.SetGroupMapping(ctx, session, group, choice, preview.Version)
}

func TestDirectoryAdoptionRequiresCurrentPreview(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	owner := seedSCIMOwnerSession(d.ctx, t, d.h, d.owner, true)
	user := d.signedInUser("manual-person", "operator", "local")
	d.exec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'auditor','local',false)`, user)
	d.mapping("team", "operator")
	person := d.mustUpsert("manual-person")
	d.members("team", person.ID)
	choice := GroupMappingChoice{Role: RoleOperator}
	preview, err := d.svc.PreviewGroupMapping(d.ctx, "team", choice)
	if err != nil || len(preview.Changes) != 1 {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	change := preview.Changes[0]
	if change.UserID != user || len(change.CurrentAssignments) != 2 || change.CurrentAssignments[0].Source == nil || *change.CurrentAssignments[0].Source != "local" || change.CurrentAssignments[0].Role != RoleAuditor || change.CurrentAssignments[1].Role != RoleOperator || len(change.NextAssignments) != 1 || change.NextAssignments[0].Role != RoleOperator || change.NextAssignments[0].Source == nil || *change.NextAssignments[0].Source != "scim" {
		t.Fatalf("manual grants not shown: %+v", change)
	}
	if err := d.svc.SetGroupMapping(d.ctx, owner, "team", GroupMappingChoice{Role: RoleAdmin}, preview.Version); !errors.Is(err, ErrConflict) {
		t.Fatalf("unpreviewed choice: %v", err)
	}
	d.exec(`UPDATE access_assignments SET limited=true WHERE user_id=$1 AND role='auditor'`, user)
	if err := d.svc.SetGroupMapping(d.ctx, owner, "team", choice, preview.Version); !errors.Is(err, ErrConflict) || d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role_source='local'`, user) != 2 {
		t.Fatalf("stale local grant adopted: %v", err)
	}
	if err := setFleetMapping(d.ctx, d.svc, owner, "team", RoleOperator); err != nil {
		t.Fatal(err)
	}
	d.wantRole(user, "operator")
	d.members("team")
	d.wantRole(user, "")
}

func TestDirectoryAdoptionRechecksPendingRenamesAfterCompleteSet(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	owner := seedSCIMOwnerSession(d.ctx, t, d.h, d.owner, true)
	enrolment := uuid.New()
	d.exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES('scim-rename-ipad','iOS','26.0','ios','iPad')`)
	d.exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,supervised,token_update_tally) VALUES($1,'scim-rename-ipad','scim-rename-ipad','device','com.apple.mgmt.test','magic','aa',true,true,1)`, enrolment)
	d.exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)

	admin := d.signedInUser("adopted-admin", "admin", "local")
	adminSession := auth.Session{ID: d.session(admin).String(), UserID: admin.String(), Scope: auth.GeneralSession}
	settingsSvc := settings.NewService(d.h.ApplicationPool(), audit.NewPostgresAppender())
	receipt, err := settingsSvc.Enqueue(d.ctx, adminSession, enrolment, settings.Request{
		Command:    settings.CommandSettings,
		Item:       settings.ItemDeviceName,
		DeviceName: "Lab iPad",
	}, uuid.NewString())
	if err != nil {
		t.Fatalf("enqueue iPad rename: %v", err)
	}
	renameState := func() string {
		t.Helper()
		var state string
		if err := d.h.ApplicationPool().QueryRow(d.ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, receipt.CommandUUID.String()).Scan(&state); err != nil {
			t.Fatalf("read rename queue state: %v", err)
		}
		return state
	}

	person := d.mustUpsert("adopted-admin")
	d.mapping("ops", "operator")
	d.members("ops", person.ID)
	d.members("auditors", person.ID)

	// Adopt manual Admin into group-limited Auditor + fleet-wide Operator.
	// Auditor is written before Operator; pending renames must be checked only
	// after the complete set (including fleet-wide Operator) is persisted.
	limitedAuditor := GroupMappingChoice{Role: RoleAuditor, Scope: MappingScope{Limited: true}}
	preview, err := d.svc.PreviewGroupMapping(d.ctx, "auditors", limitedAuditor)
	if err != nil {
		t.Fatalf("preview limited auditor adoption: %v", err)
	}
	if err := d.svc.SetGroupMapping(d.ctx, owner, "auditors", limitedAuditor, preview.Version); err != nil {
		t.Fatalf("adopt into limited auditor + fleet operator: %v", err)
	}
	d.wantRole(admin, "auditor", "operator")
	if got := renameState(); got != "queued" {
		t.Fatalf("pending iPad rename after adopting into limited auditor + fleet operator = %q, want queued", got)
	}

	// Narrowing Operator to an empty device-group scope removes remote-operation
	// coverage for the iPad and must cancel the pending rename.
	limitedOperator := GroupMappingChoice{Role: RoleOperator, Scope: MappingScope{Limited: true}}
	preview, err = d.svc.PreviewGroupMapping(d.ctx, "ops", limitedOperator)
	if err != nil {
		t.Fatalf("preview narrowed operator: %v", err)
	}
	if err := d.svc.SetGroupMapping(d.ctx, owner, "ops", limitedOperator, preview.Version); err != nil {
		t.Fatalf("narrow operator mapping: %v", err)
	}
	if got := renameState(); got != "cancelled" {
		t.Fatalf("pending iPad rename after losing fleet operator = %q, want cancelled", got)
	}
}

func TestDirectoryAdminAdoptsPeersButCannotChangeSelfOrOwners(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	d.mapping("managers", "admin")
	d.mapping("readers", "auditor")
	person := d.mustUpsert("directory-manager")
	d.members("managers", person.ID)
	d.members("readers", person.ID)
	actor := d.userOf(person.ID)
	d.wantRole(actor, "admin", "auditor")
	admin := auth.Session{ID: d.session(actor).String(), UserID: actor.String(), Scope: auth.GeneralSession}
	if err := setFleetMapping(d.ctx, d.svc, admin, "readers", RoleOperator); !errors.Is(err, ErrForbidden) {
		t.Fatalf("changed own secondary role: %v", err)
	}
	d.wantRole(actor, "admin", "auditor")
	peer := d.signedInUser("peer", "admin", "local")
	d.exec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'operator','local',false)`, peer)
	member := d.mustUpsert("peer")
	d.members("peers", member.ID)
	if err := setFleetMapping(d.ctx, d.svc, admin, "peers", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	d.wantRole(peer, "admin")
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='admin' AND NOT limited`, peer) != 1 {
		t.Fatal("adopted Admin is not fleet-wide")
	}
	if err := setFleetMapping(d.ctx, d.svc, admin, "peers", "owner"); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("Owner mapping: %v", err)
	}
	d.exec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'owner','local',false)`, peer)
	if err := setFleetMapping(d.ctx, d.svc, admin, "peers", RoleOperator); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("changed member holding Owner as well as Admin: %v", err)
	}
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='owner'`, peer) != 1 {
		t.Fatal("protected assignment lost")
	}
}

func TestEmptyMappingWaitsForConcurrentRoleRetirement(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	owner := seedSCIMOwnerSession(d.ctx, t, d.h, d.owner, true)
	id := uuid.New()
	d.exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES ($1,'Readers',1,$2,clock_timestamp(),$2,clock_timestamp())`, id, d.owner)
	d.exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES ($1,'fleet.read')`, id)
	choice := GroupMappingChoice{CustomRoleID: id}
	preview, err := d.svc.PreviewGroupMapping(d.ctx, "unpopulated", choice)
	if err != nil {
		t.Fatal(err)
	}
	retirer := uuid.New()
	d.exec(`INSERT INTO users(id) VALUES ($1)`, retirer)
	retiring, err := d.h.ApplicationPool().Begin(d.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = retiring.Rollback(d.ctx) }()
	// Retire as a distinct user so the FK KEY SHARE on users does not block
	// SetGroupMapping's actor user lock before it reaches custom_roles FOR SHARE.
	if _, err := retiring.Exec(d.ctx, `UPDATE custom_roles SET retired_at=clock_timestamp(),retired_by_user_id=$2,revision=revision+1 WHERE id=$1`, id, retirer); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.svc.SetGroupMapping(d.ctx, owner, "unpopulated", choice, preview.Version) }()
	waitForLockWaiters(d.ctx, t, d.h, "custom_roles", 1)
	if err := retiring.Commit(d.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrConflict) || d.count(`SELECT count(*) FROM scim_group_role_mappings WHERE custom_role_id=$1`, id) != 0 {
		t.Fatalf("mapping accepted retired role: %v", err)
	}
}

func TestCustomMappingKeepsIndependentScopes(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	owner := seedSCIMOwnerSession(d.ctx, t, d.h, d.owner, true)
	first, second := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{first, second} {
		d.exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES ($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, id, "Readers "+id.String(), d.owner)
		d.exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES ($1,'fleet.read')`, id)
	}
	choice := GroupMappingChoice{CustomRoleID: first, Scope: MappingScope{Limited: true}}
	set := func(group string, choice GroupMappingChoice) {
		t.Helper()
		p, err := d.svc.PreviewGroupMapping(d.ctx, group, choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.svc.SetGroupMapping(d.ctx, owner, group, choice, p.Version); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.svc.PreviewGroupMapping(d.ctx, "empty", GroupMappingChoice{Role: RoleAuditor, CustomRoleID: first}); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("both role choices: %v", err)
	}
	if _, err := d.svc.PreviewGroupMapping(d.ctx, "empty", GroupMappingChoice{CustomRoleID: uuid.New()}); !errors.Is(err, ErrConflict) {
		t.Fatalf("missing role: %v", err)
	}
	set("empty", choice)
	status, err := d.svc.ReadConsoleStatus(d.ctx)
	if err != nil || len(status.Groups) != 1 || status.Groups[0].Role != "" || status.Groups[0].CustomRoleID != first.String() || !status.Groups[0].Scope.Limited || status.Groups[0].Scope.GroupIDs == nil || status.Groups[0].MemberCount != 0 {
		t.Fatalf("empty mapping: %+v %v", status, err)
	}
	person := d.mustUpsert("custom-person")
	user := d.userOf(person.ID)
	d.members("empty", person.ID)
	d.members("other", person.ID)
	set("other", GroupMappingChoice{CustomRoleID: second})
	d.wantRole(user, "custom", "custom")
	if d.count(`SELECT count(*) FROM access_assignments a JOIN audit_events e ON e.id=a.current_role_event_id WHERE a.user_id=$1 AND e.data->>'source'='directory' AND e.data->>'customRoleId'=a.custom_role_id::text AND ((a.custom_role_id=$2 AND a.limited) OR (a.custom_role_id=$3 AND NOT a.limited))`, user, first, second) != 2 {
		t.Fatal("custom roles or scopes combined")
	}
	set("other", GroupMappingChoice{CustomRoleID: first})
	d.wantRole(user, "custom")
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND custom_role_id=$2 AND NOT limited`, user, first) != 1 {
		t.Fatal("same-role fleet union missing")
	}
	d.members("other")
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND custom_role_id=$2 AND limited`, user, first) != 1 {
		t.Fatal("empty limit did not return")
	}
}

func TestReconcileAllAssignmentsUsesStartupTransaction(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	person := d.mustUpsert("existing-member")
	user := d.userOf(person.ID)
	d.mapping("operators", "operator")
	d.members("operators", person.ID)
	d.members("auditors", person.ID)
	d.mapping("auditors", "auditor")
	var original uuid.UUID
	d.row(`SELECT id FROM access_assignments WHERE role_source='scim' AND role='operator'`, &original)
	d.wantRole(user, "operator")
	for _, commit := range []bool{false, true, true} {
		tx, err := d.h.ApplicationPool().Begin(d.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := ReconcileAllAssignments(d.ctx, tx); err != nil {
			_ = tx.Rollback(d.ctx)
			t.Fatal(err)
		}
		var matched int
		if err := tx.QueryRow(d.ctx, `SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role_source='scim' AND ((role='operator' AND id=$2) OR role='auditor')`, user, original).Scan(&matched); err != nil || matched != 2 {
			_ = tx.Rollback(d.ctx)
			t.Fatalf("inside startup: %d %v", matched, err)
		}
		if !commit {
			if err := tx.Rollback(d.ctx); err != nil {
				t.Fatal(err)
			}
			d.wantRole(user, "operator")
			continue
		}
		if err := tx.Commit(d.ctx); err != nil {
			t.Fatal(err)
		}
		d.wantRole(user, "auditor", "operator")
		if d.count(`SELECT count(*) FROM audit_events WHERE event_type='user.role-assigned' AND subject_id=$1 AND data->>'preset'='auditor'`, user) != 1 {
			t.Fatal("replayed or missing startup assignment")
		}
	}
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
	check := func(other ProvisionedRole, limited bool, ids ...uuid.UUID) {
		t.Helper()
		var id uuid.UUID
		var gotRole ProvisionedRole
		var gotLimited bool
		var got []uuid.UUID
		if err := d.h.ApplicationPool().QueryRow(d.ctx, `SELECT a.id,a.role,a.limited,ARRAY(SELECT group_id FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY group_id)
 FROM access_assignments a WHERE a.user_id=$1 AND a.role_source='scim' AND a.role='operator'`, user).Scan(&id, &gotRole, &gotLimited, &got); err != nil {
			t.Fatal(err)
		}
		if stable == uuid.Nil {
			stable = id
		}
		slices.SortFunc(ids, compareUUID)
		if other == RoleOperator {
			d.wantRole(user, "operator")
		} else {
			d.wantRole(user, string(other), "operator")
			if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role=$2 AND NOT limited`, user, other) != 1 {
				t.Fatalf("missing fleet %s", other)
			}
		}
		if id == user || id != stable || gotRole != RoleOperator || gotLimited != limited || !slices.Equal(got, ids) {
			t.Fatalf("assignment %s %s limited=%t groups=%v, want %s operator limited=%t groups=%v", id, gotRole, gotLimited, got, stable, limited, ids)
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
	if len(p.Changes) != 1 || p.Changes[0].UserID != user || len(p.Changes[0].NextAssignments) != 1 || !p.Changes[0].NextAssignments[0].Scope.Equal(limited(lab, office).Scope) {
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
	check(RoleAuditor, true, lab, office)
	set("other", GroupMappingChoice{Role: RoleOperator})
	check(RoleOperator, false)
	if d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND current_role_event_id IS NULL`, user) != 1 {
		t.Fatal("a scope-only change recreated first-use evidence")
	}
	if _, err := d.svc.PreviewGroupMapping(d.ctx, "other", GroupMappingChoice{Role: RoleAdmin, Scope: limited().Scope}); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("limited Admin: %v", err)
	}
	set("other", GroupMappingChoice{Role: RoleAdmin})
	check(RoleAdmin, true, lab, office)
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
