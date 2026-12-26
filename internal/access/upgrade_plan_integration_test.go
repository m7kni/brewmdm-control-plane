package access

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customrole"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

func TestLimitedAdministratorFrozenCapabilitySetAndLosses(t *testing.T) {
	t.Parallel()
	preUpgradeAdmin := PreUpgradeAdminCapabilities()
	if len(preUpgradeAdmin) != 46 {
		t.Fatalf("pre-upgrade Admin capability count = %d, want 46", len(preUpgradeAdmin))
	}
	grantable := authz.Grantable()
	expected := make([]authz.Capability, 0, 37)
	for _, cap := range preUpgradeAdmin {
		if grantable.Has(cap) && cap != authz.ScriptsManage && cap != authz.SoftwareManage {
			expected = append(expected, cap)
		}
	}
	slices.Sort(expected)
	got := LimitedAdministratorCapabilities()
	if len(got) != 37 || !slices.Equal(got, expected) {
		t.Fatalf("LimitedAdministratorCapabilities (%d) = %v, want %d %v", len(got), got, len(expected), expected)
	}
	if err := authz.CheckImplications(got); err != nil {
		t.Fatalf("LimitedAdministratorCapabilities violates implications: %v", err)
	}
	losses := LimitedAdministratorLosses()
	wantLosses := []string{
		"access.mutate",
		"fleet-config:apply",
		"fleet-config:export",
		"fleet-config:plan",
		"governance.mutate",
		"mdm.enrolment-links.manage",
		"mdm.remote-operations",
		"scripts.manage",
		"software.manage",
	}
	gotLosses := make([]string, 0, len(losses))
	for _, loss := range losses {
		gotLosses = append(gotLosses, loss.Capability)
	}
	if !slices.Equal(gotLosses, wantLosses) {
		t.Fatalf("LimitedAdministratorLosses = %v, want %v", gotLosses, wantLosses)
	}
}

func seedSCIMMappingForUpgradeTest(ctx context.Context, t *testing.T, h *testdb.Harness, ownerID, extGroupID, displayName, role string) uuid.UUID {
	t.Helper()
	var connID uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM oidc_connections WHERE state='active'`).Scan(&connID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO scim_groups (connection_id, external_group_id, display_name, created_at, updated_at) VALUES ($1,$2,$3,clock_timestamp(),clock_timestamp()) ON CONFLICT DO NOTHING`, connID, extGroupID, displayName); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO scim_group_role_mappings (connection_id, external_group_id, role, configured_by_user_id, created_at, updated_at) VALUES ($1,$2,$3,$4,clock_timestamp(),clock_timestamp())`, connID, extGroupID, role, ownerID); err != nil {
		t.Fatal(err)
	}
	return connID
}

func seedSCIMMemberForUpgradeTest(ctx context.Context, t *testing.T, h *testdb.Harness, connID uuid.UUID, userID, extID, userName string, extGroups ...string) {
	t.Helper()
	var oidcID uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM oidc_identities WHERE user_id=$1 LIMIT 1`, userID).Scan(&oidcID); err != nil {
		oidcID = uuid.New()
		testdb.SeedStartupBoundIdentity(ctx, t, h.ApplicationPool(), oidcID.String(), userID)
	}
	scimID := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO scim_identities (id, connection_id, external_id, user_name, user_id, oidc_identity_id, oidc_issuer, oidc_subject, active, created_at, updated_at)
		SELECT $1,$2,$3,$4,$5,id,issuer,subject,true,clock_timestamp(),clock_timestamp() FROM oidc_identities WHERE id=$6`, scimID, connID, extID, userName, userID, oidcID); err != nil {
		t.Fatal(err)
	}
	for _, groupID := range extGroups {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO scim_group_memberships (connection_id, external_group_id, scim_identity_id, created_at) VALUES ($1,$2,$3,clock_timestamp())`, connID, groupID, scimID); err != nil {
			t.Fatal(err)
		}
	}
}

func seedDirectScopeRow(ctx context.Context, t *testing.T, h *testdb.Harness, userID, setBy string, groupIDs ...string) {
	t.Helper()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO user_device_group_scopes (user_id, set_by_user_id, set_at) VALUES ($1,$2,clock_timestamp())`, userID, setBy); err != nil {
		t.Fatal(err)
	}
	for _, gid := range groupIDs {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO user_device_group_scope_groups (user_id, group_id) VALUES ($1,$2)`, userID, gid); err != nil {
			t.Fatal(err)
		}
	}
}

func seedOwnerAgentSessionForUpgradeTest(ctx context.Context, t *testing.T, h *testdb.Harness, ownerID string) auth.Session {
	t.Helper()
	tokenID, useID := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(tokenID.String()))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'upgrade-agent',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, tokenID, digest[:], ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, tokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO api_token_audit_events(id,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,operation,request_operation,occurred_at) VALUES($1,'api-token',$2,$3,$3,ARRAY['agent:operations'],'use','GET /api/v1/access/upgrade-plan',clock_timestamp())`, useID, ownerID, tokenID); err != nil {
		t.Fatal(err)
	}
	return auth.Session{
		UserID:     ownerID,
		AgentGrant: &auth.AgentGrant{TokenID: tokenID, UseID: useID, Capability: ""},
	}
}

func TestUpgradePlanReadAuthorityAndReadOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	admin := seedLifecycleSession(ctx, t, h, authz.Admin)
	operator := seedLifecycleSession(ctx, t, h, authz.Operator)
	auditor := seedLifecycleSession(ctx, t, h, authz.Auditor)
	roleless := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, NULL, 'active')`, roleless); err != nil {
		t.Fatal(err)
	}

	groupLab := seedScopeGroup(ctx, t, h, owner.UserID)
	// Seed a dormant limit on Owner, a dormant empty limit on roleless user,
	// and a limited Admin.
	setter := seedLifecycleSession(ctx, t, h, authz.Owner)
	seedDirectScopeRow(ctx, t, h, owner.UserID, setter.UserID, groupLab)
	seedDirectScopeRow(ctx, t, h, roleless, owner.UserID)
	svc := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	empty, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil || empty.PlanRequired || empty.ReadyToConfirm || len(empty.LimitedPeople) != 0 || len(empty.DormantLimits) != 2 {
		t.Fatalf("dormant limits alone should need no conversion plan: %+v, %v", empty, err)
	}
	seedDirectScopeRow(ctx, t, h, admin.UserID, owner.UserID, groupLab)

	// Non-Owners and read-only tokens receive ErrForbidden before any data is read.
	for name, caller := range map[string]auth.Session{
		"admin":           admin,
		"admin agent":     seedOwnerAgentSessionForUpgradeTest(ctx, t, h, admin.UserID),
		"operator":        operator,
		"auditor":         auditor,
		"read-only token": {UserID: owner.UserID, ReadGrant: &auth.ReadGrant{TokenID: uuid.New()}},
	} {
		if _, err := svc.ReadUpgradePlan(ctx, caller); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s ReadUpgradePlan = %v, want ErrForbidden", name, err)
		}
	}

	// Owner and Owner's full agent credential can read the plan, and GET writes nothing.
	var auditBefore, customRolesBefore, plansBefore int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events), (SELECT count(*) FROM custom_roles), (SELECT count(*) FROM access_plan)`).Scan(&auditBefore, &customRolesBefore, &plansBefore); err != nil {
		t.Fatal(err)
	}
	view, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil {
		t.Fatalf("owner ReadUpgradePlan: %v", err)
	}
	agentSession := seedOwnerAgentSessionForUpgradeTest(ctx, t, h, owner.UserID)
	agentView, err := svc.ReadUpgradePlan(ctx, agentSession)
	if err != nil {
		t.Fatalf("owner agent ReadUpgradePlan: %v", err)
	}
	if view.Version != agentView.Version || !view.PlanRequired || view.Confirmed || view.ReadyToConfirm {
		t.Fatalf("unexpected plan view: owner=%+v agent=%+v", view, agentView)
	}
	if len(view.LimitedPeople) != 1 || !view.LimitedPeople[0].NeedsAdminResolution {
		t.Fatalf("expected 1 limited Admin, got %+v", view.LimitedPeople)
	}
	if len(view.DormantLimits) != 2 {
		t.Fatalf("expected 2 dormant limits (owner + roleless), got %+v", view.DormantLimits)
	}
	var auditAfter, customRolesAfter, plansAfter int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events), (SELECT count(*) FROM custom_roles), (SELECT count(*) FROM access_plan)`).Scan(&auditAfter, &customRolesAfter, &plansAfter); err != nil {
		t.Fatal(err)
	}
	if auditBefore != auditAfter || customRolesBefore != customRolesAfter || plansBefore != plansAfter {
		t.Fatalf("ReadUpgradePlan mutated state: before=(%d,%d,%d) after=(%d,%d,%d)", auditBefore, customRolesBefore, plansBefore, auditAfter, customRolesAfter, plansAfter)
	}
}

func TestUpgradePlanRemovedPeopleRemainHistory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	local := seedLifecycleSession(ctx, t, h, authz.Admin)
	directory := seedLifecycleSession(ctx, t, h, authz.Admin)
	group := seedScopeGroup(ctx, t, h, owner.UserID)
	seedDirectScopeRow(ctx, t, h, local.UserID, owner.UserID)
	seedDirectScopeRow(ctx, t, h, directory.UserID, owner.UserID, group)
	conn := seedSCIMMappingForUpgradeTest(ctx, t, h, owner.UserID, "former", "Former members", "admin")
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET role_source='scim' WHERE id=$1`, directory.UserID); err != nil {
		t.Fatal(err)
	}
	seedSCIMMemberForUpgradeTest(ctx, t, h, conn, directory.UserID, "former-admin", "former@example.test", "former")
	svc := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	read := func() UpgradePlanView {
		t.Helper()
		view, err := svc.ReadUpgradePlan(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	before := read()
	for _, user := range []auth.Session{local, directory} {
		if err := svc.Mutate(ctx, owner, user.UserID, Remove, ""); err != nil {
			t.Fatal(err)
		}
	}
	plan := read()
	if !plan.PlanRequired || !plan.ReadyToConfirm || len(plan.LimitedPeople) != 2 || len(plan.Blockers) != 0 || len(plan.Mappings) != 1 || plan.Mappings[0].NeedsDecision {
		t.Fatalf("removed people must remain visible for confirmation without a live assignment or mapping decision: %+v", plan)
	}
	for _, p := range plan.LimitedPeople {
		if !p.Removed || p.State != "disabled" || p.Role != "admin" || p.NeedsAdminResolution || p.CarryOverAutomatically || p.DirectoryAdminRestoreRisk || len(p.ResolutionPaths) != 0 || p.EmptyLimit != (p.UserID == local.UserID) {
			t.Fatalf("unexpected history: %+v", p)
		}
		if _, err := svc.ReplaceLimitedAdmin(ctx, owner, ReplaceLimitedAdminRequest{ExpectedVersion: plan.Version, UserID: p.UserID}); !errors.Is(err, ErrUpgradePlanConflict) {
			t.Fatalf("terminal replacement = %v", err)
		}
	}
	if _, err := svc.ConfirmUpgradePlan(ctx, owner, ConfirmUpgradePlanRequest{ExpectedVersion: before.Version, Confirmed: true}); !errors.Is(err, ErrUpgradePlanStale) {
		t.Fatalf("confirmation before removal = %v, want stale", err)
	}
	confirmed, err := svc.ConfirmUpgradePlan(ctx, owner, ConfirmUpgradePlanRequest{ExpectedVersion: plan.Version, Confirmed: true})
	if err != nil || !confirmed.Confirmed || len(confirmed.LimitedPeople) != 2 {
		t.Fatalf("confirm history: %+v, %v", confirmed, err)
	}
	var retained int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM access_before b JOIN users u ON b.user_id=u.id
		WHERE u.removed_at IS NOT NULL AND u.state='disabled' AND b.role='admin' AND b.limited
		AND ((u.id=$1 AND cardinality(b.groups)=0) OR (u.id=$2 AND b.role_source='scim' AND b.groups=ARRAY[$3::uuid]))`, local.UserID, directory.UserID, group).Scan(&retained); err != nil || retained != 2 {
		t.Fatalf("retained terminal roles and scopes = %d, %v", retained, err)
	}
	// Removal alone does not change the legacy access_snapshot. A reviewed
	// assignment becoming history must still invalidate a saved plan.
	operator := seedLifecycleSession(ctx, t, h, authz.Operator)
	seedDirectScopeRow(ctx, t, h, operator.UserID, owner.UserID, group)
	if _, err := svc.ConfirmUpgradePlan(ctx, owner, ConfirmUpgradePlanRequest{ExpectedVersion: read().Version, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Mutate(ctx, owner, operator.UserID, Remove, ""); err != nil {
		t.Fatal(err)
	}
	if drift := read(); drift.Confirmed || !drift.Drifted || !drift.ReadyToConfirm {
		t.Fatalf("removal must require a fresh confirmation: %+v", drift)
	}
	// A disabled account can still return. Its assignment must not be archived.
	disabled := seedLifecycleSession(ctx, t, h, authz.Admin)
	seedDirectScopeRow(ctx, t, h, disabled.UserID, owner.UserID, group)
	if err := svc.Mutate(ctx, owner, disabled.UserID, Disable, ""); err != nil {
		t.Fatal(err)
	}
	blocked := read()
	if blocked.ReadyToConfirm || len(blocked.Blockers) != 1 || blocked.Blockers[0].UserID == nil || *blocked.Blockers[0].UserID != disabled.UserID || blocked.Blockers[0].Code != "limited-admin" {
		t.Fatalf("disabled Admin must still need resolution: %+v", blocked.Blockers)
	}
}

func TestUpgradePlanLocalReplacementPreservesEmptyGroupSetAndHandlesConflicts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	localEmptyAdmin := seedLifecycleSession(ctx, t, h, authz.Admin)
	localScopedAdmin := seedLifecycleSession(ctx, t, h, authz.Admin)
	dirAdmin := seedLifecycleSession(ctx, t, h, authz.Admin)

	groupLab := seedScopeGroup(ctx, t, h, owner.UserID)
	// Empty group set limit on localEmptyAdmin (scope row with zero groups).
	seedDirectScopeRow(ctx, t, h, localEmptyAdmin.UserID, owner.UserID)
	seedDirectScopeRow(ctx, t, h, localScopedAdmin.UserID, owner.UserID, groupLab)
	seedDirectScopeRow(ctx, t, h, dirAdmin.UserID, owner.UserID, groupLab)

	connID := seedSCIMMappingForUpgradeTest(ctx, t, h, owner.UserID, "dir-admins", "Directory Admins", "admin")
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET role_source='scim' WHERE id=$1`, dirAdmin.UserID); err != nil {
		t.Fatal(err)
	}
	seedSCIMMemberForUpgradeTest(ctx, t, h, connID, dirAdmin.UserID, "ext-dir-admin", "dir-admin@example.test", "dir-admins")

	svc := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	view, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}

	// Directory-controlled Admin must be refused local replacement with conflict.
	if _, err := svc.ReplaceLimitedAdmin(ctx, owner, ReplaceLimitedAdminRequest{
		ExpectedVersion: view.Version,
		UserID:          dirAdmin.UserID,
	}); !errors.Is(err, ErrUpgradePlanConflict) {
		t.Fatalf("directory Admin ReplaceLimitedAdmin = %v, want ErrUpgradePlanConflict", err)
	}

	// Stale version is refused with ErrUpgradePlanStale.
	if _, err := svc.ReplaceLimitedAdmin(ctx, owner, ReplaceLimitedAdminRequest{
		ExpectedVersion: "0000000000000000000000000000000000000000000000000000000000000000",
		UserID:          localEmptyAdmin.UserID,
	}); !errors.Is(err, ErrUpgradePlanStale) {
		t.Fatalf("stale ReplaceLimitedAdmin = %v, want ErrUpgradePlanStale", err)
	}

	// Replace localEmptyAdmin -> creates Limited administrator and preserves empty group set.
	afterFirst, err := svc.ReplaceLimitedAdmin(ctx, owner, ReplaceLimitedAdminRequest{
		ExpectedVersion: view.Version,
		UserID:          localEmptyAdmin.UserID,
	})
	if err != nil {
		t.Fatalf("first ReplaceLimitedAdmin: %v", err)
	}
	if afterFirst.LimitedAdministrator.ExistingRoleID == nil {
		t.Fatalf("expected Limited administrator custom role to exist after first replacement")
	}
	var roleStr string
	var customRoleID uuid.UUID
	var scoped bool
	var groupCount int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT u.role, u.custom_role_id, EXISTS(SELECT 1 FROM user_device_group_scopes WHERE user_id=u.id), (SELECT count(*) FROM user_device_group_scope_groups WHERE user_id=u.id) FROM users u WHERE u.id=$1`, localEmptyAdmin.UserID).Scan(&roleStr, &customRoleID, &scoped, &groupCount); err != nil {
		t.Fatal(err)
	}
	if roleStr != "custom" || customRoleID.String() != *afterFirst.LimitedAdministrator.ExistingRoleID || !scoped || groupCount != 0 {
		t.Fatalf("empty group set not preserved: role=%q custom=%s scoped=%t groups=%d", roleStr, customRoleID, scoped, groupCount)
	}

	// Second local replacement reuses the exact same custom role and preserves groupLab.
	afterSecond, err := svc.ReplaceLimitedAdmin(ctx, owner, ReplaceLimitedAdminRequest{
		ExpectedVersion: afterFirst.Version,
		UserID:          localScopedAdmin.UserID,
	})
	if err != nil {
		t.Fatalf("second ReplaceLimitedAdmin: %v", err)
	}
	if afterSecond.LimitedAdministrator.ExistingRoleID == nil || *afterSecond.LimitedAdministrator.ExistingRoleID != *afterFirst.LimitedAdministrator.ExistingRoleID {
		t.Fatalf("expected reuse of existing Limited administrator role")
	}
	var keptGroups []string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ARRAY(SELECT group_id::text FROM user_device_group_scope_groups WHERE user_id=$1)`, localScopedAdmin.UserID).Scan(&keptGroups); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keptGroups, []string{groupLab}) {
		t.Fatalf("keptGroups = %v, want [%s]", keptGroups, groupLab)
	}
}

func TestUpgradePlanNameConflictAndFullCatalogue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	localAdmin := seedLifecycleSession(ctx, t, h, authz.Admin)
	groupLab := seedScopeGroup(ctx, t, h, owner.UserID)
	seedDirectScopeRow(ctx, t, h, localAdmin.UserID, owner.UserID, groupLab)

	// Create a conflicting role named "Limited administrator" with only fleet.read.
	roleSvc := customrole.NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	ver, err := roleSvc.Create(ctx, owner, customrole.Definition{
		Name:         LimitedAdministratorRoleName,
		Capabilities: []string{string(authz.FleetRead)},
	})
	if err != nil {
		t.Fatal(err)
	}

	svc := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	view, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if !view.LimitedAdministrator.ConflictingName || view.LimitedAdministrator.ExistingRoleID != nil {
		t.Fatalf("expected ConflictingName=true ExistingRoleID=nil, got %+v", view.LimitedAdministrator)
	}
	if _, err := svc.ReplaceLimitedAdmin(ctx, owner, ReplaceLimitedAdminRequest{
		ExpectedVersion: view.Version,
		UserID:          localAdmin.UserID,
	}); !errors.Is(err, ErrUpgradePlanConflict) {
		t.Fatalf("name conflict ReplaceLimitedAdmin = %v, want ErrUpgradePlanConflict", err)
	}

	// Retire the conflicting role and fill the catalogue to the protocol limit.
	if _, err := roleSvc.Retire(ctx, owner, ver.ID, ver.Revision); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < int(accesscontrol.AccessControlV1LiveCustomRolesMaximum); i++ {
		if _, err := roleSvc.Create(ctx, owner, customrole.Definition{
			Name:         "Filler role " + uuid.NewString()[:8],
			Capabilities: []string{string(authz.FleetRead)},
		}); err != nil {
			t.Fatalf("seed filler role %d: %v", i, err)
		}
	}
	fullView, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if !fullView.LimitedAdministrator.RoleCatalogueFull {
		t.Fatalf("expected RoleCatalogueFull=true")
	}
	if _, err := svc.ReplaceLimitedAdmin(ctx, owner, ReplaceLimitedAdminRequest{
		ExpectedVersion: fullView.Version,
		UserID:          localAdmin.UserID,
	}); !errors.Is(err, ErrUpgradePlanConflict) {
		t.Fatalf("full catalogue ReplaceLimitedAdmin = %v, want ErrUpgradePlanConflict", err)
	}
}

func TestUpgradePlanConfirmTimeZonesEventClearConcurrencyAndDrift(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	dirOpLab := seedLifecycleSession(ctx, t, h, authz.Operator)
	dirOpUnion := seedLifecycleSession(ctx, t, h, authz.Operator)
	dirOpOffice := seedLifecycleSession(ctx, t, h, authz.Operator)

	groupLab := seedScopeGroup(ctx, t, h, owner.UserID)
	groupOffice := seedScopeGroup(ctx, t, h, owner.UserID)
	for _, uid := range []string{dirOpLab.UserID, dirOpUnion.UserID, dirOpOffice.UserID} {
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET role_source='scim' WHERE id=$1`, uid); err != nil {
			t.Fatal(err)
		}
	}
	seedDirectScopeRow(ctx, t, h, dirOpLab.UserID, owner.UserID, groupLab)
	seedDirectScopeRow(ctx, t, h, dirOpOffice.UserID, owner.UserID, groupOffice)
	seedDirectScopeRow(ctx, t, h, dirOpUnion.UserID, owner.UserID, groupLab, groupOffice)

	connID := seedSCIMMappingForUpgradeTest(ctx, t, h, owner.UserID, "ops-lab", "Lab Operators", "operator")
	seedSCIMMappingForUpgradeTest(ctx, t, h, owner.UserID, "ops-office", "Office Operators", "operator")
	seedSCIMMemberForUpgradeTest(ctx, t, h, connID, dirOpLab.UserID, "ext-lab", "lab@example.test", "ops-lab")
	seedSCIMMemberForUpgradeTest(ctx, t, h, connID, dirOpOffice.UserID, "ext-office", "office@example.test", "ops-office")
	seedSCIMMemberForUpgradeTest(ctx, t, h, connID, dirOpUnion.UserID, "ext-union", "union@example.test", "ops-lab", "ops-office")

	svc := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	initial, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if !initial.ReadyToConfirm || initial.Confirmed {
		t.Fatalf("expected ReadyToConfirm=true Confirmed=false, got %+v", initial)
	}

	// Snapshot users and scopes before confirmation to prove AC4 leaves live state unchanged.
	var liveBefore string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.id) FROM users u)::text || (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.user_id) FROM user_device_group_scopes s)::text || (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.user_id, g.group_id) FROM user_device_group_scope_groups g)::text`).Scan(&liveBefore); err != nil {
		t.Fatal(err)
	}

	// Unequal union (widening ops-lab to fleet) must fail with ErrUpgradePlanConflict.
	if _, err := svc.ConfirmUpgradePlan(ctx, owner, ConfirmUpgradePlanRequest{
		ExpectedVersion: initial.Version,
		Confirmed:       true,
		Mappings: []ConfirmUpgradePlanMapping{
			{ConnectionID: connID.String(), ExternalGroupID: "ops-lab", Scope: UpgradeScope{Kind: UpgradeScopeFleet}},
			{ConnectionID: connID.String(), ExternalGroupID: "ops-office", Scope: UpgradeScope{Kind: UpgradeScopeGroups, DeviceGroupIDs: []string{groupOffice}}},
		},
	}); !errors.Is(err, ErrUpgradePlanConflict) {
		t.Fatalf("unequal ConfirmUpgradePlan = %v, want ErrUpgradePlanConflict", err)
	}

	// Two concurrent valid confirmations using the same ExpectedVersion:
	// exactly one succeeds and the other receives ErrUpgradePlanStale.
	validReq := ConfirmUpgradePlanRequest{
		ExpectedVersion: initial.Version,
		Confirmed:       true,
		Mappings: []ConfirmUpgradePlanMapping{
			{ConnectionID: connID.String(), ExternalGroupID: "ops-lab", Scope: UpgradeScope{Kind: UpgradeScopeGroups, DeviceGroupIDs: []string{groupLab}}},
			{ConnectionID: connID.String(), ExternalGroupID: "ops-office", Scope: UpgradeScope{Kind: UpgradeScopeGroups, DeviceGroupIDs: []string{groupOffice}}},
		},
	}
	errs := make([]error, 2)
	views := make([]UpgradePlanView, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			views[idx], errs[idx] = svc.ConfirmUpgradePlan(ctx, owner, validReq)
		}(i)
	}
	wg.Wait()
	succeeded, stale := 0, 0
	for _, e := range errs {
		switch {
		case e == nil:
			succeeded++
		case errors.Is(e, ErrUpgradePlanStale):
			stale++
		default:
			t.Fatalf("unexpected concurrent confirm error: %v", e)
		}
	}
	if succeeded != 1 || stale != 1 {
		t.Fatalf("concurrent confirmations: succeeded=%d stale=%d, want 1 and 1 (errs=%v)", succeeded, stale, errs)
	}

	for i, result := range views {
		if errs[i] != nil {
			continue
		}
		if !result.Confirmed || result.ReadyToConfirm {
			t.Fatalf("saved plan still needs confirmation: %+v", result)
		}
		validReq.ExpectedVersion = result.Version
		if _, err := svc.ConfirmUpgradePlan(ctx, owner, validReq); !errors.Is(err, ErrUpgradePlanConflict) {
			t.Fatalf("repeat confirmation with current version = %v, want conflict", err)
		}
	}

	// Live users and scopes did not change; exactly one access.plan.confirmed audit row exists.
	var liveAfter string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.id) FROM users u)::text || (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.user_id) FROM user_device_group_scopes s)::text || (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.user_id, g.group_id) FROM user_device_group_scope_groups g)::text`).Scan(&liveAfter); err != nil {
		t.Fatal(err)
	}
	if liveBefore != liveAfter {
		t.Fatalf("ConfirmUpgradePlan mutated live access state")
	}
	var auditCount int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='access.plan.confirmed' AND actor_user_id=$1 AND subject_id IS NULL AND data='{}'::jsonb`, owner.UserID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("access.plan.confirmed audit count = %d err=%v, want 1", auditCount, err)
	}

	// Clearing current_role_event_id and checking under different PostgreSQL
	// session time zones keeps the confirmed plan valid.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET current_role_event_id=NULL WHERE id=$1`, dirOpLab.UserID); err != nil {
		t.Fatal(err)
	}
	for _, tz := range []string{"UTC", "America/New_York", "Asia/Tokyo"} {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('TimeZone', $1, true)`, tz); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		var matches bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.access_plan p CROSS JOIN public.access_snapshot s WHERE p.snapshot = s.snapshot)`).Scan(&matches); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		_ = tx.Rollback(ctx)
		if !matches {
			t.Fatalf("confirmed snapshot failed equality in timezone %s", tz)
		}
	}
	afterClear, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil || !afterClear.Confirmed || afterClear.Drifted {
		t.Fatalf("plan became invalid after clearing current_role_event_id: err=%v view=%+v", err, afterClear)
	}

	// Real membership drift invalidates the confirmed plan.
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM scim_group_memberships WHERE external_group_id='ops-office' AND scim_identity_id=(SELECT id FROM scim_identities WHERE user_id=$1)`, dirOpUnion.UserID); err != nil {
		t.Fatal(err)
	}
	driftedView, err := svc.ReadUpgradePlan(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if driftedView.Confirmed || !driftedView.Drifted {
		t.Fatalf("expected Confirmed=false Drifted=true after membership change, got %+v", driftedView)
	}
}
