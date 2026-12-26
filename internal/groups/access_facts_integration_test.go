package groups

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func readGroupAssignment(ctx context.Context, t *testing.T, h *testdb.Harness, userID string) access.AssignmentProjection {
	t.Helper()
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	current, err := access.ReadAssignments(ctx, tx, userID)
	if err != nil || len(current.Assignments) != 1 {
		t.Fatalf("read group assignment = %+v, %v; want one assignment", current, err)
	}
	return current
}

func assignDeviceGroup(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session, userID, groupID string) error {
	t.Helper()
	current := readGroupAssignment(ctx, t, h, userID)
	choice := current.Assignments[0].RoleChoice
	choice.Scope = access.Scope{Kind: "groups", DeviceGroupIDs: []string{groupID}}
	service := access.NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	_, err := service.SetAssignments(ctx, owner, userID, access.AssignmentSet{
		ExpectedVersion: current.Version,
		Assignments:     []access.RoleChoice{choice},
	})
	return err
}

func testMetadataLimits() devicemeta.Limits {
	return devicemeta.Limits{
		PageItems:               50,
		CursorUTF8Bytes:         512,
		ResponseBytes:           1 << 20,
		CustodianLabelUTF8Bytes: 255,
		NoteBodyUTF8Bytes:       4096,
		DetailImportRows:        100,
		AttachmentBytes:         1 << 20,
		AttachmentsPerDevice:    10,
	}
}

func TestScopedGroupSelectorsEmptyScopeAndUnverifiedLink(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	operator := seedGroupSession(ctx, t, h, "operator")
	auditor := seedGroupSession(ctx, t, h, "auditor")

	inDev := seedGroupEndpoint(ctx, t, h, owner.UserID, "London Mac")
	outDev := seedGroupEndpoint(ctx, t, h, owner.UserID, "Paris Mac")

	groupSvc := newGroupService(h)
	metaSvc, err := devicemeta.NewService(h.ApplicationPool(), testMetadataLimits())
	if err != nil {
		t.Fatal(err)
	}
	mdmReadSvc, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{
		Identifier: "com.example.enrol",
		UUID:       "11111111-1111-4111-8111-111111111111",
	}, 100)
	if err != nil {
		t.Fatal(err)
	}

	// Create one permitted static group with inDev and one hidden static group with both inDev and outDev.
	permitted, err := groupSvc.Create(ctx, CreateInput{
		UserID:             owner.UserID,
		SessionID:          owner.ID,
		Name:               "London",
		EndpointIDs:        []string{inDev},
		IdempotencyDigest:  testDigest("london-create"),
		RequestFingerprint: testDigest("london-fp"),
	})
	if err != nil {
		t.Fatal(err)
	}
	hidden, err := groupSvc.Create(ctx, CreateInput{
		UserID:             owner.UserID,
		SessionID:          owner.ID,
		Name:               "Paris",
		EndpointIDs:        []string{inDev, outDev},
		IdempotencyDigest:  testDigest("paris-create"),
		RequestFingerprint: testDigest("paris-fp"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Scope both operator and auditor to permitted only.
	if err := assignDeviceGroup(ctx, t, h, owner, operator.UserID, permitted.Group.ID); err != nil {
		t.Fatalf("scope operator: %v", err)
	}
	if err := assignDeviceGroup(ctx, t, h, owner, auditor.UserID, permitted.Group.ID); err != nil {
		t.Fatalf("scope auditor: %v", err)
	}

	// AC2: Group list shows only permitted group; Read hides out-of-scope group as ErrNotFound (same as missing).
	page, err := groupSvc.List(ctx, ListInput{UserID: operator.UserID, SessionID: operator.ID})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != permitted.Group.ID {
		t.Fatalf("scoped List() = %+v, %v; want only %s", page.Items, err, permitted.Group.ID)
	}
	if detail, err := groupSvc.Read(ctx, operator.UserID, operator.ID, permitted.Group.ID); err != nil || !slices.Equal(detail.Revision.EndpointIDs, []string{inDev}) {
		t.Fatalf("scoped Read(permitted) = %+v, %v", detail, err)
	}
	if _, err := groupSvc.Read(ctx, operator.UserID, operator.ID, hidden.Group.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("scoped Read(hidden) = %v, want ErrNotFound", err)
	}
	if _, err := groupSvc.Read(ctx, operator.UserID, operator.ID, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("scoped Read(missing) = %v, want ErrNotFound", err)
	}
	if rev, err := groupSvc.ReadRevision(ctx, operator.UserID, operator.ID, permitted.Group.ID, 1); err != nil || !slices.Equal(rev.EndpointIDs, []string{inDev}) {
		t.Fatalf("scoped ReadRevision(permitted, 1) = %+v, %v", rev, err)
	}

	// AC1 + AC2: Unverified MDM-to-agent link grants no enrolment access; verified in-scope enrolment allows Auditor metadata read (fleet.metadata.read only).
	agentless := newAgentlessFixture(ctx, t, h)
	unverifiedEnrolment := agentless.device("macos", "Mac", "macOS")
	agentless.correlate(unverifiedEnrolment, "high", &inDev)
	if _, err := mdmReadSvc.Enrolment(ctx, auditor, unverifiedEnrolment.enrolment.String()); !errors.Is(err, deviceread.ErrNotFound) {
		t.Fatalf("Enrolment(unverified link) = %v, want ErrNotFound", err)
	}
	verifiedEnrolment := agentless.device("macos", "Mac", "macOS")
	agentless.correlate(verifiedEnrolment, "verified", &inDev)
	if _, err := mdmReadSvc.Enrolment(ctx, auditor, verifiedEnrolment.enrolment.String()); err != nil {
		t.Fatalf("Enrolment(verified link) = %v, want nil", err)
	}
	if _, err := metaSvc.ReadNativeMetadata(ctx, auditor, verifiedEnrolment.enrolment.String()); err != nil {
		t.Fatalf("auditor ReadNativeMetadata(verified in-scope) = %v, want nil", err)
	}

	// AC1: Attachments follow current membership.
	att, err := metaSvc.AddAttachment(ctx, operator, inDev, devicemeta.AttachmentUpload{
		FileName:  "receipt.txt",
		MediaType: "text/plain",
		Content:   []byte("synthetic-attachment"),
	})
	if err != nil {
		t.Fatalf("AddAttachment while in scope: %v", err)
	}
	if _, err := metaSvc.ReadAttachment(ctx, auditor, inDev, att.ID); err != nil {
		t.Fatalf("ReadAttachment while in scope: %v", err)
	}

	// AC2: Move inDev out of permitted group (revision 2 empty).
	if _, err := groupSvc.Revise(ctx, ReviseInput{
		UserID:             owner.UserID,
		SessionID:          owner.ID,
		GroupID:            permitted.Group.ID,
		Name:               "London",
		EndpointIDs:        []string{},
		IdempotencyDigest:  testDigest("london-empty"),
		RequestFingerprint: testDigest("london-empty-fp"),
	}); err != nil {
		t.Fatalf("revise permitted empty: %v", err)
	}
	if _, err := groupSvc.ReadRevision(ctx, operator.UserID, operator.ID, permitted.Group.ID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ReadRevision(rev 1 after member departed) = %v, want ErrNotFound", err)
	}
	if _, err := metaSvc.ReadAttachment(ctx, auditor, inDev, att.ID); !errors.Is(err, devicemeta.ErrNotFound) {
		t.Fatalf("ReadAttachment after move = %v, want ErrNotFound", err)
	}

	// AC2: Deleting the only assigned group leaves an empty scope (0 groups), never fleet-wide access.
	if err := groupSvc.Delete(ctx, owner.UserID, owner.ID, permitted.Group.ID); err != nil {
		t.Fatalf("owner Delete(permitted): %v", err)
	}
	scope := readGroupAssignment(ctx, t, h, operator.UserID).Assignments[0].Scope
	if scope.Kind != "groups" || scope.DeviceGroupIDs == nil || len(scope.DeviceGroupIDs) != 0 {
		t.Fatalf("assignment scope after group deletion = %+v; want explicit empty group scope", scope)
	}
	emptyGroups, err := groupSvc.List(ctx, ListInput{UserID: operator.UserID, SessionID: operator.ID})
	if err != nil || len(emptyGroups.Items) != 0 {
		t.Fatalf("List after group deletion = %+v, %v; want empty", emptyGroups.Items, err)
	}
}

func TestScopedWritesSerializeWithGroupMoveAndMixedBatchWritesNothing(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	operator := seedGroupSession(ctx, t, h, "operator")

	inDev := seedGroupEndpoint(ctx, t, h, owner.UserID, "Scoped Mac")
	outDev := seedGroupEndpoint(ctx, t, h, owner.UserID, "Hidden Mac")

	groupSvc := newGroupService(h)
	metaSvc, err := devicemeta.NewService(h.ApplicationPool(), testMetadataLimits())
	if err != nil {
		t.Fatal(err)
	}

	permitted, err := groupSvc.Create(ctx, CreateInput{
		UserID:             owner.UserID,
		SessionID:          owner.ID,
		Name:               "Scoped Team",
		EndpointIDs:        []string{inDev},
		IdempotencyDigest:  testDigest("team-create"),
		RequestFingerprint: testDigest("team-fp"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := assignDeviceGroup(ctx, t, h, owner, operator.UserID, permitted.Group.ID); err != nil {
		t.Fatalf("scope operator: %v", err)
	}

	// AC3: Mixed batch (in-scope + out-of-scope) and (in-scope + missing) return the same ErrForbidden and write nothing.
	for name, second := range map[string]string{"out-of-scope": outDev, "missing": uuid.NewString()} {
		if _, err := metaSvc.ChangeTags(ctx, operator, devicemeta.TagsInput{
			DeviceIDs: []string{inDev, second},
			Add:       []string{"mixed-tag"},
		}); !errors.Is(err, devicemeta.ErrForbidden) {
			t.Fatalf("mixed ChangeTags(%s) = %v, want ErrForbidden", name, err)
		}
	}
	assertNoTags := func(after string) {
		t.Helper()
		var tags []string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE((SELECT tags FROM device_details WHERE device_id=$1), '{}'::text[])`, inDev).Scan(&tags); err != nil || len(tags) != 0 {
			t.Fatalf("device tags after %s = %v, %v; want no tags", after, tags, err)
		}
	}
	assertNoTags("mixed batch")

	// AC3: Concurrent group move and write serialize cleanly under LockGroupWriter / LockGroupDelivery.
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := groupSvc.ReviseTx(ctx, tx, uuid.MustParse(permitted.Group.ID), DefinitionTx{
		ActorUserID: uuid.MustParse(owner.UserID),
		Name:        "Scoped Team",
		EndpointIDs: []string{},
	}); err != nil {
		t.Fatal(err)
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := metaSvc.ChangeTags(ctx, operator, devicemeta.TagsInput{
			DeviceIDs: []string{inDev},
			Add:       []string{"raced-tag"},
		})
		writeErr <- err
	}()

	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-writeErr:
			t.Fatalf("concurrent write finished before group move committed: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; !errors.Is(err, devicemeta.ErrNotFound) {
		t.Fatalf("concurrent write after device left scope = %v, want ErrNotFound", err)
	}
	assertNoTags("concurrent write")
}

func TestAccessGroupEligibilityAndDeviceReportedWarning(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	admin := seedGroupSession(ctx, t, h, "admin")
	target := seedGroupSession(ctx, t, h, "operator")
	device := seedGroupEndpoint(ctx, t, h, owner.UserID, "Eligibility Mac")

	groupSvc := newGroupService(h)
	metaSvc, err := devicemeta.NewService(h.ApplicationPool(), testMetadataLimits())
	if err != nil {
		t.Fatal(err)
	}

	// Seed a SCIM directory group so assigned_directory_* predicates pass rule validation.
	credential := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,sha256('elig-test'),'active',clock_timestamp())`, credential); err != nil {
		t.Fatal(err)
	}
	directory, err := scim.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	dept, title := "Operations", "Systems engineer"
	dirUser, err := directory.UpsertUser(ctx, scim.Actor{CredentialID: credential}, scim.User{
		ExternalID: "elig-user",
		UserName:   "elig-user@example.test",
		Active:     true,
		Department: &dept,
		Title:      &title,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.ReplaceGroup(ctx, scim.Actor{CredentialID: credential}, scim.Group{
		ID:          "elig-group",
		DisplayName: "Ops Team",
		Members:     []string{dirUser.ID},
	}); err != nil {
		t.Fatal(err)
	}
	var dirGroupKey string
	options, err := groupSvc.RuleOptions(ctx, owner.UserID, owner.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, opt := range options {
		if opt.Fact == "assigned_directory_group" && len(opt.Choices) > 0 {
			dirGroupKey = opt.Choices[0].Value
			break
		}
	}
	if dirGroupKey == "" {
		t.Fatal("missing assigned_directory_group choice")
	}

	createGroup := func(name string) string {
		t.Helper()
		out, err := groupSvc.Create(ctx, CreateInput{
			UserID:             owner.UserID,
			SessionID:          owner.ID,
			Name:               name,
			EndpointIDs:        []string{device},
			IdempotencyDigest:  testDigest("create-" + name),
			RequestFingerprint: testDigest("fp-" + name),
		})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return out.Group.ID
	}
	setAndEval := func(groupID string, rule Rule) {
		t.Helper()
		if err := groupSvc.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: groupID, Rule: rule}); err != nil {
			t.Fatalf("SetRule(%s): %v", groupID, err)
		}
		if _, _, err := groupSvc.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: groupID, TriggerKind: "on-demand"}); err != nil {
			t.Fatalf("Evaluate(%s): %v", groupID, err)
		}
	}

	// 1. Static group is eligible and NOT device-reported.
	staticID := createGroup("Static Eligible")
	if err := assignDeviceGroup(ctx, t, h, owner, target.UserID, staticID); err != nil {
		t.Fatalf("static group scope eligibility: %v", err)
	}
	staticDetail, err := groupSvc.Read(ctx, owner.UserID, owner.ID, staticID)
	if err != nil || staticDetail.Group.DeviceReportedMembership {
		t.Fatalf("static group DeviceReportedMembership = %v, err=%v; want false", staticDetail.Group.DeviceReportedMembership, err)
	}

	// 2. Directory group, department, and title predicates (including in an Any branch that matches via another branch) are ineligible.
	ops := "Ops"
	if _, err := metaSvc.SetDetails(ctx, owner, device, "seed-dept", devicemeta.DetailsInput{Department: &ops}); err != nil {
		t.Fatal(err)
	}
	dirCases := map[string]Rule{
		"directory-group":      predicateRule("assigned_directory_group", "present", dirGroupKey),
		"directory-department": predicateRule("assigned_directory_department", "equals", dept),
	}
	var ineligibleDirID string
	for name, rule := range dirCases {
		id := createGroup(name)
		setAndEval(id, rule)
		if err := assignDeviceGroup(ctx, t, h, owner, target.UserID, id); !errors.Is(err, access.ErrConflict) {
			t.Fatalf("SetAssignments(%s) = %v, want ErrConflict", name, err)
		}
		ineligibleDirID = id
	}
	anyOut, err := groupSvc.Create(ctx, CreateInput{
		UserID:             owner.UserID,
		SessionID:          owner.ID,
		Name:               "directory-title-any",
		EndpointIDs:        []string{},
		IdempotencyDigest:  testDigest("create-directory-title-any"),
		RequestFingerprint: testDigest("fp-directory-title-any"),
	})
	if err != nil {
		t.Fatal(err)
	}
	setAndEval(anyOut.Group.ID, Rule{
		Any: []Rule{
			predicateRule("department", "equals", "Ops"),
			predicateRule("assigned_directory_title", "contains", "engineer"),
		},
	})
	if err := assignDeviceGroup(ctx, t, h, owner, target.UserID, anyOut.Group.ID); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("SetAssignments(directory-title-any) = %v, want ErrConflict", err)
	}

	// 3. Missing dependency is refused at rule save and scope assignment; ineligible dependency propagates ineligibility.
	missingDepID := createGroup("Missing Dependency")
	if err := groupSvc.SetRule(ctx, SetRuleInput{
		UserID:    owner.UserID,
		SessionID: owner.ID,
		GroupID:   missingDepID,
		Rule:      predicateRule("device_group", "present", uuid.NewString()),
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetRule(missing dep) = %v, want ErrNotFound", err)
	}
	if err := assignDeviceGroup(ctx, t, h, owner, target.UserID, uuid.NewString()); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("SetAssignments(missing group) = %v, want ErrConflict", err)
	}
	ineligibleDepID := createGroup("Ineligible Dependency")
	setAndEval(ineligibleDepID, predicateRule("device_group", "present", ineligibleDirID))
	if err := assignDeviceGroup(ctx, t, h, owner, target.UserID, ineligibleDepID); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("SetAssignments(ineligible dep) = %v, want ErrConflict", err)
	}

	// 4. Device-reported fact flags DeviceReportedMembership directly and transitively.
	reportedDirectID := createGroup("Reported OS")
	setAndEval(reportedDirectID, predicateRule("os_version", "equals", "15.0"))
	reportedTransitiveID := createGroup("Transitive Reported")
	setAndEval(reportedTransitiveID, predicateRule("device_group", "present", reportedDirectID))
	for name, id := range map[string]string{"direct": reportedDirectID, "transitive": reportedTransitiveID} {
		detail, err := groupSvc.Read(ctx, owner.UserID, owner.ID, id)
		if err != nil || !detail.Group.DeviceReportedMembership {
			t.Fatalf("%s DeviceReportedMembership = %v, err=%v; want true", name, detail.Group.DeviceReportedMembership, err)
		}
	}

	// 5. Direct and indirect dependencies require fleet-wide access to edit facts/rules; unrestricted owner still edits freely.
	leafID := createGroup("Leaf Dept")
	setAndEval(leafID, predicateRule("department", "equals", "Ops"))
	leafDetail, err := groupSvc.Read(ctx, owner.UserID, owner.ID, leafID)
	if err != nil || leafDetail.Group.DeviceReportedMembership {
		t.Fatalf("server-authored leaf DeviceReportedMembership = %v, err=%v; want false", leafDetail.Group.DeviceReportedMembership, err)
	}
	parentID := createGroup("Parent Access")
	setAndEval(parentID, predicateRule("device_group", "present", leafID))
	if err := assignDeviceGroup(ctx, t, h, owner, admin.UserID, parentID); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("scope admin to parent group = %v, want ErrConflict", err)
	}
	if a := readGroupAssignment(ctx, t, h, admin.UserID).Assignments[0]; a.Role != authz.Admin || a.Scope.Kind != "fleet" {
		t.Fatalf("admin assignment after refused scope = %+v; want fleet-wide Admin", a)
	}
	scoped := seedGroupSession(ctx, t, h, "operator")
	testdb.AssignCustomRole(t, h, owner.UserID, scoped.UserID,
		string(authz.FleetRead), string(authz.FleetMetadataRead), string(authz.FleetMetadataManage),
		string(authz.DeviceGroupsRead), string(authz.DeviceGroupsManage))
	if err := assignDeviceGroup(ctx, t, h, owner, scoped.UserID, parentID); err != nil {
		t.Fatalf("scope custom role to parent group: %v", err)
	}

	// The scoped role can edit ordinary facts and rules, but not those deciding access indirectly.
	location, otherDept := "Office", "Sales"
	if _, err := metaSvc.SetDetails(ctx, scoped, device, "scoped-edit-location", devicemeta.DetailsInput{Department: &ops, Location: &location}); err != nil {
		t.Fatalf("scoped custom role editing ordinary fact on in-scope device: %v", err)
	}
	rule := predicateRule("department", "equals", otherDept)
	if err := groupSvc.SetRule(ctx, SetRuleInput{
		UserID:    scoped.UserID,
		SessionID: scoped.ID,
		GroupID:   missingDepID,
		Rule:      rule,
	}); err != nil {
		t.Fatalf("scoped custom role editing rule unrelated to access: %v", err)
	}
	if _, err := metaSvc.SetDetails(ctx, scoped, device, "scoped-edit-dept", devicemeta.DetailsInput{Department: &otherDept, Location: &location}); !errors.Is(err, devicemeta.ErrForbidden) {
		t.Fatalf("scoped custom role editing indirect access fact = %v, want ErrForbidden", err)
	}
	if err := groupSvc.SetRule(ctx, SetRuleInput{
		UserID:    scoped.UserID,
		SessionID: scoped.ID,
		GroupID:   leafID,
		Rule:      rule,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped custom role editing indirect access group rule = %v, want ErrForbidden", err)
	}

	// Fleet-wide owner keeps unrestricted editing of both the fact and the rule.
	if _, err := metaSvc.SetDetails(ctx, owner, device, "owner-edit-dept", devicemeta.DetailsInput{Department: &otherDept}); err != nil {
		t.Fatalf("fleet-wide owner editing indirect access fact: %v", err)
	}
	if err := groupSvc.SetRule(ctx, SetRuleInput{
		UserID:    owner.UserID,
		SessionID: owner.ID,
		GroupID:   leafID,
		Rule:      rule,
	}); err != nil {
		t.Fatalf("fleet-wide owner editing indirect access group rule: %v", err)
	}
}
