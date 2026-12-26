package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func (f deliveryFixture) limitUserToGroups(t *testing.T, userID string, groups ...uuid.UUID) {
	t.Helper()
	if err := rolefixture.SetScope(f.ctx, f.h.MigrationPool(), rolefixture.ScopeSpec{
		UserID:      uuid.MustParse(userID),
		Limited:     true,
		SetByUserID: uuid.NullUUID{UUID: uuid.MustParse(f.owner.UserID), Valid: true},
		GroupIDs:    groups,
	}); err != nil {
		t.Fatal(err)
	}
}

func (f deliveryFixture) setGroupMembers(t *testing.T, group uuid.UUID, enrolments ...uuid.UUID) {
	t.Helper()
	var rev int64
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT current_revision + 1 FROM device_groups WHERE id=$1`, group).Scan(&rev); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(group.String() + ":rev"))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 SELECT id,$2,name,$3,$4,clock_timestamp(),current_revision FROM device_groups WHERE id=$1`, group, rev, digest[:], f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE device_group_enrolment_membership_spans SET removed_revision=$2 WHERE group_id=$1 AND removed_revision > $2`, group, rev); err != nil {
		t.Fatal(err)
	}
	for _, enrolment := range enrolments {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,$2,$3)`, group, rev, enrolment); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, rev); err != nil {
		t.Fatal(err)
	}
}

func (f deliveryFixture) createExtraItem(t *testing.T, suffix string, approve bool) (uuid.UUID, pkgcatalogue.Revision) {
	t.Helper()
	input := pkgcatalogue.ItemInput{
		DisplayName:            "Scoped Tool " + suffix,
		InstallerIdentifier:    "com.example.scoped." + suffix + ".pkg",
		PublisherTeamID:        flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: "com.example.scoped." + suffix,
		TargetVersionField:     "CFBundleShortVersionString",
	}
	item, _, err := f.service.CreateItem(f.ctx, f.owner, input)
	if err != nil {
		t.Fatal(err)
	}
	itemID := uuid.MustParse(item.ID)
	raw := f.build(t, "trusted", func(p *flatpkgtest.Package) {
		p.Identifier = input.InstallerIdentifier
		p.BundleID = input.TargetBundleIdentifier
		p.ShortVersion = "1.0.0"
	})
	rev, _, err := f.service.AdmitRevision(f.ctx, f.owner, itemID, bytes.NewReader(raw), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if approve {
		digest := sha256.Sum256(raw)
		rev, err = f.service.ApproveRevision(f.ctx, f.owner, itemID, uuid.MustParse(rev.ID), digest)
		if err != nil {
			t.Fatal(err)
		}
	}
	return itemID, rev
}

func (f deliveryFixture) customSession(t *testing.T, name string, caps ...authz.Capability) auth.Session {
	t.Helper()
	roleID, sid := uuid.New(), uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, name+"-"+roleID.String()[:8], f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	for _, cap := range caps {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(cap)); err != nil {
			t.Fatal(err)
		}
	}
	userID, err := rolefixture.Create(f.ctx, f.h.MigrationPool(), rolefixture.RoleSpec{
		Role:         string(authz.Custom),
		CustomRoleID: uuid.NullUUID{UUID: roleID, Valid: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256([]byte("token:" + sid.String()))
	csrf := sha256.Sum256([]byte("csrf:" + sid.String()))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sid, userID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(f.ctx, t, f.h.MigrationPool(), sid)
	return auth.Session{ID: sid.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

// AC1 + AC2: Limited access lists only approved items assigned or offered to at
// least one visible Mac, filters device counts, revision/promotion history and
// Mac requests, hides absent and invisible items identically, deduplicates
// overlapping groups, and keeps catalogue edits and new assignments/offers
// fleet-wide.
func TestScopedPackageVisibilityCountsHistoryAndFleetEdits(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	visibleMac := f.mac(t, 8191)
	hiddenMac := f.mac(t, 8191)
	visibleGroupA := f.group(t, visibleMac)
	visibleGroupB := f.group(t, visibleMac)
	hiddenGroup := f.group(t, hiddenMac)

	limitedOp := session(f.ctx, t, f.h, "operator")
	f.limitUserToGroups(t, limitedOp.UserID, visibleGroupA, visibleGroupB)

	// f.item has approved rev1 (f.first) plus an unapproved rev2.
	unapprovedRevRaw := f.build(t, "trusted", func(p *flatpkgtest.Package) { p.ShortVersion = "2.0.0" })
	unapprovedRev, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(unapprovedRevRaw), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.promote(t, f.first)

	// Assign f.item to both overlapping visible groups AND the hidden group.
	assign(t, f, "group", visibleGroupA, pkgcatalogue.PolicyFixed, f.first.ID)
	assign(t, f, "group", visibleGroupB, pkgcatalogue.PolicyFixed, f.first.ID)
	assign(t, f, "group", hiddenGroup, pkgcatalogue.PolicyFixed, f.first.ID)

	// Hidden approved item assigned only to hiddenGroup.
	hiddenItemID, hiddenRev := f.createExtraItem(t, "hidden", true)
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, hiddenItemID, pkgcatalogue.AssignmentInput{
		TargetKind: "group", TargetID: hiddenGroup.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: hiddenRev.ID,
	}); err != nil {
		t.Fatal(err)
	}
	// Unapproved item with no approved revision.
	unapprovedItemID, _ := f.createExtraItem(t, "draft", false)

	// The active revision is not the fixed revision assigned to this Operator.
	other := f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion = "3.0.0" })
	f.promote(t, other)

	// AC1: SearchCatalogue lists only f.item once.
	cat, err := f.service.ReadCatalogue(f.ctx, limitedOp)
	if err != nil {
		t.Fatalf("limited ReadCatalogue: %v", err)
	}
	if len(cat.Items) != 1 || cat.Items[0].ID != f.item.String() || cat.Items[0].ActiveRevision != nil {
		t.Fatalf("limited catalogue = %+v, want [%s] only", cat.Items, f.item)
	}

	// AC1: ReadItem hides unapproved revisions for limited access.
	detail, err := f.service.ReadItem(f.ctx, limitedOp, f.item, nil)
	if err != nil {
		t.Fatalf("limited ReadItem: %v", err)
	}
	if detail.Item.ActiveRevision != nil || len(detail.Promotions) != 1 || detail.Promotions[0].RevisionID != f.first.ID {
		t.Fatalf("unexpected active revision or promotion history: %+v, %+v", detail.Item.ActiveRevision, detail.Promotions)
	}
	if len(detail.Revisions) != 1 || detail.Revisions[0].ID != f.first.ID || detail.Revisions[0].ID == unapprovedRev.ID {
		t.Fatalf("limited ReadItem revisions = %+v, want only approved rev %s", detail.Revisions, f.first.ID)
	}

	// AC1: Hidden item and absent item return identical ErrNotFound across reads.
	for _, hidden := range []uuid.UUID{hiddenItemID, unapprovedItemID, uuid.New()} {
		if _, err := f.service.ReadItem(f.ctx, limitedOp, hidden, nil); !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Errorf("ReadItem(%s) = %v, want ErrNotFound", hidden, err)
		}
		if _, err := f.service.ReadAssignmentStatus(f.ctx, limitedOp, hidden, ""); !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Errorf("ReadAssignmentStatus(%s) = %v, want ErrNotFound", hidden, err)
		}
		if _, err := f.service.ReadMacRequests(f.ctx, limitedOp, hidden); !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Errorf("ReadMacRequests(%s) = %v, want ErrNotFound", hidden, err)
		}
	}

	// AC1 + AC2: ReadAssignmentStatus filters to visible Macs and deduplicates overlapping groups.
	status, err := f.service.ReadAssignmentStatus(f.ctx, limitedOp, f.item, "")
	if err != nil {
		t.Fatalf("limited ReadAssignmentStatus: %v", err)
	}
	if len(status.Targets) != 1 || status.Targets[0].EnrolmentID != visibleMac.String() {
		t.Fatalf("limited assignment status targets = %+v, want [%s] once", status.Targets, visibleMac)
	}

	// AC2: Catalogue edits, new assignments and new offers stay fleet-wide.
	if _, _, err := f.service.SetAssignment(f.ctx, limitedOp, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: visibleMac.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID,
	}); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Errorf("limited SetAssignment = %v, want ErrForbidden", err)
	}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, limitedOp, f.item, pkgcatalogue.OfferInput{
		GroupID: visibleGroupA.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired,
	}); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Errorf("limited SetSelfServiceOffer = %v, want ErrForbidden", err)
	}
	if _, err := f.service.RenameItem(f.ctx, limitedOp, f.item, "Renamed"); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Errorf("limited RenameItem = %v, want ErrForbidden", err)
	}
	if _, _, err := f.service.CreateItem(f.ctx, limitedOp, pkgcatalogue.ItemInput{
		DisplayName: "Blocked", InstallerIdentifier: "com.example.blocked.pkg", PublisherTeamID: flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: "com.example.blocked", TargetVersionField: "CFBundleShortVersionString",
	}); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Errorf("limited CreateItem = %v, want ErrForbidden", err)
	}
}

func TestScopedPackageReplayUsesOriginalRevisionAfterPromotion(t *testing.T) {
	for _, mode := range []string{"queued", "waiting-for-script"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			if mode == "waiting-for-script" {
				f.attach(t, &scriptChoice{f.script(t, "Prepare package", "root"), 1}, nil)
				f.reportRunner(t)
			}
			who := session(f.ctx, t, f.h, "operator")
			scope := f.group(t, f.enrolment)
			f.limitUserToGroups(t, who.UserID, scope)
			f.promote(t, f.first)
			assignment := assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
			install := func() (appinstall.Delivery, error) {
				return f.service.InstallOnMac(f.ctx, who, f.enrolment, f.item, uuid.Nil, "replay-promoted-selection")
			}
			original, err := install()
			if err != nil || original.ID == "" || original.ExpectedVersion != f.first.TargetVersion || (original.State == appinstall.StateWaitingForScript) != (mode == "waiting-for-script") {
				t.Fatalf("original selection: state %q, version %q, err %v", original.State, original.ExpectedVersion, err)
			}
			other := f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion = "2.0.0" })
			f.promote(t, other)
			replay, err := install()
			if err != nil {
				t.Fatalf("replay after promotion with original assignment still live: %v", err)
			}
			want, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(replay)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("replay changed the original receipt: %v", err)
			}

			// Membership and package coverage are independent: remove only the former.
			f.setGroupMembers(t, scope)
			if got, err := install(); got.ID != "" || (!errors.Is(err, pkgcatalogue.ErrNotFound) && !errors.Is(err, appinstall.ErrForbidden)) {
				t.Fatalf("replay outside scope: returned receipt=%t, err=%v", got.ID != "", err)
			}
			f.setGroupMembers(t, scope, f.enrolment)
			if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
				GroupID: scope.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: other.ID, Approval: pkgcatalogue.ApprovalRequired,
			}); err != nil {
				t.Fatal(err)
			}
			if got, err := install(); got.ID != "" || !errors.Is(err, pkgcatalogue.ErrForbidden) {
				t.Fatalf("replay with only the promoted revision offered: returned receipt=%t, err=%v", got.ID != "", err)
			}
		})
	}
}

func TestScopedPackageCommandRechecksOfferBeforeFirstSend(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	who := session(f.ctx, t, f.h, "operator")
	mac := f.mac(t, 8191)
	group := f.group(t, mac)
	f.limitUserToGroups(t, who.UserID, group)
	input := pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired}
	queue := func(key string) uuid.UUID {
		t.Helper()
		offer, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.InstallOnMac(f.ctx, who, mac, f.item, uuid.MustParse(f.first.ID), key); err != nil {
			t.Fatal(err)
		}
		return uuid.MustParse(offer.ID)
	}
	id := queue("withdraw-before-send")
	// A new fleet-wide read grant cannot replace the offer at first send.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO access_assignments(user_id,role,limited) VALUES($1,'auditor',false)`, who.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, id); err != nil {
		t.Fatal(err)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, mac, command.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("withdrawn offer: poll produced %+v, %v", reply.Command, err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstallEnterpriseApplication' AND q.state='cancelled'`, mac); n != 1 {
		t.Fatalf("cancelled installs = %d, want 1", n)
	}
	queue("offer-live-at-first-send")
	f.sent(t, mac)
}

// AC1 + AC2 + AC3 + 06 handoff: withdrawing an offer between install and
// handoff closes the pending Mac request with offer-ended (and moving the Mac
// out of scope closes with scope-ended) with access.delivery.decision audit
// evidence, no work handed out, and package-step approval kept separate from
// manual script approval.
func TestScopedPackageOfferEndedScopeEndedScriptApprovalAndOutputScope(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	preScript := f.script(t, "Prepare package", "root")
	f.attach(t, &scriptChoice{preScript, 1}, nil)
	f.reportRunner(t)

	// Second Mac outside the limited Operator's scope for output/history isolation.
	hiddenMac := f.mac(t, 8191)
	visibleGroup := f.group(t, f.enrolment)
	limitedOp := session(f.ctx, t, f.h, "operator")
	f.limitUserToGroups(t, limitedOp.UserID, visibleGroup)

	offer, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: visibleGroup.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired,
	})
	if err != nil {
		t.Fatal(err)
	}

	// AC3: Package-step approval is separate from manual script approval:
	// zero managed_script_assignments rows exist, yet the limited Operator can
	// start the offered package install and its pre-install step is queued.
	if got := f.count(t, `SELECT count(*) FROM managed_script_assignments WHERE script_id=$1`, preScript); got != 0 {
		t.Fatalf("managed_script_assignments count = %d, want 0", got)
	}
	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, f.enrolment, f.item, uuid.MustParse(f.first.ID), "scoped-preinstall-offer-ended"); err != nil {
		t.Fatalf("limited Operator offered install with package script: %v", err)
	}

	// Withdraw the offer before the Mac collects the script.
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	if payload := f.collect(t); len(payload.Entries) != 0 {
		t.Fatalf("Mac collected %d script entries after offer withdrawal, want 0", len(payload.Entries))
	}
	f.sweepOnce(t)
	if got := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_mac_requests WHERE item_id=$1 AND enrolment_id=$2 AND closed_reason='offer-ended'`, f.item, f.enrolment); got != 1 {
		t.Fatalf("mac_requests closed with offer-ended = %d, want 1", got)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='access.delivery.decision' AND data->>'reason'='offer-ended'`); got != 1 {
		t.Fatalf("access.delivery.decision offer-ended audit rows = %d, want 1", got)
	}
	// Retry after offer withdrawal is refused.
	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, f.enrolment, f.item, uuid.MustParse(f.first.ID), "scoped-retry-after-offer-ended"); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("retry after offer withdrawal = %v, want ErrNotFound", err)
	}

	// Re-offer, start a new install, then move the Mac out of the Operator's group -> closes with scope-ended.
	offer2, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: visibleGroup.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, f.enrolment, f.item, uuid.MustParse(f.first.ID), "scoped-preinstall-scope-ended"); err != nil {
		t.Fatalf("second offered install: %v", err)
	}
	f.setGroupMembers(t, visibleGroup) // Mac moved out of group
	if payload := f.collect(t); len(payload.Entries) != 0 {
		t.Fatalf("Mac collected %d script entries after group move, want 0", len(payload.Entries))
	}
	f.sweepOnce(t)
	if got := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_mac_requests WHERE item_id=$1 AND enrolment_id=$2 AND closed_reason='scope-ended'`, f.item, f.enrolment); got != 1 {
		t.Fatalf("mac_requests closed with scope-ended = %d, want 1", got)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='access.delivery.decision' AND data->>'reason'='scope-ended'`); got != 1 {
		t.Fatalf("access.delivery.decision scope-ended audit rows = %d, want 1", got)
	}
	// Move Mac back into group, run the pre-install script and verify output scope (AC3).
	f.setGroupMembers(t, visibleGroup, f.enrolment)
	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, f.enrolment, f.item, uuid.MustParse(f.first.ID), "scoped-preinstall-output"); err != nil {
		t.Fatalf("third offered install: %v", err)
	}
	payload, entry := f.entry(t, pkgcatalogue.StagePreInstall)
	f.report(t, payload, entry, 0)
	var stepID uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_package_catalogue_script_steps WHERE request_id=$1`, entry.EntryID).Scan(&stepID); err != nil {
		t.Fatal(err)
	}

	// Limited Operator (holds fleet.read + scripts.run) sees permitted output on their offered Mac.
	if out, err := f.service.ReadScriptOutput(f.ctx, limitedOp, f.item, stepID); err != nil || out.StepID != stepID.String() {
		t.Fatalf("limitedOp ReadScriptOutput = %+v, %v, want output", out, err)
	}
	// A different limited Operator scoped only to hiddenMac cannot see this step's output.
	otherGroup := f.group(t, hiddenMac)
	otherOp := session(f.ctx, t, f.h, "operator")
	f.limitUserToGroups(t, otherOp.UserID, otherGroup)
	if _, err := f.service.ReadScriptOutput(f.ctx, otherOp, f.item, stepID); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("out-of-scope limitedOp ReadScriptOutput = %v, want ErrNotFound", err)
	}
	// Withdrawing the offer hides output even when the Mac stays visible.
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer2.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.ReadScriptOutput(f.ctx, limitedOp, f.item, stepID); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("ReadScriptOutput after offer withdrawal = %v, want ErrNotFound", err)
	}

	// AC3: Revising the script stops exact package-step approval even if a
	// manual script assignment exists. First sweep closes the open request on
	// f.enrolment because the offer was withdrawn before package delivery.
	f.sweepOnce(t)
	f.revise(t, preScript, "Prepare package", "root", 2)
	if _, err := f.service.InstallOnMac(f.ctx, f.owner, f.enrolment, f.item, uuid.MustParse(f.first.ID), "stale-package-script"); !errors.Is(err, pkgcatalogue.ErrScriptApproval) {
		t.Fatalf("install with revised package script = %v, want ErrScriptApproval", err)
	}
}

// AC2 + AC3: RetryDeliveries rejects a mixed selection without changing
// anything and rechecks package rights (operations.create + fleet.read) and
// target coverage on retry.
func TestScopedRetryDeliveriesMixedSelectionChangesNothingAndRechecksRights(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	visibleMac := f.mac(t, 8191)
	hiddenMac := f.mac(t, 8191)
	visibleGroup := f.group(t, visibleMac)
	hiddenGroup := f.group(t, hiddenMac)

	limitedOp := session(f.ctx, t, f.h, "operator")
	f.limitUserToGroups(t, limitedOp.UserID, visibleGroup)

	// Exhaust attempts on both visibleMac and hiddenMac via one group assignment each.
	visAssign, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "group", TargetID: visibleGroup.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	assign(t, f, "group", hiddenGroup, pkgcatalogue.PolicyFixed, f.first.ID)

	f.reconcile(t)
	f.answerInventory(t, visibleMac, apps())
	f.answerInventory(t, hiddenMac, apps())
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for range limits.AssignmentAttempts {
		f.reconcile(t)
		f.failInstall(t, visibleMac)
		f.failInstall(t, hiddenMac)
		f.reconcile(t)
		f.freshAbsence(t, visibleMac)
		f.freshAbsence(t, hiddenMac)
	}
	exhaust := func(e uuid.UUID) uuid.UUID {
		t.Helper()
		got := f.target(t, e)
		if !got.Retryable || got.LatestAttempt == nil {
			t.Fatalf("expected retryable target for %s, got %+v", e, got)
		}
		return uuid.MustParse(got.LatestAttempt.Delivery.ID)
	}
	visDelivery := exhaust(visibleMac)
	hiddenDelivery := exhaust(hiddenMac)

	// Mixed selection [visible, hidden] changes NOTHING.
	if reset, err := f.service.RetryDeliveries(f.ctx, limitedOp, f.item, uuid.MustParse(visAssign.ID), []uuid.UUID{visDelivery, hiddenDelivery}); err == nil || reset != 0 {
		t.Fatalf("mixed RetryDeliveries = (%d, %v), want (0, error)", reset, err)
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_delivery_attempts WHERE retry_reset`); got != 0 {
		t.Fatalf("mixed RetryDeliveries set retry_reset on %d rows, want 0", got)
	}

	// Custom role holding operations.create without fleet.read is refused on retry (AC3).
	noFleetRead := f.customSession(t, "ops-without-fleet", authz.OperationsRead, authz.OperationsCreate)
	if _, err := f.service.RetryDeliveries(f.ctx, noFleetRead, f.item, uuid.Nil, []uuid.UUID{visDelivery}); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("RetryDeliveries without fleet.read = %v, want ErrForbidden", err)
	}

	// Single permitted retry succeeds for the limited Operator.
	if reset, err := f.service.RetryDeliveries(f.ctx, limitedOp, f.item, uuid.Nil, []uuid.UUID{visDelivery}); err != nil || reset != 1 {
		t.Fatalf("permitted RetryDeliveries = (%d, %v), want (1, nil)", reset, err)
	}
}

// AC4: With no offer or assignment, Owner, Admin and fleet-wide Operator each
// install an approved package on one Mac, while a limited Operator cannot.
// Repeat with an unapproved package and refuse all four. With a fleet-wide read
// role and a limited install role, still require an offer or assignment.
func TestPackageInstallRoleMatrixApprovalAndMixedReadInstallRoles(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	ownerMac := f.mac(t, 8191)
	adminMac := f.mac(t, 8191)
	fleetOpMac := f.mac(t, 8191)
	limitedOpMac := f.mac(t, 8191)

	admin := session(f.ctx, t, f.h, "admin")
	fleetOp := session(f.ctx, t, f.h, "operator")
	limitedOp := session(f.ctx, t, f.h, "operator")
	limitedGroup := f.group(t, limitedOpMac)
	f.limitUserToGroups(t, limitedOp.UserID, limitedGroup)

	// Approved package, NO offer and NO assignment: Owner, Admin, fleet-wide Operator succeed.
	for _, tc := range []struct {
		name string
		who  auth.Session
		mac  uuid.UUID
	}{
		{"owner", f.owner, ownerMac},
		{"admin", admin, adminMac},
		{"fleet-wide-operator", fleetOp, fleetOpMac},
	} {
		if _, err := f.service.InstallOnMac(f.ctx, tc.who, tc.mac, f.item, uuid.MustParse(f.first.ID), "ac4-approved-"+tc.name); err != nil {
			t.Fatalf("%s install approved without offer/assignment: %v", tc.name, err)
		}
	}
	// Limited Operator cannot install without an offer or assignment.
	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, limitedOpMac, f.item, uuid.MustParse(f.first.ID), "ac4-approved-limited"); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("limited operator install approved without offer/assignment = %v, want ErrNotFound", err)
	}

	// Unapproved package: refuse ALL FOUR.
	unapprovedItem, unapprovedRev := f.createExtraItem(t, "ac4-unapproved", false)
	for _, tc := range []struct {
		name string
		who  auth.Session
		mac  uuid.UUID
	}{
		{"owner", f.owner, ownerMac},
		{"admin", admin, adminMac},
		{"fleet-wide-operator", fleetOp, fleetOpMac},
		{"limited-operator", limitedOp, limitedOpMac},
	} {
		if _, err := f.service.InstallOnMac(f.ctx, tc.who, tc.mac, unapprovedItem, uuid.MustParse(unapprovedRev.ID), "ac4-unapproved-"+tc.name); err == nil {
			t.Fatalf("%s installed unapproved package, want refusal", tc.name)
		}
	}

	// AC4: Fleet-wide read role (Auditor) + limited install role (Operator in
	// limitedGroup) on the same actor still requires an offer or assignment.
	// Exercise the actor-level check with the same persisted grants as the session.
	personID := uuid.MustParse(limitedOp.UserID)
	var auditorAssignment, limitedOperatorAssignment uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM access_assignments WHERE user_id=$1 AND role='operator'`, personID).Scan(&limitedOperatorAssignment); err != nil {
		t.Fatal(err)
	}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `INSERT INTO access_assignments(user_id,role,limited) VALUES($1,'auditor',false) RETURNING id`, personID).Scan(&auditorAssignment); err != nil {
		t.Fatal(err)
	}

	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, limitedOpMac, f.item, uuid.MustParse(f.first.ID), "mixed-read-limited-install"); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("mixed session without offer or assignment = %v, want ErrNotFound", err)
	}
	fleetReadLimitedInstall := auth.Actor{
		Principal: auth.Principal{
			UserID: personID,
			Assignments: []auth.Assignment{
				{ID: auditorAssignment, Role: authz.Auditor, Capabilities: authz.Preset(authz.Auditor), Limited: false},
				{ID: limitedOperatorAssignment, Role: authz.Operator, Capabilities: authz.Preset(authz.Operator), Limited: true},
			},
		},
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()

	// Without an offer or assignment, must still be refused.
	if err := pkgcatalogue.AuthorizeInstallForActorForTest(f.ctx, tx, fleetReadLimitedInstall, f.item, uuid.MustParse(f.first.ID), limitedOpMac); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("fleet-wide read + limited install without offer/assignment = %v, want ErrNotFound", err)
	}
	_ = tx.Rollback(f.ctx)

	// Once an approved offer covers limitedOpMac, the exact same actor is permitted.
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: limitedGroup.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired,
	}); err != nil {
		t.Fatal(err)
	}
	tx2, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx2.Rollback(f.ctx) }()
	if err := pkgcatalogue.AuthorizeInstallForActorForTest(f.ctx, tx2, fleetReadLimitedInstall, f.item, uuid.MustParse(f.first.ID), limitedOpMac); err != nil {
		t.Fatalf("fleet-wide read + limited install with live offer = %v, want nil", err)
	}
}
