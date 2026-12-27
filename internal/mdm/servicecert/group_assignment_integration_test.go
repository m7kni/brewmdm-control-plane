package servicecert_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const groupCertSlug = "lab-network"

func testCertificateGroup(t *testing.T, f *fixture, name string, members ...uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, id, name, f.owner.UserID); err != nil {
			return err
		}
		return writeCertificateMembers(tx, f, id, 1, members)
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func setCertificateMembers(t *testing.T, f *fixture, group uuid.UUID, revision int64, members ...uuid.UUID) {
	t.Helper()
	err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return writeCertificateMembers(tx, f, group, revision, members)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func writeCertificateMembers(tx pgx.Tx, f *fixture, group uuid.UUID, revision int64, members []uuid.UUID) error {
	digest := groups.MembershipDigest(nil, members)
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 VALUES($1,$2,'Certificate targets',$3,$4,clock_timestamp(),NULLIF($2::bigint-1,0))`, group, revision, digest[:], f.owner.UserID); err != nil {
		return err
	}
	if _, err := tx.Exec(f.ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, group, revision); err != nil {
		return err
	}
	for _, member := range members {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,$2,$3)`, group, revision, member); err != nil {
			return err
		}
	}
	_, err := tx.Exec(f.ctx, `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, revision)
	return err
}

func seedCertificateDeviceName(t *testing.T, f *fixture, device uuid.UUID, name string) {
	t.Helper()
	pool := f.h.ApplicationPool()
	command := uuid.New()
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES($1,$2,'DeviceInformation',$3,clock_timestamp()+interval '1 day')`, command, uuid.NewString(), []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
 VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/DeviceName',to_jsonb($3::text),clock_timestamp())`, device, command, name); err != nil {
		t.Fatal(err)
	}
}

func checkNoGroupCertificateCommand(t *testing.T, f *fixture, device uuid.UUID) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, device, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("expected Idle, got command=%t, error=%v", reply.Command != nil, err)
	}
}

func TestGroupCertificateMembershipRetriesFirstInstallAndWithdraws(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "scoped-mac", "macos", "Mac", "macOS")
	late := f.enrol(t, "late-mac", "macos", "Mac", "macOS")
	const name = "Fixture reception Mac"
	seedCertificateDeviceName(t, f, mac, name)
	first := testCertificateGroup(t, f, "Reception", mac)
	second := testCertificateGroup(t, f, "Lab", mac)
	input := servicecert.Input{Settings: settings(), Challenge: []byte(canary), GroupIDs: []string{first.String(), second.String()}}
	input.SoleManagementRoute = false
	saved, err := f.service.Save(f.ctx, f.owner, groupCertSlug, input)
	if err != nil || saved.GroupAssignment == nil || saved.GroupAssignment.Revision != 1 || !slices.Equal(saved.GroupAssignment.GroupIDs, input.GroupIDs) {
		t.Fatalf("published revision = %+v, %v", saved.GroupAssignment, err)
	}
	// An unpublished draft must not cause a group rollout.
	draft := servicecert.Input{Settings: input.Settings}
	draft.DisplayName = "Unpublished draft"
	if edited, err := f.service.Save(f.ctx, f.owner, groupCertSlug, draft); err != nil || edited.Revision != 2 || edited.GroupAssignment == nil || edited.GroupAssignment.Revision != 1 {
		t.Fatalf("draft changed published revision: %+v, %v", edited.GroupAssignment, err)
	}
	if got := f.state(t, mac); got.DeviceName != name || got.Revision != 1 || got.Generation != 0 || got.State != servicecert.StateAwaitingInstall {
		t.Fatalf("initial roster = %+v", got)
	}
	if got := f.reconcile(t); got != 1 {
		t.Fatalf("overlapping groups queued %d commands, want one", got)
	}
	command, _ := f.deliver(t, mac)
	f.result(t, mac, command, "Error")
	if got := f.state(t, mac); got.DeviceName != name || got.State != servicecert.StateInstallFailed || got.NextRetryAt == nil || got.ObservedAt == nil || got.InstalledAt != nil {
		t.Fatalf("named first-install failure = %+v", got)
	}
	if got := f.reconcile(t); got != 0 {
		t.Fatalf("requeued %d commands before the retry interval", got)
	}
	f.age(t, "2 hours")
	setCertificateMembers(t, f, first, 2, late)
	if got := f.reconcile(t); got != 2 {
		t.Fatalf("expected a late join and a retry, queued %d", got)
	}
	retry, _ := f.deliver(t, mac)
	if retry == command {
		t.Fatal("retry must have a new command UUID")
	}
	f.result(t, mac, retry, "Acknowledged")
	if got := f.state(t, mac); got.DeviceName != name || got.State != servicecert.StateInstalled || got.RenewalDueAt == nil {
		t.Fatalf("named installed state = %+v", got)
	}

	setCertificateMembers(t, f, first, 3)
	setCertificateMembers(t, f, second, 2)
	checkNoGroupCertificateCommand(t, f, late) // Unsent install has left scope.
	if got := f.reconcile(t); got != 1 {
		t.Fatalf("expected removal only for the installed Mac, queued %d", got)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, mac, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "RemoveProfile" {
		t.Fatalf("expected RemoveProfile: command present=%t, error=%v", reply.Command != nil, err)
	}
	var removal struct {
		Command struct {
			Identifier string `plist:"Identifier"`
		} `plist:"Command"`
	}
	if err := plist.Unmarshal(reply.Body, &removal); err != nil || removal.Command.Identifier != servicecert.ProfileIdentifier(groupCertSlug) {
		t.Fatal("removal did not use the reserved profile identifier")
	}
	f.result(t, mac, reply.Command.UUID, "Acknowledged")
	if got := f.state(t, mac); got.State != servicecert.StateWithdrawn || got.InstalledAt != nil || got.RevokedAt != nil {
		t.Fatalf("removal is not a revocation: %+v", got)
	}

	// A command already sent can be acknowledged after the device leaves.
	setCertificateMembers(t, f, first, 4, mac)
	if got := f.reconcile(t); got != 1 {
		t.Fatalf("returning Mac should reinstall: queued %d", got)
	}
	sent, _ := f.deliver(t, mac)
	setCertificateMembers(t, f, first, 5)
	checkNoGroupCertificateCommand(t, f, mac)
	if got := f.reconcile(t); got != 0 {
		t.Fatalf("unexpected removal before install acknowledgement: queued %d", got)
	}
	f.result(t, mac, sent, "Acknowledged")
	if got := f.reconcile(t); got != 1 || f.state(t, mac).State != servicecert.StateWithdrawalPending {
		t.Fatalf("late acknowledgement should trigger removal, queued %d", got)
	}
}

func TestGroupCertificateRejoinRenewsAndRevocationStopsRetry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "returning-mac", "macos", "Mac", "macOS")
	const name = "Fixture renewal Mac"
	seedCertificateDeviceName(t, f, mac, name)
	group := testCertificateGroup(t, f, "Renewal", mac)
	input := servicecert.Input{Settings: settings(), GroupIDs: []string{group.String()}}
	input.SoleManagementRoute = false
	operator := f.session(t, authz.Operator)
	unauthorised := input
	unauthorised.Challenge = []byte(canary)
	if _, err := f.service.Save(f.ctx, operator, groupCertSlug, unauthorised); !errors.Is(err, servicecert.ErrForbidden) {
		t.Fatalf("non-Owner publication returned %v", err)
	}
	input.Challenge = []byte(canary)
	if _, err := f.service.Save(f.ctx, f.owner, groupCertSlug, input); err != nil {
		t.Fatal(err)
	}
	if got := f.reconcile(t); got != 1 {
		t.Fatalf("queued %d installs, want one", got)
	}
	command, original := f.deliver(t, mac)
	f.result(t, mac, command, "Acknowledged")
	f.reconcile(t)
	f.age(t, "80 days")
	setCertificateMembers(t, f, group, 2)
	if got := f.reconcile(t); got != 1 || f.state(t, mac).State != servicecert.StateWithdrawalPending {
		t.Fatalf("leaving scope should queue only removal; queued %d", got)
	}
	setCertificateMembers(t, f, group, 3, mac)
	checkNoGroupCertificateCommand(t, f, mac) // Rejoin before removal is sent.
	if got := f.state(t, mac); got.DeviceName != name || got.State != servicecert.StateRenewalDue || got.NextRetryAt != nil {
		t.Fatalf("rejoined certificate should be due, not failed removal: %+v", got)
	}
	if got := f.reconcile(t); got != 1 {
		t.Fatalf("rejoined installed certificate did not renew: queued %d", got)
	}
	if got := f.state(t, mac); got.DeviceName != name || got.State != servicecert.StateRenewalPending || got.InstalledAt == nil {
		t.Fatalf("pending renewal did not retain named install: %+v", got)
	}
	renewal, replacement := f.deliver(t, mac)
	if replacement.PayloadIdentifier != original.PayloadIdentifier {
		t.Fatal("renewal must replace the same profile in place")
	}
	f.result(t, mac, renewal, "Error")
	if got := f.state(t, mac); got.DeviceName != name || got.State != servicecert.StateRenewalFailed || got.NextRetryAt == nil {
		t.Fatalf("named renewal failure = %+v", got)
	}
	if _, err := f.service.Revoke(f.ctx, operator, groupCertSlug, mac.String()); !errors.Is(err, servicecert.ErrForbidden) {
		t.Fatalf("non-Owner revocation returned %v", err)
	}
	if got, err := f.service.Revoke(f.ctx, f.owner, groupCertSlug, mac.String()); err != nil || got.DeviceName != name || got.State != servicecert.StateRevoked {
		t.Fatalf("Owner revocation = %+v, %v", got, err)
	}
	f.age(t, "2 hours")
	if got := f.reconcile(t); got != 0 {
		t.Fatalf("revoked group member received %d commands", got)
	}
}

func TestGroupCertificateKeepsSoleManagementRoute(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "sole-route-mac", "macos", "Mac", "macOS")
	group := testCertificateGroup(t, f, "Only route", mac)
	input := servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true, GroupIDs: []string{group.String()}}
	if _, err := f.service.Save(f.ctx, f.owner, groupCertSlug, input); err != nil {
		t.Fatal(err)
	}
	if got := f.reconcile(t); got != 1 {
		t.Fatalf("queued %d installs, want one", got)
	}
	command, _ := f.deliver(t, mac)
	f.result(t, mac, command, "Acknowledged")
	input.GroupIDs, input.Challenge = []string{}, nil
	if saved, err := f.service.Save(f.ctx, f.owner, groupCertSlug, input); err != nil || saved.GroupAssignment == nil || len(saved.GroupAssignment.GroupIDs) != 0 {
		t.Fatalf("clear scope = %+v, %v", saved.GroupAssignment, err)
	}
	if got := f.reconcile(t); got != 0 {
		t.Fatalf("clearing scope queued %d commands to the sole management route", got)
	}
	if got := f.state(t, mac); got.State != servicecert.StateWithdrawalHeld || got.InstalledAt == nil {
		t.Fatalf("sole management route should be held: %+v", got)
	}
}

func hasPendingServiceCertificateDelivery(t *testing.T, f *fixture, enrolment uuid.UUID, reason, groupAction string) bool {
	t.Helper()
	var exists bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_service_certificate_deliveries
 WHERE enrolment_id=$1 AND reason=$2 AND group_action IS NOT DISTINCT FROM NULLIF($3,'') AND outcome='pending')`,
		enrolment, reason, groupAction).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

func TestGroupCertificateReconcileErrorDoesNotSkipManualRenewals(t *testing.T) {
	t.Parallel()
	t.Run("per-target group reconcile error", func(t *testing.T) {
		f := newFixture(t)
		manualMac := f.enrol(t, "manual-renewal-mac", "macos", "Mac", "macOS")
		macA := f.enrol(t, "group-alpha-mac", "macos", "Mac", "macOS")
		macB := f.enrol(t, "group-beta-mac", "macos", "Mac", "macOS")

		plain := settings()
		plain.SoleManagementRoute = false
		if _, err := f.service.Save(f.ctx, f.owner, "manual-network", servicecert.Input{
			Settings:  plain,
			Challenge: []byte(canary),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Deliver(f.ctx, f.owner, "manual-network", manualMac.String(), false); err != nil {
			t.Fatal(err)
		}
		initial, _ := f.deliver(t, manualMac)
		f.result(t, manualMac, initial, "Acknowledged")
		if got := f.reconcile(t); got != 0 {
			t.Fatalf("initial settle queued %d commands, want 0", got)
		}
		f.age(t, "77 days")

		groupA := testCertificateGroup(t, f, "Group Alpha", macA)
		groupB := testCertificateGroup(t, f, "Group Beta", macB)
		alpha, err := f.service.Save(f.ctx, f.owner, "group-alpha", servicecert.Input{
			Settings:  plain,
			Challenge: []byte(canary),
			GroupIDs:  []string{groupA.String()},
		})
		if err != nil {
			t.Fatal(err)
		}
		beta, err := f.service.Save(f.ctx, f.owner, "group-beta", servicecert.Input{
			Settings:  plain,
			Challenge: []byte(canary),
			GroupIDs:  []string{groupB.String()},
		})
		if err != nil {
			t.Fatal(err)
		}

		// dueGroupActions orders ties by configuration_id ASC: break the earlier
		// configuration so the healthy group target and manual renewal both follow it.
		brokenConfigID, brokenMac, healthyMac := alpha.ID, macA, macB
		if beta.ID < alpha.ID {
			brokenConfigID, brokenMac, healthyMac = beta.ID, macB, macA
		}
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_certificate_revisions SET settings=settings||'{"unexpectedField":true}'::jsonb WHERE configuration_id=$1 AND revision=1`, brokenConfigID); err != nil {
			t.Fatal(err)
		}

		queued, err := f.service.Reconcile(f.ctx)
		if !errors.Is(err, servicecert.ErrUnavailable) {
			t.Fatalf("Reconcile error = %v, want %v", err, servicecert.ErrUnavailable)
		}
		if queued != 2 {
			t.Fatalf("Reconcile queued = %d, want 2 (healthy group install and manual renewal)", queued)
		}
		if !hasPendingServiceCertificateDelivery(t, f, manualMac, "renewal", "") {
			t.Fatal("manual renewal was skipped after group reconcile error")
		}
		if !hasPendingServiceCertificateDelivery(t, f, healthyMac, "install", "install") {
			t.Fatal("healthy group install was skipped after an earlier group reconcile error")
		}
		var brokenDeliveries int
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1`, brokenMac).Scan(&brokenDeliveries); err != nil {
			t.Fatal(err)
		}
		if brokenDeliveries != 0 {
			t.Fatalf("broken group target deliveries = %d, want 0", brokenDeliveries)
		}

		renewalCmd, _ := f.deliver(t, manualMac)
		f.result(t, manualMac, renewalCmd, "Acknowledged")
		groupCmd, _ := f.deliver(t, healthyMac)
		f.result(t, healthyMac, groupCmd, "Acknowledged")
	})

	t.Run("group scan query error", func(t *testing.T) {
		f := newFixture(t)
		manualMac := f.enrol(t, "manual-scan-mac", "macos", "Mac", "macOS")
		departedMac := f.enrol(t, "departed-scan-mac", "macos", "Mac", "macOS")
		soleMac := f.enrol(t, "sole-scan-mac", "macos", "Mac", "macOS")

		plain := settings()
		plain.SoleManagementRoute = false
		if _, err := f.service.Save(f.ctx, f.owner, "manual-scan", servicecert.Input{
			Settings:  plain,
			Challenge: []byte(canary),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Deliver(f.ctx, f.owner, "manual-scan", manualMac.String(), false); err != nil {
			t.Fatal(err)
		}
		manualCmd, _ := f.deliver(t, manualMac)
		f.result(t, manualMac, manualCmd, "Acknowledged")

		departedGroup := testCertificateGroup(t, f, "Departed Group", departedMac)
		if _, err := f.service.Save(f.ctx, f.owner, "departed-group", servicecert.Input{
			Settings:  plain,
			Challenge: []byte(canary),
			GroupIDs:  []string{departedGroup.String()},
		}); err != nil {
			t.Fatal(err)
		}
		soleGroup := testCertificateGroup(t, f, "Sole Route", soleMac)
		soleSummary, err := f.service.Save(f.ctx, f.owner, "group-sole-route", servicecert.Input{
			Settings:                     settings(),
			Challenge:                    []byte(canary),
			RecoveryBoundaryAcknowledged: true,
			GroupIDs:                     []string{soleGroup.String()},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := f.reconcile(t); got != 2 {
			t.Fatalf("initial group installs queued = %d, want 2", got)
		}
		departedCmd, _ := f.deliver(t, departedMac)
		f.result(t, departedMac, departedCmd, "Acknowledged")
		soleCmd, _ := f.deliver(t, soleMac)
		f.result(t, soleMac, soleCmd, "Acknowledged")
		if got := f.reconcile(t); got != 0 {
			t.Fatalf("post-install settle queued = %d, want 0", got)
		}

		// Age only the manual and departed-group installs into their renewal window,
		// remove the departed Mac from its group, and publish a sole-route revision 2
		// whose malformed trustAnchors JSON fails dueGroupActions before its loop.
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_certificate_deliveries SET outcome_at=outcome_at-interval '77 days' WHERE enrolment_id IN ($1,$2) AND outcome<>'pending'`, manualMac, departedMac); err != nil {
			t.Fatal(err)
		}
		setCertificateMembers(t, f, departedGroup, 2)
		soleRev2 := servicecert.Input{
			Settings:                     settings(),
			RecoveryBoundaryAcknowledged: true,
			GroupIDs:                     []string{soleGroup.String()},
		}
		soleRev2.DisplayName = "Lab network identity v2"
		if _, err := f.service.Save(f.ctx, f.owner, "group-sole-route", soleRev2); err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_certificate_revisions SET settings=settings||'{"trustAnchors":null}'::jsonb WHERE configuration_id=$1 AND revision=2`, soleSummary.ID); err != nil {
			t.Fatal(err)
		}

		queued, err := f.service.Reconcile(f.ctx)
		if err == nil {
			t.Fatal("expected group reconcile scan error to be returned")
		}
		if queued != 1 {
			t.Fatalf("Reconcile queued = %d, want 1 manual renewal", queued)
		}
		if !hasPendingServiceCertificateDelivery(t, f, manualMac, "renewal", "") {
			t.Fatal("manual renewal was skipped after group reconcile scan error")
		}
		var departedPending bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_service_certificate_deliveries
 WHERE enrolment_id=$1 AND reason='renewal' AND outcome='pending')`, departedMac).Scan(&departedPending); err != nil {
			t.Fatal(err)
		}
		if departedPending {
			t.Fatal("departed group member was renewed after leaving group scope")
		}
		renewalCmd, _ := f.deliver(t, manualMac)
		f.result(t, manualMac, renewalCmd, "Acknowledged")
	})

	t.Run("per-target renewal error", func(t *testing.T) {
		f := newFixture(t)
		macA := f.enrol(t, "renewal-alpha-mac", "macos", "Mac", "macOS")
		macB := f.enrol(t, "renewal-beta-mac", "macos", "Mac", "macOS")

		plain := settings()
		plain.SoleManagementRoute = false
		alpha, err := f.service.Save(f.ctx, f.owner, "renewal-alpha", servicecert.Input{
			Settings:  plain,
			Challenge: []byte(canary),
		})
		if err != nil {
			t.Fatal(err)
		}
		beta, err := f.service.Save(f.ctx, f.owner, "renewal-beta", servicecert.Input{
			Settings:  plain,
			Challenge: []byte(canary),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, pair := range []struct {
			slug string
			mac  uuid.UUID
		}{
			{slug: "renewal-alpha", mac: macA},
			{slug: "renewal-beta", mac: macB},
		} {
			if _, err := f.service.Deliver(f.ctx, f.owner, pair.slug, pair.mac.String(), false); err != nil {
				t.Fatal(err)
			}
			cmd, _ := f.deliver(t, pair.mac)
			f.result(t, pair.mac, cmd, "Acknowledged")
		}
		if got := f.reconcile(t); got != 0 {
			t.Fatalf("post-install settle queued = %d, want 0", got)
		}
		f.age(t, "77 days")

		// Renewal candidates sort by configuration_id ASC: break the earlier
		// configuration so the healthy manual renewal follows it in the loop.
		brokenConfigID, brokenMac, healthyMac := alpha.ID, macA, macB
		if beta.ID < alpha.ID {
			brokenConfigID, brokenMac, healthyMac = beta.ID, macB, macA
		}
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_certificate_revisions SET settings=settings||'{"unexpectedField":true}'::jsonb WHERE configuration_id=$1 AND revision=1`, brokenConfigID); err != nil {
			t.Fatal(err)
		}

		queued, err := f.service.Reconcile(f.ctx)
		if !errors.Is(err, servicecert.ErrUnavailable) {
			t.Fatalf("Reconcile error = %v, want %v", err, servicecert.ErrUnavailable)
		}
		if queued != 1 {
			t.Fatalf("Reconcile queued = %d, want 1 healthy renewal", queued)
		}
		if !hasPendingServiceCertificateDelivery(t, f, healthyMac, "renewal", "") {
			t.Fatal("healthy manual renewal was skipped after an earlier renewal error")
		}
		if hasPendingServiceCertificateDelivery(t, f, brokenMac, "renewal", "") {
			t.Fatal("broken renewal configuration unexpectedly queued a pending renewal")
		}
		renewalCmd, _ := f.deliver(t, healthyMac)
		f.result(t, healthyMac, renewalCmd, "Acknowledged")
	})
}

func TestGroupCertificateRequiresConfirmedLink(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const channel = "certificate-mac"
	mac := f.enrol(t, channel, "macos", "Mac", "macOS")
	pool := f.h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET model_identifier='Mac1' WHERE device_channel_id=$1`, channel)
	report := func() uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,now(),'macos','/opt/homebrew')`, id, id.String(), f.owner.UserID)
		exec(`WITH obs AS (INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
 VALUES(gen_random_uuid(),$1,now(),now(),sha256('report'),'{"hardware":{"serialNumber":"SERIALFIXTURE1","modelIdentifier":"Mac1"},"operatingSystem":{"name":"macOS","version":"15.0"}}')
 RETURNING *) INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM obs`, id)
		return id
	}
	agent := report()
	group := testCertificateGroup(t, f, "Lab")
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, agent)
	links, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := links.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	input := servicecert.Input{Settings: settings(), Challenge: []byte(canary), GroupIDs: []string{group.String()}}
	input.SoleManagementRoute = false
	if _, err := f.service.Save(f.ctx, f.owner, groupCertSlug, input); err != nil {
		t.Fatal(err)
	}
	if got := f.reconcile(t); got != 0 {
		t.Fatalf("suggested link queued %d certificate commands", got)
	}
	checkNoGroupCertificateCommand(t, f, mac)
	if _, err := links.ResolveCorrelation(f.ctx, f.owner, channel, &agent, "certificate-confirm-link"); err != nil {
		t.Fatal(err)
	}
	if got := f.reconcile(t); got != 1 {
		t.Fatalf("confirmed link queued %d commands, want one", got)
	}
	command, _ := f.deliver(t, mac)
	f.result(t, mac, command, "Acknowledged")
	report()
	if err := links.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.reconcile(t); got != 0 || f.state(t, mac).State != servicecert.StateInstalled {
		t.Fatalf("another report changed the installed certificate, queued %d", got)
	}
	checkNoGroupCertificateCommand(t, f, mac)
}
