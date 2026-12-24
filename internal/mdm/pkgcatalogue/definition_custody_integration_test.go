package pkgcatalogue_test

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/micromdm/nanomdm/mdm"
)

// ownPatcher is a copy of the patcher that the Mac's user installed.
func ownPatcher() map[string]any {
	app := patcherApp()
	app["Version"] = "150"
	return app
}

// filesReady takes a Mac with no patcher to the point where the rollout's next
// visit may queue the installer.
func (f rolloutFixture) filesReady(t *testing.T) (e, assignment uuid.UUID, token endpoint.SessionTokenDigest) {
	t.Helper()
	e = f.mac(t, 8191)
	token, _ = f.silentMac(t, e)
	assignment, _, _ = seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.tick(t)
	files, _ := f.sent(t, e)
	f.answered(t, e, files, "Acknowledged")
	f.report(t, token, definitionFixtureReading())
	return e, assignment, token
}

// freshInventory has the rollout ask again and answers as the Mac.
func (f rolloutFixture) freshInventory(t *testing.T, e uuid.UUID, body map[string]any) {
	t.Helper()
	f.elapse(t)
	f.ageStandingInventory(t, e, 25*time.Hour)
	f.tick(t)
	f.answerInventory(t, e, body)
}

func (f rolloutFixture) sentInstallers(t *testing.T, e uuid.UUID) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries d JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE d.enrolment_id=$1 AND d.definition_delivery_id IS NULL AND q.sent_at IS NOT NULL`, e)
}

func (f rolloutFixture) sendsNoInstall(t *testing.T, e uuid.UUID, why string) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Command != nil && reply.Command.RequestType == "InstallEnterpriseApplication" {
		t.Fatalf("%s: the Mac was sent an install", why)
	}
}

// closeVerificationWindow lets the installer's verification window pass. The
// verification queries that the Mac never answered go with it.
func (f rolloutFixture) closeVerificationWindow(t *testing.T, e uuid.UUID) {
	t.Helper()
	closed := int64(0)
	for range 48 {
		f.elapse(t)
		n, err := appinstall.SweepVerificationDeadlines(f.ctx, f.h.ApplicationPool())
		if err != nil {
			t.Fatal(err)
		}
		if closed += n; closed > 0 {
			break
		}
	}
	if closed != 1 {
		t.Fatalf("closed verification windows = %d, want 1", closed)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue q SET state='cancelled' FROM mdm_commands c
 WHERE c.id=q.command_id AND q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND q.state IN ('queued','in_flight')`, e)
}

// reenrol authenticates the Mac again as the check-in handler does, which drops
// every queued and sent command. The enrolment that a following TokenUpdate
// restores needs an issued identity, so the fixture restores it directly.
func (f rolloutFixture) reenrol(t *testing.T, e uuid.UUID) {
	t.Helper()
	var channel string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	// The fixture's access rights have no issuing profile for Authenticate to
	// archive, so they are removed here and granted again below.
	f.exec(t, `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, e)
	message := mdm.Authenticate{}
	message.UDID = channel
	if err := checkin.NewPostgresService(f.h.ApplicationPool(), nil).AuthenticateWithCertificate(f.ctx, &x509.Certificate{Raw: []byte(uuid.NewString())}, &message); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, e); n != 0 {
		t.Fatalf("Authenticate left %d queued commands", n)
	}
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true,checked_out=false,token_update_tally=1,topic='topic',push_magic='magic',token_hex='aa' WHERE id=$1`, e)
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e)
}

// An installer that the Mac refused, or acknowledged and never installed, does
// not make a patcher that the Mac later has this server's.
func TestDefinitionRolloutFailedInstallerDoesNotClaimTheMacsOwnPatcher(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"Error", "Acknowledged", "Acknowledged, absent before the window closed"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			e, assignment, _ := f.filesReady(t)
			f.tick(t)
			install, _ := f.sent(t, e)
			answer, window, _ := strings.Cut(status, ", ")
			f.answered(t, e, install, answer)
			switch {
			case window != "":
				// The verification query shows nothing, later than the Mac's answer.
				// Only the installation is aged: its window stays open.
				f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET requested_at=requested_at-interval '10 minutes',acknowledged_at=acknowledged_at-interval '10 minutes'
 WHERE enrolment_id=$1 AND definition_delivery_id IS NULL`, e)
				f.exec(t, `UPDATE mdm_enrolment_queue q SET created_at=q.created_at-interval '10 minutes',sent_at=q.sent_at-interval '10 minutes',updated_at=q.updated_at-interval '10 minutes'
 FROM mdm_commands c JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid WHERE c.id=q.command_id AND d.enrolment_id=$1 AND d.definition_delivery_id IS NULL`, e)
				f.answerInventory(t, e, apps())
				f.tick(t)
				f.closeVerificationWindow(t, e)
			case answer == "Acknowledged":
				f.closeVerificationWindow(t, e)
				f.freshInventory(t, e, apps())
				f.tick(t)
			}
			before := f.sentInstallers(t, e)
			f.freshInventory(t, e, apps(ownPatcher()))
			f.tick(t)
			if got := f.shown(t, e); got.ObservedInstallation != "independent" {
				t.Fatalf("the Mac's own patcher is shown as %q", got.ObservedInstallation)
			}
			f.expect(t, e, "managed", "held", pkgcatalogue.RolloutIndependentInstallation)
			f.sendsNoInstall(t, e, "a Mac with its own patcher")
			if n := f.sentInstallers(t, e); n != before {
				t.Fatalf("installers sent = %d, want %d", n, before)
			}
			// Withdrawal does not wait for the Mac's own patcher to go.
			f.withdraw(t, assignment)
			f.tick(t)
			f.expect(t, e, "stopping", "withdrawal-pending", pkgcatalogue.RolloutRestrictionsRemain)
		})
	}
}

// An app inventory that has grown old neither queues the installer nor lets a
// queued one be sent.
func TestDefinitionRolloutNeedsACurrentInventoryForTheInstaller(t *testing.T) {
	t.Parallel()
	for _, queuedFirst := range []bool{false, true} {
		name := map[bool]string{false: "queue", true: "send"}[queuedFirst]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			e, _, _ := f.filesReady(t)
			if queuedFirst {
				f.tick(t)
				f.expect(t, e, "managed", "eligible", "installer-pending")
			}
			f.ageStandingInventory(t, e, 7*24*time.Hour)
			if !queuedFirst {
				f.tick(t)
				f.expect(t, e, "managed", "held", pkgcatalogue.RolloutInventoryRequired)
				if n := f.deliveries(t, e); n != 1 {
					t.Fatalf("deliveries = %d, want the files only", n)
				}
			}
			f.sendsNoInstall(t, e, "a week-old inventory")
			if n := f.sentInstallers(t, e); n != 0 {
				t.Fatalf("installers sent = %d, want none", n)
			}
		})
	}
}

// An app that the Mac reports as installing, or without a version, is neither
// absent nor this server's: nothing more is sent until the Mac says which.
func TestDefinitionRolloutHoldsOnAnAppItCannotRead(t *testing.T) {
	t.Parallel()
	installing, versionless := patcherApp(), patcherApp()
	installing["Installing"] = true
	delete(versionless, "Version")
	for name, app := range map[string]map[string]any{"installing": installing, "no version": versionless} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			e, _, _ := f.filesReady(t)
			// A second inventory query goes ahead of the installer that is queued next.
			if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
				t.Fatal(err)
			}
			f.tick(t)
			f.answerInventory(t, e, apps(app))
			if n := f.sentInstallers(t, e); n != 0 {
				t.Fatalf("installers sent = %d, want none", n)
			}
			f.tick(t)
			f.expect(t, e, "managed", "held", pkgcatalogue.RolloutInventoryRequired)
			f.sendsNoInstall(t, e, "an unreadable patcher")
		})
	}
}

// Authenticate says nothing about whether the Mac was erased, so a patcher on it
// afterwards is left alone: no preferences and no installer. Once someone removes
// it, as the operator guide says, the rollout begins again from the start.
func TestDefinitionRolloutLeavesThePatcherAloneAfterReenrolment(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e, _, _ := f.filesReady(t)
	f.tick(t)
	install, _ := f.sent(t, e)
	f.answered(t, e, install, "Acknowledged")
	f.answerInventory(t, e, apps(patcherApp()))
	f.tick(t)
	f.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutTitleReviewRequired)
	f.elapse(t)
	f.reenrol(t, e)
	f.tick(t)
	f.answerInventory(t, e, apps(patcherApp()))
	f.tick(t)
	f.expect(t, e, "none", "held", pkgcatalogue.RolloutIndependentInstallation)
	if n := f.commands(t, e, "InstallProfile"); n != 0 {
		t.Fatalf("preference installs over a patcher that may be the user's = %d, want none", n)
	}
	f.freshInventory(t, e, apps())
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "")
	if n := f.commands(t, e, "InstallProfile"); n != 1 {
		t.Fatalf("preference installs after the patcher was removed = %d, want 1", n)
	}
}

// While the patcher that this server sent is still on the Mac, an inventory
// that cannot be read for it is not one without it: withdrawal keeps waiting.
func TestDefinitionRolloutWithdrawalWaitsWhileItsPatcherCannotBeRead(t *testing.T) {
	t.Parallel()
	installing, versionless := patcherApp(), patcherApp()
	installing["Installing"] = true
	delete(versionless, "Version")
	for name, app := range map[string]map[string]any{"installing": installing, "no version": versionless} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			e, assignment, _ := f.filesReady(t)
			f.tick(t)
			install, _ := f.sent(t, e)
			f.answered(t, e, install, "Acknowledged")
			f.withdraw(t, assignment)
			f.tick(t)
			f.closeVerificationWindow(t, e)
			f.freshInventory(t, e, apps(app))
			f.tick(t)
			if n := f.commands(t, e, "RemoveProfile"); n != 0 {
				t.Fatalf("profile removals = %d while the Mac reports the patcher", n)
			}
			f.expect(t, e, "stopping", "withdrawal-pending", "patcher-installed")
		})
	}
}
