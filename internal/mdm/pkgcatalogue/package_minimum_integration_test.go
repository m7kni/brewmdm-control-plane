package pkgcatalogue_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// setPackageMinimum names a macOS minimum for a stored package. A recorded
// revision never changes, so the fixture writes beneath the guard that says so.
func (f deliveryFixture) setPackageMinimum(t *testing.T, packageSHA256, version string) {
	t.Helper()
	if err := storepkg.WithTx(f.ctx, f.h.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		tag, err := tx.Exec(f.ctx, `UPDATE mdm_package_catalogue_revisions SET minimum_macos=$2,minimum_macos_source='signed-distribution' WHERE package_sha256=decode($1,'hex')`, packageSHA256, version)
		if err == nil && tag.RowsAffected() != 1 {
			t.Errorf("revisions = %d, want 1", tag.RowsAffected())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// updatesTo has the Mac report its macOS version.
func (f deliveryFixture) updatesTo(t *testing.T, mac uuid.UUID, version string) {
	t.Helper()
	asked, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, mac, asked.CommandUUID, map[string]any{"QueryResponses": map[string]any{"OSVersion": version}})
}

// A Mac below the package's own minimum sees the offer without an action, and
// asking anyway sends nothing. It can ask as soon as it reports a newer macOS.
func TestPackageMinimumGatesSelfService(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	mac := f.mac(t, 8191)
	token, _ := f.agentMac(t, mac)
	offer := f.offer(t, f.groupOf(t, mac), pkgcatalogue.ApprovalNotRequired)
	f.setPackageMinimum(t, f.first.PackageSHA256, "26.1")
	if items := f.offered(t, token); len(items) != 1 || items[0].RequestAvailable {
		t.Errorf("offers below the minimum = %+v, want one that cannot be requested", items)
	}
	if _, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("below", "install", offer)); created || !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Errorf("request below the minimum: created=%v, err=%v, want conflict", created, err)
	}
	if n := f.deliveries(t, mac); n != 0 {
		t.Fatalf("deliveries below the minimum = %d, want 0", n)
	}
	f.updatesTo(t, mac, "26.1")
	if items := f.offered(t, token); len(items) != 1 || !items[0].RequestAvailable {
		t.Fatalf("offers after the update = %+v, want one that can be requested", items)
	}
	if request, created := f.submit(t, token, offer, "updated"); !created || request.State != pkgcatalogue.RequestQueued || f.deliveries(t, mac) != 1 {
		t.Fatalf("request after the update = %+v, created %v, %d deliveries; want one queued", request, created, f.deliveries(t, mac))
	}
}

// Approval decides again, so a request recorded earlier is not sent either.
func TestPackageMinimumGatesSelfServiceApproval(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	mac := f.mac(t, 8191)
	token, _ := f.agentMac(t, mac)
	request, _ := f.submit(t, token, f.offer(t, f.groupOf(t, mac), pkgcatalogue.ApprovalRequired), "recorded")
	f.setPackageMinimum(t, f.first.PackageSHA256, "26.1")
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Errorf("approval below the minimum = %v, want conflict", err)
	}
	if n := f.deliveries(t, mac); n != 0 {
		t.Fatalf("deliveries below the minimum = %d, want 0", n)
	}
	if state := f.requestState(t, request.ID).State; state != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("state after the refused approval = %s, want it still awaiting approval", state)
	}
}

// A package offered in System Settings is not published to an older Mac.
func TestPackageMinimumGatesSystemViewOffer(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.route(t, pkgcatalogue.RouteDeclaration)
	mac := f.mac(t, 8191)
	f.updatesTo(t, mac, "26.4")
	f.optionalDevice(t, declarative.NewPostgresEngine(f.h.ApplicationPool(), false), mac)
	input := pkgcatalogue.OfferInput{GroupID: f.groupOf(t, mac).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: mac.String()}
	f.setPackageMinimum(t, f.first.PackageSHA256, "26.5")
	if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); created || !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("offer below the minimum: created=%v, err=%v, want conflict", created, err)
	}
	f.setPackageMinimum(t, f.first.PackageSHA256, "26.4")
	if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); err != nil || !created {
		t.Fatalf("offer at the minimum: created=%v, err=%v", created, err)
	}
}

// The rollout's own installer waits for the macOS version that it needs.
func TestPackageMinimumHoldsThePatcherInstaller(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	mac, _, _ := f.filesReady(t)
	var installer string
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT encode(sha256('installer'::bytea),'hex')`).Scan(&installer); err != nil {
		t.Fatal(err)
	}
	f.setPackageMinimum(t, installer, "26.1")
	files := f.deliveries(t, mac)
	f.tick(t)
	f.expect(t, mac, "managed", "eligible", "os-below-minimum")
	if n := f.deliveries(t, mac); n != files {
		t.Fatalf("deliveries below the minimum = %d, want the files only (%d)", n, files)
	}
	f.updatesTo(t, mac, "26.1")
	f.tick(t)
	f.expect(t, mac, "managed", "eligible", "installer-pending")
	if n := f.deliveries(t, mac); n != files+1 {
		t.Fatalf("deliveries after the update = %d, want the files and the installer (%d)", n, files+1)
	}
}
