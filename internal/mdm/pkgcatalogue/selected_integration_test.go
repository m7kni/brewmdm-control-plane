package pkgcatalogue_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// Mint once and admit a new use for each request, including receipt replays.
func (f deliveryFixture) selectedPackageToken(t *testing.T, group uuid.UUID) func(string) auth.Session {
	t.Helper()
	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	scope := &apitoken.ActionScope{Kind: "fleet"}
	if group != uuid.Nil {
		scope = &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group.String()}}
	}
	minted, err := tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "Package automation", Actions: []string{"fleet:read", "packages:read", "packages:install"}, Scope: scope, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return func(action string) auth.Session {
		t.Helper()
		op := "GET /api/v1/mdm/package-catalogue"
		if action == "packages:install" {
			op = "POST /api/v1/mdm/package-catalogue/items/{itemId}/install"
		}
		s, err := tokens.AdmitSelected(f.ctx, minted.Secret, action, op)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func TestSelectedPackageScopeAndReplay(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	mac, outside := f.mac(t, 8191), f.mac(t, 8191)
	group := f.group(t, mac)
	use := f.selectedPackageToken(t, group)
	read := use("packages:read")
	revision := uuid.MustParse(f.first.ID)
	f.promote(t, f.first)
	assign(t, f, "enrolment", outside, pkgcatalogue.PolicyFixed, f.first.ID)
	if cat, err := f.service.ReadCatalogue(f.ctx, read); err != nil || len(cat.Items) != 0 {
		t.Fatalf("outside assignment: %+v, %v", cat.Items, err)
	}
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, f.first.ID)
	if detail, err := f.service.ReadItem(f.ctx, read, f.item, nil); err != nil || len(detail.Revisions) != 1 || detail.Revisions[0].ID != f.first.ID {
		t.Fatalf("visible revisions: %+v, %v", detail.Revisions, err)
	}
	if status, err := f.service.ReadAssignmentStatus(f.ctx, read, f.item, ""); err != nil || len(status.Targets) != 1 || status.Targets[0].EnrolmentID != mac.String() {
		t.Fatalf("visible targets: %+v, %v", status.Targets, err)
	}
	if _, err := f.service.RenameItem(f.ctx, read, f.item, "Changed"); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("management: %v", err)
	}
	if _, err := f.service.InstallOnMac(f.ctx, read, mac, f.item, revision, "selected-read-is-not-install"); !errors.Is(err, appinstall.ErrForbidden) {
		t.Fatalf("read use installed: %v", err)
	}
	install := func(target uuid.UUID) (appinstall.Delivery, error) {
		return f.service.InstallOnMac(f.ctx, use("packages:install"), target, f.item, uuid.Nil, "selected-package-replay")
	}
	if _, err := install(outside); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("outside target: %v", err)
	}
	original, err := install(mac)
	if err != nil || original.ExpectedVersion != f.first.TargetVersion {
		t.Fatalf("selection: %+v, %v", original, err)
	}
	if replay, err := install(mac); err != nil || replay.ID != original.ID || f.deliveries(t, mac) != 1 {
		t.Fatalf("replay: %+v, %v", replay, err)
	}
	f.setGroupMembers(t, group)
	if replay, err := install(mac); !errors.Is(err, pkgcatalogue.ErrNotFound) || replay.ID != "" {
		t.Fatalf("moved replay: %+v, %v", replay, err)
	}
	if _, err := f.service.ReadItem(f.ctx, read, f.item, nil); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("moved item: %v", err)
	}
	f.assertSelectedPackageCancelled(t, mac)
	f.exec(t, `SELECT fleet_config_delete_resource('group',$1)`, group)
	if cat, err := f.service.ReadCatalogue(f.ctx, read); err != nil || len(cat.Items) != 0 {
		t.Fatalf("deleted last group: %+v, %v", cat.Items, err)
	}
}

func (f deliveryFixture) assertSelectedPackageCancelled(t *testing.T, mac uuid.UUID) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, mac, command.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("unexpected delivery: %+v, %v", reply.Command, err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstallEnterpriseApplication' AND q.state='cancelled'`, mac); n != 1 {
		t.Fatalf("cancelled installs: %d", n)
	}
}

func TestSelectedPackageCommandRechecksOfferOnRepeat(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	mac := f.mac(t, 8191)
	use := f.selectedPackageToken(t, uuid.Nil)
	install := func() (appinstall.Delivery, error) {
		return f.service.InstallOnMac(f.ctx, use("packages:install"), mac, f.item, uuid.MustParse(f.first.ID), "selected-package-handoff")
	}
	if detail, err := f.service.ReadItem(f.ctx, use("packages:read"), f.item, nil); err != nil || len(detail.Revisions) != 1 || detail.Revisions[0].ID != f.first.ID {
		t.Fatalf("fleet approved item: %+v, %v", detail.Revisions, err)
	}
	if _, err := install(); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("unoffered installation: %v", err)
	}
	a := assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, f.first.ID)
	d, err := install()
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := f.sent(t, mac); id != d.CommandUUID {
		t.Fatalf("unexpected command: %s", id)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(a.ID)); err != nil {
		t.Fatal(err)
	}
	f.assertSelectedPackageCancelled(t, mac)
}

func TestSelectedPackageScriptRechecksIssuer(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Prepare package", "root"), 1}, nil)
	f.reportRunner(t)
	group := f.group(t, f.enrolment)
	f.offer(t, group, pkgcatalogue.ApprovalRequired)
	who := f.selectedPackageToken(t, group)("packages:install")
	d, err := f.service.InstallOnMac(f.ctx, who, f.enrolment, f.item, uuid.MustParse(f.first.ID), "selected-package-script")
	if err != nil || d.State != appinstall.StateWaitingForScript {
		t.Fatalf("install: %+v, %v", d, err)
	}
	if p := f.collect(t); len(p.Entries) != 1 || p.Entries[0].Package == nil || p.Entries[0].Package.Stage != "pre-install" {
		t.Fatalf("missing pre-install step: %+v", p.Entries)
	}
	f.exec(t, demotePackageIssuer, who.SelectedGrant.TokenID)
	if p := f.collectCurrent(t); len(p.Entries) != 0 {
		t.Fatal("stored work after issuer loss")
	}
	if p := f.collect(t); len(p.Entries) != 0 {
		t.Fatal("fresh work after issuer loss")
	}
}
