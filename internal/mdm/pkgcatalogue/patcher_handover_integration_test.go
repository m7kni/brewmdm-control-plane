package pkgcatalogue_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestDeliveryRouteHandoverWaitsForPatcherTitleRelease(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	enrolment := f.mac(t, 8191)
	f.route(t, pkgcatalogue.RoutePatcher)
	f.exec(t, `UPDATE mdm_package_catalogue_items SET patcher_label='fixturetool' WHERE id=$1`, f.item)
	claim := seedHandoverClaim(t, f, enrolment, f.item)
	assertHeld := func(phase string) {
		t.Helper()
		if _, err := f.service.SetDeliveryRoute(f.ctx, f.owner, f.item, pkgcatalogue.RouteCommand); !errors.Is(err, pkgcatalogue.ErrDeliveryRouteHeld) {
			t.Fatalf("handover while %s = %v, want delivery-route-held", phase, err)
		}
		item, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
		if err != nil || item.Item.DeliveryRoute != pkgcatalogue.RoutePatcher || f.routeFacts(t) != 1 {
			t.Fatalf("refused handover while %s: route=%q error=%v", phase, item.Item.DeliveryRoute, err)
		}
	}
	assertHeld("assigned")
	f.exec(t, `UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE id=$1`, claim)
	assertHeld("waiting for withdrawal")

	// Seed terminal state as a fixture. This proves catalogue handover, not
	// that an endpoint stopped or that a withdrawal collector can prove it.
	f.exec(t, `UPDATE third_party_patcher_enrolment_title_claims
 SET state='released',released_at=clock_timestamp(),release_reason='enrolment-reset' WHERE id=$1`, claim)
	f.route(t, pkgcatalogue.RouteCommand)
	if n := f.routeFacts(t); n != 2 {
		t.Fatalf("route changes = %d, want one into patcher and one after release", n)
	}
}

func seedHandoverClaim(t *testing.T, f deliveryFixture, enrolment, item uuid.UUID) uuid.UUID {
	t.Helper()
	claim := uuid.New()
	f.exec(t, `INSERT INTO third_party_patcher_profile_revisions
 (revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
 VALUES (1,'4.1.0','{}',$1,$2,clock_timestamp())`, f.owner.UserID, f.owner.ID)
	f.exec(t, `INSERT INTO third_party_patcher_profile_publications
 (publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
 VALUES (1,1,'4.1.0',$3,$1,$2,clock_timestamp())`, f.owner.UserID, f.owner.ID, []byte("fixture profile"))
	f.exec(t, `INSERT INTO third_party_patcher_enrolment_title_claims
 (id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,state,claimed_at)
 SELECT $1,e.id,$2,d.authentication_generation,gen_random_uuid(),1,'4.1.0','fixturetool','update','active',clock_timestamp()
 FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id) WHERE e.id=$3`, claim, item, enrolment)
	return claim
}

func seedReservedAlias(t *testing.T, f deliveryFixture, e uuid.UUID) uuid.UUID {
	t.Helper()
	alias := uuid.New()
	f.exec(t, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Alias','example.alias','TESTTEAM01',$2,'CFBundleShortVersionString',$3,clock_timestamp(),'patcher','fixturetool')`, alias, strings.ToUpper(toolItem.TargetBundleIdentifier), f.owner.UserID)
	return seedHandoverClaim(t, f, e, alias)
}

// Recompose the real delivery readers on the reservation projection. No claim
// appears until the fixture seeds an alias on the same enrolment.
func reservationReaders(t *testing.T, f deliveryFixture) (deliveryFixture, *appinstall.Service) {
	t.Helper()
	pool := reviewedClaimPool(t, f, true)
	apps, err := appinstall.NewService(pool, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	f.service, err = pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	store, err := pkgcatalogue.NewStore(f.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := f.service.EnableAdmission(store, f.signers["trusted"].Policy(flatpkgtest.DefaultTeam)); err != nil {
		t.Fatal(err)
	}
	if err := f.service.EnableDelivery(apps, packageOrigin, inventory.NewService(pool)); err != nil {
		t.Fatal(err)
	}
	if err := f.service.EnableHostedDelivery(packageOrigin, hostedKey{}); err != nil {
		t.Fatal(err)
	}
	f.queue = command.NewPostgresQueue(pool).WithSecretMaterialiser(f.service)
	return f, apps
}

func TestReservationBlocksOneOffAndVendorManifest(t *testing.T) {
	t.Parallel()
	f, vendor, _, _ := retirementLinkFixture(t)
	reserved, apps := reservationReaders(t, f.deliveryFixture)
	e := f.mac(t, 8191)
	revision := uuid.MustParse(vendor.ID)
	if _, err := reserved.service.InstallOnMac(f.ctx, f.owner, e, f.item, revision, "before-reservation"); err != nil {
		t.Fatal(err)
	}
	id := f.vendorManifestID(t, e)
	if _, err := apps.Manifest(f.ctx, id); err != nil {
		t.Fatal(err)
	}
	seedReservedAlias(t, f.deliveryFixture, e)
	if _, err := apps.Manifest(f.ctx, id); !errors.Is(err, appinstall.ErrNotFound) {
		t.Errorf("reserved vendor manifest: %v", err)
	}
	if _, err := reserved.service.InstallOnMac(f.ctx, f.owner, e, f.item, revision, "after-reservation"); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Errorf("reserved one-off: %v", err)
	}
}

func TestReservationBlocksCompanionSubmission(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	reserved, _ := reservationReaders(t, f)
	left := 100
	if err := reserved.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	seedReservedAlias(t, f, e)
	if _, created, err := reserved.service.SubmitSelfServiceRequest(f.ctx, token, submission("reserved-companion", "install", offer)); created || !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("reserved companion request: created=%v, err=%v", created, err)
	}
}

func TestNativeDeliveryRechecksPatcherBundleAlias(t *testing.T) {
	t.Parallel()
	for _, sent := range []bool{false, true} {
		f, _ := newHostedFixture(t)
		e, _ := f.queuedInstall(t)
		var manifest string
		if sent {
			_, manifest = f.sent(t, e)
		}
		reserved, _ := reservationReaders(t, f)
		if sent {
			if _, err := reserved.manifest(t, manifest); err != nil {
				t.Fatal(err)
			}
		}
		claim := seedReservedAlias(t, f, e)
		if target := reserved.target(t, e); target.IneligibleReason == nil || *target.IneligibleReason != pkgcatalogue.IneligibleUpdateOwner {
			t.Errorf("reservation ignored on native alias: %+v", target)
		}
		if sent {
			if _, err := reserved.manifest(t, manifest); !errors.Is(err, pkgcatalogue.ErrNotFound) {
				t.Fatalf("reserved manifest: %v", err)
			}
		} else {
			reply, err := reserved.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
			if err != nil || reply.Command != nil {
				t.Fatalf("queued install escaped reservation: %+v, %v", reply.Command, err)
			}
		}
		if target := f.target(t, e); target.IneligibleReason == nil || *target.IneligibleReason != pkgcatalogue.IneligibleUpdateOwner {
			t.Errorf("native title not held by alias: %+v", target)
		}
		if sent {
			if _, err := f.manifest(t, manifest); !errors.Is(err, pkgcatalogue.ErrNotFound) {
				t.Fatalf("held manifest: %v", err)
			}
		} else {
			reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
			if err != nil || reply.Command != nil {
				t.Fatalf("queued install escaped title hold: %+v, %v", reply.Command, err)
			}
		}
		f.exec(t, `UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE id=$1`, claim)
		if target := f.target(t, e); target.IneligibleReason == nil || *target.IneligibleReason != pkgcatalogue.IneligibleUpdateOwner {
			t.Fatal("stopping alias released early")
		}
		f.exec(t, `UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=clock_timestamp(),release_reason='enrolment-reset' WHERE id=$1`, claim)
		if target := f.target(t, e); target.IneligibleReason != nil {
			t.Fatalf("released alias still held: %+v", target)
		}
		if !sent {
			f.sent(t, e)
		}
	}
}
