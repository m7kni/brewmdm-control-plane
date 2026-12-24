package pkgcatalogue_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestOptionalOfferReadSeparatesRouteAndObservedVersion(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	enrolment, other := f.mac(t, 8191), f.mac(t, 8191)
	// Match serving composition: status ingestion only writes typed package facts with subscriptions enabled.
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).
		WithStatusSubscriptionsEnabled(true).WithOptionalPackageMaterialiser(f.service)
	report := f.optionalDevice(t, engine, enrolment)
	// One route owns the title (#1710): the companion offer recorded under the
	// command route is withdrawn before the declaration route takes the title,
	// and the read keeps the two routes apart.
	companion := f.offer(t, f.groupOf(t, other), pkgcatalogue.ApprovalRequired)
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(companion.ID)); err != nil {
		t.Fatal(err)
	}
	f.route(t, pkgcatalogue.RouteDeclaration)
	revision := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "17", "1.2.4", "124"
	})
	offer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: f.groupOf(t, enrolment).String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: revision.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: enrolment.String(),
	})
	if err != nil || !created {
		t.Fatalf("publish synthetic offer: created=%v, err=%v", created, err)
	}
	type evidence struct {
		EnrolmentID        *string `json:"enrolmentId"`
		Available          bool    `json:"available"`
		PackageState       *string `json:"packageState"`
		ObservedAppVersion *string `json:"observedAppVersion"`
		AppObservedAt      *string `json:"appObservedAt"`
	}
	read := func() evidence {
		t.Helper()
		out, err := f.service.ReadSelfServiceOffers(f.ctx, f.auditor, f.item, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var list struct {
			Items []struct {
				ID         string    `json:"id"`
				SystemView *evidence `json:"systemView"`
			} `json:"items"`
		}
		if err := json.Unmarshal(wire, &list); err != nil || len(list.Items) != 2 {
			t.Fatalf("decode the native and companion offers: %v, count=%d", err, len(list.Items))
		}
		var native *evidence
		for _, row := range list.Items {
			switch row.ID {
			case companion.ID:
				if row.SystemView != nil {
					t.Fatal("companion offer claimed the native route")
				}
			case offer.ID:
				native = row.SystemView
			}
		}
		if native == nil {
			t.Fatal("offer read did not distinguish the recorded system-view route")
		}
		return *native
	}
	if got := read(); !got.Available || got.EnrolmentID == nil || *got.EnrolmentID != enrolment.String() || got.PackageState != nil || got.ObservedAppVersion != nil || got.AppObservedAt != nil {
		t.Fatalf("before device evidence: %+v", got)
	}
	report.Data, err = json.Marshal(map[string]any{"StatusItems": map[string]any{"package.list": []any{map[string]string{
		"identifier": toolItem.InstallerIdentifier, "declaration-identifier": declarative.OptionalPackagePrefix + offer.ID,
		"state": "installed", "version": revision.InstallerVersion,
	}}}, "Errors": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(f.ctx, report); err != nil {
		t.Fatalf("report package receipt: %v", err)
	}
	if got := read(); got.PackageState == nil || *got.PackageState != "installed" || got.ObservedAppVersion != nil || got.AppObservedAt != nil {
		t.Fatalf("installer receipt was not separated from app inventory: %+v", got)
	}
	if id, kind := f.next(t, enrolment); kind != "DeclarativeManagement" {
		t.Fatalf("pending command = %s, want the publication sync", kind)
	} else {
		f.answered(t, enrolment, id, "Acknowledged")
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, enrolment.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, enrolment, apps(tool(revision.TargetVersion)))
	if got := read(); got.ObservedAppVersion == nil || *got.ObservedAppVersion != revision.TargetVersion || got.AppObservedAt == nil {
		t.Fatalf("read omitted the exact selected version from later app inventory: %+v", got)
	}
	// The declaration route owns the title, so no command assignment can cover
	// the Mac and compete with the publication.
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: enrolment.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID}); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("command assignment under the declaration route = %v, want delivery-route", err)
	}
	if got := read(); !got.Available || got.ObservedAppVersion == nil {
		t.Fatalf("a refused assignment changed the publication read: %+v", got)
	}
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, enrolment, limits.InventoryFreshness*2)
	if got := read(); !got.Available || got.PackageState == nil || *got.PackageState != "installed" || got.ObservedAppVersion != nil || got.AppObservedAt != nil {
		t.Fatalf("stale inventory was reported as a current observed app version: %+v", got)
	}
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Available || got.PackageState != nil || got.ObservedAppVersion != nil || got.AppObservedAt != nil {
		t.Fatalf("withdrawn publication was presented as current: %+v", got)
	}
}
