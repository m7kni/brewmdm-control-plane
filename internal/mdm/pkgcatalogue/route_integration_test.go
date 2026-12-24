package pkgcatalogue_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/micromdm/plist"
)

// route selects the item's one delivery route as the Owner (#1710).
func (f deliveryFixture) route(t *testing.T, route string) {
	t.Helper()
	item, err := f.service.SetDeliveryRoute(f.ctx, f.owner, f.item, route)
	if err != nil || item.DeliveryRoute != route {
		t.Fatalf("select delivery route %s: route=%q, err=%v", route, item.DeliveryRoute, err)
	}
}

func (f deliveryFixture) routeFacts(t *testing.T) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.delivery-route-changed' AND subject_id=$1`, f.item)
}

// One delivery route owns each title. The administrator picks it, every other
// route refuses the title, and the route changes only once the current one has
// released it.
func TestDeliveryRouteOwnsEachCatalogueTitle(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	left := 100
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	detail, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
	if err != nil || detail.Item.DeliveryRoute != pkgcatalogue.RouteCommand {
		t.Fatalf("a new item's route = %q (%v), want command", detail.Item.DeliveryRoute, err)
	}
	e := f.mac(t, 8191)
	group := f.groupOf(t, e)
	native := pkgcatalogue.OfferInput{GroupID: group.String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: e.String()}
	if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, native); created || !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("System View offer under the command route: created=%v, err=%v, want delivery-route", created, err)
	}

	// A live assignment holds the title for the command route.
	assignment := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	if _, err := f.service.SetDeliveryRoute(f.ctx, f.owner, f.item, pkgcatalogue.RouteDeclaration); !errors.Is(err, pkgcatalogue.ErrDeliveryRouteHeld) {
		t.Fatalf("route change beside a live assignment = %v, want held", err)
	}
	if _, err := f.service.SetDeliveryRoute(f.ctx, f.auditor, f.item, pkgcatalogue.RoutePatcher); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("auditor route change = %v, want forbidden", err)
	}
	if _, err := f.service.SetDeliveryRoute(f.ctx, f.owner, f.item, "store"); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("unknown route = %v, want invalid", err)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	// So does a live companion offer.
	companion := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	if _, err := f.service.SetDeliveryRoute(f.ctx, f.owner, f.item, pkgcatalogue.RoutePatcher); !errors.Is(err, pkgcatalogue.ErrDeliveryRouteHeld) {
		t.Fatalf("route change beside a live companion offer = %v, want held", err)
	}
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(companion.ID)); err != nil {
		t.Fatal(err)
	}
	if n := f.routeFacts(t); n != 0 {
		t.Fatalf("refused route changes appended %d facts", n)
	}

	f.route(t, pkgcatalogue.RoutePatcher)
	f.route(t, pkgcatalogue.RoutePatcher)
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.delivery-route-changed' AND subject_id=$1
 AND data->>'deliveryRoute'='patcher' AND data->>'previousDeliveryRoute'='command' AND data ? 'sessionId'`, f.item); n != 1 || f.routeFacts(t) != 1 {
		t.Fatalf("want one attributed route fact and none for the repeat, got %d of %d", n, f.routeFacts(t))
	}
	if detail, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil); err != nil || detail.Item.DeliveryRoute != pkgcatalogue.RoutePatcher {
		t.Fatalf("route readback = %q (%v), want patcher", detail.Item.DeliveryRoute, err)
	}

	// Under the patcher route BrewMDM queues nothing and publishes nothing.
	fixed := pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID}
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, fixed); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) || !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Errorf("assignment under the patcher route = %v, want a delivery-route conflict", err)
	}
	companionInput := pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, companionInput); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Errorf("companion offer under the patcher route = %v, want delivery-route", err)
	}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, native); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Errorf("System View offer under the patcher route = %v, want delivery-route", err)
	}
	if _, err := f.service.InstallOnMac(f.ctx, f.owner, e, f.item, uuid.Nil, "fixture-route-patcher-install"); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Errorf("one-off install under the patcher route = %v, want delivery-route", err)
	}
	f.reconcile(t)
	if n := f.deliveries(t, e); n != 0 {
		t.Errorf("the patcher route queued %d installs", n)
	}

	// The declaration route takes the title and refuses the install command.
	f.route(t, pkgcatalogue.RouteDeclaration)
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, fixed); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Errorf("assignment under the declaration route = %v, want delivery-route", err)
	}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, companionInput); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Errorf("companion offer under the declaration route = %v, want delivery-route", err)
	}
	if n := f.routeFacts(t); n != 2 {
		t.Fatalf("route facts = %d, want 2", n)
	}
}

// A route change releases future work only: an install command already queued
// is not recalled, and the next route refuses to retry it.
func TestDeliveryRouteChangeKeepsSentWorkAndRefusesItsRetry(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	delivery, err := f.service.InstallOnMac(f.ctx, f.owner, e, f.item, uuid.MustParse(f.first.ID), "fixture-route-one-off-install")
	if err != nil {
		t.Fatal(err)
	}
	f.route(t, pkgcatalogue.RoutePatcher)
	if n := f.deliveries(t, e); n != 1 {
		t.Fatalf("the route change changed the queued one-off install: deliveries=%d", n)
	}
	if _, err := f.service.RetryDeliveries(f.ctx, f.owner, f.item, uuid.Nil, []uuid.UUID{uuid.MustParse(delivery.ID)}); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("retry under the patcher route = %v, want delivery-route", err)
	}
}

func (f deliveryFixture) drainDeclarativeSyncs(t *testing.T, e uuid.UUID) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	for reply.Command != nil {
		if reply.Command.RequestType != "DeclarativeManagement" {
			t.Fatalf("unexpected queued command %s while draining declarative syncs", reply.Command.RequestType)
		}
		raw, err := plist.Marshal(map[string]any{"CommandUUID": reply.Command.UUID, "Status": "Acknowledged"})
		if err != nil {
			t.Fatal(err)
		}
		reply, err = f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: raw})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (f deliveryFixture) seedManagedAppOwnership(t *testing.T, enrolment uuid.UUID, bundle string) {
	t.Helper()
	var generation uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id) WHERE e.id=$1`, enrolment).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	declarationID := "app.brewmdm.managed-app." + uuid.NewString()
	reportID := uuid.New()
	reportBody, err := json.Marshal(map[string]any{
		"StatusItems": map[string]any{
			"app.managed.list": []map[string]string{{
				"identifier":             bundle,
				"declaration-identifier": declarationID,
				"state":                  "managed",
			}},
		},
		"Errors": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(reportBody)
	f.exec(t, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES($1,$2,$3::jsonb,$4,$5)`,
		reportID, enrolment, reportBody, digest[:], generation)
	f.exec(t, `INSERT INTO mdm_app_management_ownership(enrolment_id,bundle_identifier,declaration_identifier,authentication_generation,report_id,confirmed_at) VALUES($1,$2,$3,$4,$5,clock_timestamp())`,
		enrolment, bundle, declarationID, generation, reportID)
}

func (f deliveryFixture) seedManagedAppDeclaration(t *testing.T, enrolment uuid.UUID, identifier, payloadJSON string) {
	t.Helper()
	declarationID, revisionID := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed',$2)`,
		declarationID, identifier)
	f.exec(t, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`,
		revisionID, declarationID, payloadJSON)
	f.exec(t, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declarationID, revisionID)
	f.exec(t, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`,
		uuid.New(), declarationID, enrolment)
}

// Handover across declaration, command and patcher preserves revision approval
// and promotion, leaves installed software untouched on withdrawal, and still
// requires fresh InstalledApplicationList evidence before the command route acts.
func TestDeliveryRouteThreeWayHandoverPreservesApprovalAndRequiresFreshInventory(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	left := 100
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	f.promote(t, f.first)
	update := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).
		WithStatusSubscriptionsEnabled(true).WithOptionalPackageMaterialiser(f.service)
	report := f.optionalDevice(t, engine, e)
	group := f.groupOf(t, e)
	router, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	get := func(signedURL string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, signedURL, nil))
		return response
	}

	// 1. Hand over to the declaration route and publish a System View offer.
	f.route(t, pkgcatalogue.RouteDeclaration)
	nativeInput := pkgcatalogue.OfferInput{
		GroupID: group.String(), Approval: pkgcatalogue.ApprovalNotRequired,
		RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: e.String(),
	}
	offer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, nativeInput)
	if err != nil || !created {
		t.Fatalf("publish System View offer: created=%v, err=%v", created, err)
	}
	for _, nextRoute := range []string{pkgcatalogue.RouteCommand, pkgcatalogue.RoutePatcher} {
		if _, err := f.service.SetDeliveryRoute(f.ctx, f.owner, f.item, nextRoute); !errors.Is(err, pkgcatalogue.ErrDeliveryRouteHeld) {
			t.Fatalf("route switch to %s beside live System View offer = %v, want held", nextRoute, err)
		}
	}
	if _, err := f.service.InstallOnMac(f.ctx, f.owner, e, f.item, uuid.Nil, "handover-declaration-one-off"); !errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
		t.Fatalf("one-off install under declaration route = %v, want delivery-route", err)
	}

	identifier := declarative.OptionalPackagePrefix + offer.ID
	configReq := report
	configReq.Endpoint, configReq.Data = "declaration/configuration/"+identifier, nil
	configResp, err := engine.Serve(f.ctx, configReq)
	var envelope struct {
		Payload struct{ ManifestURL string }
	}
	if err != nil || json.Unmarshal(configResp.Body, &envelope) != nil || envelope.Payload.ManifestURL == "" {
		t.Fatalf("fetch System View configuration: %v", err)
	}
	if status := get(envelope.Payload.ManifestURL).Code; status != http.StatusOK {
		t.Fatalf("live System View manifest status = %d, want 200", status)
	}

	// Device reports package.list installed for the System View offer.
	report.Endpoint = "status"
	report.Data, err = json.Marshal(map[string]any{
		"StatusItems": map[string]any{
			"package.list": []map[string]string{{
				"identifier":             toolItem.InstallerIdentifier,
				"declaration-identifier": identifier,
				"state":                  "installed",
				"version":                f.first.InstallerVersion,
			}},
		},
		"Errors": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(f.ctx, report); err != nil {
		t.Fatalf("report package.list installed: %v", err)
	}

	// Withdraw the System View offer: removes both declarations, revokes
	// manifest access, and queues no uninstall command.
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	itemsReq := report
	itemsReq.Endpoint, itemsReq.Data = "declaration-items", nil
	itemsResp, err := engine.Serve(f.ctx, itemsReq)
	var manifest declarative.Manifest
	if err != nil || json.Unmarshal(itemsResp.Body, &manifest) != nil {
		t.Fatalf("read declaration-items after withdrawal: %v", err)
	}
	if slices.ContainsFunc(manifest.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == identifier }) ||
		slices.ContainsFunc(manifest.Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == identifier+".activation" }) {
		t.Fatal("withdrawn System View offer still listed its declarations")
	}
	if status := get(envelope.Payload.ManifestURL).Code; status != http.StatusNotFound {
		t.Fatalf("withdrawn System View manifest status = %d, want 404", status)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='RemoveApplication'`); n != 0 {
		t.Fatalf("withdrawal queued %d RemoveApplication commands, want 0", n)
	}
	f.drainDeclarativeSyncs(t, e)

	assertApprovalAndPromotionPreserved := func(stage string) {
		t.Helper()
		detail, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
		if err != nil {
			t.Fatalf("%s: read item: %v", stage, err)
		}
		if detail.Item.ActiveRevision == nil || detail.Item.ActiveRevision.ID != f.first.ID {
			t.Fatalf("%s: active revision = %+v, want %s", stage, detail.Item.ActiveRevision, f.first.ID)
		}
		approved := 0
		for _, rev := range detail.Revisions {
			if (rev.ID == f.first.ID || rev.ID == update.ID) && rev.Approval != nil {
				approved++
			}
		}
		if approved != 2 {
			t.Fatalf("%s: approved revisions = %d, want 2", stage, approved)
		}
	}

	// 2. Hand over back to command: approval and promotion survive, and prior
	// package.list status never satisfies command-route inventory verification.
	f.route(t, pkgcatalogue.RouteCommand)
	assertApprovalAndPromotionPreserved("declaration->command")
	assignment := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, update.ID)
	reconciled := f.reconcile(t)
	if reconciled.Queued != 0 || reconciled.InventoryRequested != 1 {
		t.Fatalf("reconcile after declaration handover = %+v, want 0 queued and 1 inventory requested", reconciled)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateAwaitingInventory {
		t.Fatalf("state without fresh InstalledApplicationList = %q, want awaiting-inventory", got.State)
	}
	f.answerInventory(t, e, apps(tool(f.first.TargetVersion)))
	if got := f.reconcile(t); got.Queued != 1 {
		t.Fatalf("reconcile after fresh inventory = %+v, want 1 queued", got)
	}
	install, installManifest := f.sent(t, e)
	f.fetched(t, installManifest, update)
	f.answer(t, e, install, nil)
	verify, _ := f.next(t, e)
	f.answer(t, e, verify, apps(tool(update.TargetVersion)))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified || got.Observation.Version == nil || *got.Observation.Version != update.TargetVersion {
		t.Fatalf("command update was not verified after handover: %+v", got)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}

	// Withdrawing a verified signed package assignment leaves the recorded
	// delivery intact. The Mac receives no command, and the audit names the
	// actor and withdrawn assignment.
	if got := f.reconcile(t); len(got.Targets) != 0 || got.Queued != 0 || got.InventoryRequested != 0 || len(got.Failures) != 0 {
		t.Fatalf("reconcile after signed package withdrawal = %+v, want no targets or work", got)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil {
		t.Fatalf("poll after signed package withdrawal: %v", err)
	}
	if reply.Command != nil {
		t.Fatalf("signed package withdrawal sent %q", reply.Command.RequestType)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries
 WHERE enrolment_id=$1 AND command_uuid=$2 AND verification_state='installed' AND expected_version=$3`, e, install, update.TargetVersion); n != 1 {
		t.Fatalf("withdrawal failed to retain the verified delivery for %s", install)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.assignment-withdrawn'
 AND subject_id=$1 AND actor_user_id=$2 AND data->>'assignmentId'=$3`, f.item, f.owner.UserID, assignment.ID); n != 1 {
		t.Fatalf("withdrawal audits for the exact assignment and actor = %d, want 1", n)
	}

	// 3. Hand over to patcher, then back to command: approval and promotion
	// survive every switch, and companion approval policy stays explicit.
	f.route(t, pkgcatalogue.RoutePatcher)
	assertApprovalAndPromotionPreserved("command->patcher")
	if got := f.reconcile(t); got.Queued != 0 {
		t.Fatalf("patcher route queued %d installs", got.Queued)
	}
	f.route(t, pkgcatalogue.RouteCommand)
	assertApprovalAndPromotionPreserved("patcher->command")
	companionOffer := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	f.reported(t, e, apps())
	req, created := f.submit(t, token, companionOffer, "handover-companion-request")
	if !created || req.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("companion request after handover: created=%v state=%q, want awaiting-approval", created, req.State)
	}
}

// Execution paths must recheck delivery_route under lock so stale or mixed
// route state can never queue command installs or serve companion offers when
// another route owns the title (#1710).
func TestDeliveryRouteRefusesStaleAndCrossRouteExecution(t *testing.T) {
	t.Parallel()
	t.Run("standing reconcile refuses non-command route", func(t *testing.T) {
		f, _ := newHostedFixture(t)
		e := f.mac(t, 8191)
		assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
		f.reported(t, e, apps())
		f.exec(t, `UPDATE mdm_package_catalogue_items SET delivery_route=$2 WHERE id=$1`, f.item, pkgcatalogue.RoutePatcher)
		if got := f.reconcile(t); got.Queued != 0 || f.deliveries(t, e) != 0 {
			t.Fatalf("reconcile queued under patcher route: queued=%d deliveries=%d", got.Queued, f.deliveries(t, e))
		}
	})
	t.Run("standing sweep refuses non-command route", func(t *testing.T) {
		f, _ := newHostedFixture(t)
		e := f.mac(t, 8191)
		assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, e, apps())
		f.exec(t, `UPDATE mdm_package_catalogue_items SET delivery_route=$2 WHERE id=$1`, f.item, pkgcatalogue.RoutePatcher)
		worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
		if err != nil {
			t.Fatal(err)
		}
		worker.SetPageSizeForTest(10)
		for range 2 {
			if err := worker.Tick(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
		if n := f.deliveries(t, e); n != 0 {
			t.Fatalf("standing sweep queued %d installs under patcher route, want 0", n)
		}
	})
	t.Run("companion self-service refuses non-command route", func(t *testing.T) {
		f, _ := newHostedFixture(t)
		left := 100
		if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
			t.Fatal(err)
		}
		e1, e2 := f.mac(t, 8191), f.mac(t, 8191)
		token1, _ := f.agentMac(t, e1)
		token2, _ := f.agentMac(t, e2)
		companion := f.offer(t, f.groupOf(t, e1, e2), pkgcatalogue.ApprovalRequired)
		pending, created := f.submit(t, token1, companion, "before-route-change")
		if !created || pending.State != pkgcatalogue.RequestAwaitingApproval {
			t.Fatalf("seed pending companion request: created=%v state=%q", created, pending.State)
		}
		f.exec(t, `UPDATE mdm_package_catalogue_items SET delivery_route=$2 WHERE id=$1`, f.item, pkgcatalogue.RouteDeclaration)
		if items := f.offered(t, token2); len(items) != 0 {
			t.Errorf("companion catalogue listed %d items under declaration route, want 0", len(items))
		}
		if _, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token2, submission("after-route-change", "install", companion)); created || !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Errorf("companion submission under declaration route: created=%v, err=%v, want not found", created, err)
		}
		if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(pending.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) {
			t.Errorf("companion approval under declaration route = %v, want conflict", err)
		}
		if n := f.deliveries(t, e1); n != 0 {
			t.Errorf("companion approval queued %d installs under declaration route, want 0", n)
		}
	})
}

// Existing app.managed ownership (confirmed latch or assigned declaration naming
// the same bundle directly or via AppStoreID) is never taken over by package
// catalogue delivery (#1710). Unrelated app.managed declarations do not block.
func TestManagedAppOwnershipBlocksCatalogueDelivery(t *testing.T) {
	t.Parallel()
	t.Run("confirmed latch blocks all catalogue routes while unrelated app.managed does not", func(t *testing.T) {
		f, _ := newHostedFixture(t)
		left := 100
		if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
			t.Fatal(err)
		}
		clean, owned := f.mac(t, 8191), f.mac(t, 8191)
		engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).
			WithStatusSubscriptionsEnabled(true).WithOptionalPackageMaterialiser(f.service)
		f.optionalDevice(t, engine, clean)
		f.optionalDevice(t, engine, owned)
		// Control Mac has unrelated managed-app declarations, including an
		// unmapped AppStoreID (e.g. a management app or unrelated Store title).
		f.seedManagedAppDeclaration(t, clean, "example.managed-app.unrelated-bundle", `{"BundleID":"com.example.selfservice","InstallBehavior":{"Install":"Required"}}`)
		f.seedManagedAppDeclaration(t, clean, "example.managed-app.unmapped-store", `{"AppStoreID":"999888777","InstallBehavior":{"Install":"Required"}}`)
		f.seedManagedAppOwnership(t, owned, toolItem.TargetBundleIdentifier)

		// Declaration route refuses the owned Mac and still allows the control Mac.
		f.route(t, pkgcatalogue.RouteDeclaration)
		ownedGroup := f.groupOf(t, owned)
		if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
			GroupID: ownedGroup.String(), Approval: pkgcatalogue.ApprovalNotRequired,
			RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: owned.String(),
		}); created || !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
			t.Fatalf("System View offer on app.managed-owned Mac: created=%v, err=%v, want conflict", created, err)
		}
		cleanOffer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
			GroupID: f.groupOf(t, clean).String(), Approval: pkgcatalogue.ApprovalNotRequired,
			RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: clean.String(),
		})
		if err != nil || !created {
			t.Fatalf("System View offer on control Mac with unrelated app.managed: created=%v, err=%v", created, err)
		}
		if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(cleanOffer.ID)); err != nil {
			t.Fatal(err)
		}
		f.drainDeclarativeSyncs(t, clean)
		f.drainDeclarativeSyncs(t, owned)

		// Command route refuses one-off install, companion Self Service, and standing assignments on owned.
		f.route(t, pkgcatalogue.RouteCommand)
		if _, err := f.service.InstallOnMac(f.ctx, f.owner, owned, f.item, uuid.MustParse(f.first.ID), "owned-one-off-refused"); !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
			t.Errorf("one-off install on app.managed-owned Mac = %v, want conflict", err)
		}
		ownedToken, _ := f.agentMac(t, owned)
		companion := f.offer(t, ownedGroup, pkgcatalogue.ApprovalNotRequired)
		if _, created, err := f.service.SubmitSelfServiceRequest(f.ctx, ownedToken, submission("owned-companion", "install", companion)); created || !errors.Is(err, pkgcatalogue.ErrConflict) {
			t.Errorf("companion submission on app.managed-owned Mac: created=%v, err=%v, want conflict", created, err)
		}
		if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(companion.ID)); err != nil {
			t.Fatal(err)
		}

		assign(t, f, "enrolment", owned, pkgcatalogue.PolicyFixed, f.first.ID)
		assign(t, f, "enrolment", clean, pkgcatalogue.PolicyFixed, f.first.ID)
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, owned.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, owned, apps())
		f.reported(t, clean, apps())
		reconciled := f.reconcile(t)
		if reconciled.Queued != 1 || f.deliveries(t, owned) != 0 || f.deliveries(t, clean) != 1 {
			t.Errorf("reconcile with app.managed ownership: queued=%d owned=%d clean=%d, want 1/0/1",
				reconciled.Queued, f.deliveries(t, owned), f.deliveries(t, clean))
		}
		if got := f.target(t, owned); got.State != pkgcatalogue.StateIneligible || got.IneligibleReason == nil || *got.IneligibleReason != pkgcatalogue.IneligibleUpdateOwner {
			t.Errorf("owned Mac assignment status = %+v, want ineligible/%s", got, pkgcatalogue.IneligibleUpdateOwner)
		}
		worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
		if err != nil {
			t.Fatal(err)
		}
		worker.SetPageSizeForTest(10)
		for range 2 {
			if err := worker.Tick(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
		if n := f.deliveries(t, owned); n != 0 {
			t.Errorf("standing sweep queued %d installs on app.managed-owned Mac, want 0", n)
		}
	})

	t.Run("assigned app.managed declaration by AppStoreID, BundleID or AppComposedIdentifier blocks publication and delivery", func(t *testing.T) {
		f, _ := newHostedFixture(t)
		byStore, byBundle, byComposed := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191)
		engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).
			WithStatusSubscriptionsEnabled(true).WithOptionalPackageMaterialiser(f.service)
		f.optionalDevice(t, engine, byStore)
		bundleReq := f.optionalDevice(t, engine, byBundle)

		// AppStoreID linked through verified asset-bundle metadata preserves Store licensing.
		f.exec(t, `INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES('444555666',$1,clock_timestamp())`,
			toolItem.TargetBundleIdentifier)
		f.seedManagedAppDeclaration(t, byStore, "example.managed-app.store", `{"AppStoreID":"444555666","InstallBehavior":{"Install":"Required"}}`)
		f.seedManagedAppDeclaration(t, byComposed, "example.managed-app.composed", `{"AppComposedIdentifier":"com.example.tool TEAM123456","InstallBehavior":{"Install":"Required"}}`)

		if _, err := f.service.InstallOnMac(f.ctx, f.owner, byStore, f.item, uuid.MustParse(f.first.ID), "store-owned-one-off"); !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
			t.Errorf("one-off install on AppStoreID-owned Mac = %v, want conflict", err)
		}
		if _, err := f.service.InstallOnMac(f.ctx, f.owner, byComposed, f.item, uuid.MustParse(f.first.ID), "composed-owned-one-off"); !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
			t.Errorf("one-off install on AppComposedIdentifier-owned Mac = %v, want conflict", err)
		}

		f.route(t, pkgcatalogue.RouteDeclaration)
		if _, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
			GroupID: f.groupOf(t, byStore).String(), Approval: pkgcatalogue.ApprovalNotRequired,
			RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: byStore.String(),
		}); created || !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
			t.Errorf("System View offer on AppStoreID-owned Mac: created=%v, err=%v, want conflict", created, err)
		}

		// Publish cleanly to byBundle, fetch manifest and package, then assign
		// app.managed for the same bundle: cached URLs, DDM readback, evidence
		// and refresh must all stop immediately.
		bundleInput := pkgcatalogue.OfferInput{
			GroupID: f.groupOf(t, byBundle).String(), Approval: pkgcatalogue.ApprovalNotRequired,
			RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, SystemViewEnrolmentID: byBundle.String(),
		}
		offer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, bundleInput)
		if err != nil || !created {
			t.Fatalf("publish initial System View offer: created=%v, err=%v", created, err)
		}
		router, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
		if err != nil {
			t.Fatal(err)
		}
		get := func(signedURL string) *httptest.ResponseRecorder {
			t.Helper()
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, signedURL, nil))
			return response
		}
		identifier := declarative.OptionalPackagePrefix + offer.ID
		bundleReq.Endpoint, bundleReq.Data = "declaration/configuration/"+identifier, nil
		configResp, err := engine.Serve(f.ctx, bundleReq)
		var envelope struct {
			Payload struct{ ManifestURL string }
		}
		if err != nil || json.Unmarshal(configResp.Body, &envelope) != nil || envelope.Payload.ManifestURL == "" {
			t.Fatalf("read initial System View configuration: %v", err)
		}
		manifestResp := get(envelope.Payload.ManifestURL)
		var doc struct {
			Items []struct {
				Assets []struct {
					URL string `plist:"url"`
				} `plist:"assets"`
			} `plist:"items"`
		}
		if manifestResp.Code != http.StatusOK || plist.Unmarshal(manifestResp.Body.Bytes(), &doc) != nil || len(doc.Items) != 1 || len(doc.Items[0].Assets) != 1 {
			t.Fatalf("initial manifest status=%d, want 200 with one asset", manifestResp.Code)
		}
		packageURL := doc.Items[0].Assets[0].URL
		if pkgResp := get(packageURL); pkgResp.Code != http.StatusOK {
			t.Fatalf("initial package status=%d, want 200", pkgResp.Code)
		}

		// Now assign an app.managed declaration for the same bundle.
		f.seedManagedAppDeclaration(t, byBundle, "example.managed-app.bundle", `{"BundleID":"com.example.tool","InstallBehavior":{"Install":"Required"}}`)
		for resource, signed := range map[string]string{"manifest": envelope.Payload.ManifestURL, "package": packageURL} {
			if status := get(signed).Code; status != http.StatusNotFound {
				t.Errorf("cached %s after app.managed assignment: status=%d, want 404", resource, status)
			}
		}
		if resp, err := engine.Serve(f.ctx, bundleReq); !errors.Is(err, declarative.ErrDeclarationNotFound) || len(resp.Body) != 0 {
			t.Errorf("DDM readback after app.managed assignment: err=%v, want not found", err)
		}
		offers, err := f.service.ReadSelfServiceOffers(f.ctx, f.auditor, f.item, uuid.Nil)
		if err != nil || len(offers.Items) != 1 || offers.Items[0].SystemView == nil || offers.Items[0].SystemView.Available {
			t.Errorf("System View offer read after app.managed assignment: err=%v offers=%+v, want Available=false", err, offers.Items)
		}
		bundleInput.RefreshSystemView = true
		if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, bundleInput); !errors.Is(err, pkgcatalogue.ErrConflict) || errors.Is(err, pkgcatalogue.ErrDeliveryRoute) {
			t.Errorf("System View refresh after app.managed assignment = %v, want conflict", err)
		}
	})
}
