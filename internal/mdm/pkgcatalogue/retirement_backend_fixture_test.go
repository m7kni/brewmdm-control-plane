package pkgcatalogue_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestCatalogueRetirementMountedHistory(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	f.enableHosted(t)
	fallback := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "1.1.0", "1.1.0" })
	f.promote(t, f.first)
	e := f.mac(t, 8191)
	group := f.groupOf(t, e)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFollowApproved, "")
	original := f.readBack(t, f.item, f.first.ID)

	const origin = "https://console.example.test"
	pool := f.h.ApplicationPool()
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}
	issueCookie := func(session auth.Session) (token, csrf string) {
		t.Helper()
		cred, err := auth.NewSessionCredentials(session.Scope, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cookieDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), cred.SessionToken...))
		csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), cred.CSRFToken...))
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, session.ID, cookieDigest[:], csrfDigest[:]); err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(cred.SessionToken), base64.RawURLEncoding.EncodeToString(cred.CSRFToken)
	}
	ownerToken, ownerCSRF := issueCookie(f.owner)
	auditorToken, auditorCSRF := issueCookie(f.auditor)
	base := origin + "/api/v1/mdm/package-catalogue/items/" + f.item.String()
	post := func(path, body, token, csrf string, status int) []byte {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, base+path, strings.NewReader(body)).WithContext(f.ctx)
		r.Header.Set("Cookie", "__Host-brewmdm-session="+token+"; __Host-brewmdm-csrf="+csrf)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		router.ServeHTTP(out, r)
		if out.Code != status {
			t.Fatalf("%s status=%d want %d: %s", path, out.Code, status, out.Body.String())
		}
		return out.Body.Bytes()
	}
	path := "/revisions/" + f.first.ID + "/retirement"
	body := `{"packageSha256":"` + f.first.PackageSHA256 + `"}`
	post(path, `{"packageSha256":"`+strings.Repeat("0", 64)+`"}`, ownerToken, ownerCSRF, http.StatusConflict)
	post(path, body, auditorToken, auditorCSRF, http.StatusForbidden)
	post("/retirement", `{"uninstall":true}`, ownerToken, ownerCSRF, http.StatusBadRequest)
	var revision pkgcatalogue.Revision
	first := post(path, body, ownerToken, ownerCSRF, http.StatusOK)
	if err := json.Unmarshal(first, &revision); err != nil || revision.RetiredAt == nil || revision.Approval == nil || revision.Active || revision.ID != f.first.ID {
		t.Fatalf("retirement did not preserve the named revision and approval: %v", err)
	}
	if again := post(path, body, ownerToken, ownerCSRF, http.StatusOK); !bytes.Equal(first, again) {
		t.Fatal("repeated retirement changed the receipt")
	}
	detail, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
	if err != nil || detail.Item.RetiredAt != nil || detail.Item.ActiveRevision != nil || len(detail.Promotions) != 1 || detail.Promotions[0].RevisionID != f.first.ID ||
		!bytes.Equal(f.readBack(t, f.item, f.first.ID), original) {
		t.Fatal("retiring an active revision changed history or promoted a fallback")
	}
	post("/assignments", `{"targetKind":"group","targetId":"`+group.String()+`","versionPolicy":"fixed","revisionId":"`+f.first.ID+`"}`, ownerToken, ownerCSRF, http.StatusConflict)
	post("/self-service-offers", `{"groupId":"`+group.String()+`","versionPolicy":"fixed","revisionId":"`+f.first.ID+`","approval":"required"}`, ownerToken, ownerCSRF, http.StatusConflict)
	f.reported(t, e, apps())
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 0 {
		t.Fatal("a waiting follower reconciled after active retirement")
	}
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil || f.deliveries(t, e) != 0 {
		t.Fatalf("scheduled reconcile delivered for a waiting follower: %v", err)
	}
	if _, err := f.service.InstallOnMac(f.ctx, f.owner, e, f.item, uuid.MustParse(f.first.ID), "fixture-install-retired-version"); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("explicit retired revision remained installable: %v", err)
	}
	f.promote(t, fallback)
	var item pkgcatalogue.Item
	if err := json.Unmarshal(post("/retirement", `{}`, ownerToken, ownerCSRF, http.StatusOK), &item); err != nil || item.RetiredAt == nil || item.ActiveRevision != nil {
		t.Fatalf("item retirement did not clear the active pointer: %v", err)
	}
	post("/reconciliation", `{}`, ownerToken, ownerCSRF, http.StatusConflict)
	if _, err := f.service.RetryDeliveries(f.ctx, f.owner, f.item, uuid.Nil, []uuid.UUID{uuid.New()}); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("retired item did not refuse retry: %v", err)
	}
	if _, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, strings.NewReader("not read"), -1, nil); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("retired item admitted an upload: %v", err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND actor_user_id=$2 AND data->>'sessionId'=$3
 AND event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired')`, f.item, f.owner.UserID, f.owner.ID); n != 2 {
		t.Fatalf("retirement audit count=%d want two attributed changes", n)
	}
}

func retirementQueueState(t *testing.T, f *vendorFixture, delivery appinstall.Delivery, want string, sent bool) {
	t.Helper()
	var state string
	var dispatched bool
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT q.state, q.sent_at IS NOT NULL FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, delivery.CommandUUID).Scan(&state, &dispatched)
	if err != nil || state != want || dispatched != sent {
		t.Fatalf("queue state=%s dispatched=%v; want %s/%v: %v", state, dispatched, want, sent, err)
	}
}

func TestCatalogueRetirementExactQueueBoundaries(t *testing.T) {
	t.Parallel()
	f, vendor, hosted, vendorPackage := retirementLinkFixture(t)
	queued, deferred, sent, late, raw := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191)
	failed := f.mac(t, 8191)
	const key = "fixture-retire-queued-vendor"
	q := selectForRetirementLink(t, f, queued, uuid.Nil, key)
	d := selectForRetirementLink(t, f, deferred, uuid.Nil, "fixture-retire-deferred-vendor")
	m := selectForRetirementLink(t, f, sent, uuid.Nil, "fixture-retire-sent-vendor")
	l := selectForRetirementLink(t, f, late, uuid.Nil, "fixture-retire-late-vendor")
	failedDelivery := selectForRetirementLink(t, f, failed, uuid.Nil, "fixture-retire-failed-vendor")
	separate, err := f.apps.Create(f.ctx, f.owner, appinstall.Input{Package: vendorPackage, EnrolmentID: raw.String(),
		BundleIdentifier: toolItem.TargetBundleIdentifier, ExpectedVersion: vendor.TargetVersion, IdempotencyKey: "fixture-retire-raw-vendor"})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct {
		enrolment uuid.UUID
		delivery  appinstall.Delivery
	}{{deferred, d}, {sent, m}, {late, l}, {failed, failedDelivery}} {
		if id, kind := f.next(t, target.enrolment); id != target.delivery.CommandUUID || kind != "InstallEnterpriseApplication" {
			t.Fatal("fixture did not claim the expected vendor command")
		}
	}
	f.answered(t, deferred, d.CommandUUID, "NotNow")
	retirementQueueState(t, f, d, "queued", true)
	f.answered(t, failed, failedDelivery.CommandUUID, "Error")
	retirementQueueState(t, f, failedDelivery, "failed", true)
	failedManifest := f.vendorManifestID(t, failed)
	before, err := f.apps.Manifest(f.ctx, failedManifest)
	if err != nil {
		t.Fatalf("previously sent vendor asset was unavailable before retirement: %v", err)
	}
	f.promote(t, hosted)
	if _, err := f.service.RetireRevision(f.ctx, f.owner, f.item, uuid.MustParse(vendor.ID), sha256.Sum256(f.readBack(t, f.item, vendor.ID))); err != nil {
		t.Fatal(err)
	}
	retirementQueueState(t, f, q, "cancelled", false)
	retirementQueueState(t, f, d, "cancelled", true)
	retirementQueueState(t, f, m, "in_flight", true)
	retirementQueueState(t, f, separate, "queued", false)
	retirementQueueState(t, f, failedDelivery, "failed", true)
	if after, err := f.apps.Manifest(f.ctx, failedManifest); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("retirement changed the existing fetch authority of an already-sent failed command: %v", err)
	}
	if again := selectForRetirementLink(t, f, queued, uuid.Nil, key); again.ID != q.ID || again.ManifestURL != q.ManifestURL {
		t.Fatal("retirement changed the replayed selection")
	}
	for _, e := range []uuid.UUID{queued, deferred, sent} {
		if reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"}); err != nil || reply.Command != nil {
			t.Fatalf("retired work was offered again: %v", err)
		}
	}
	if _, err := f.apps.Manifest(f.ctx, f.vendorManifestID(t, deferred)); !errors.Is(err, appinstall.ErrNotFound) {
		t.Fatalf("cancelled vendor manifest remained fetchable: %v", err)
	}
	if _, err := f.apps.Manifest(f.ctx, f.vendorManifestID(t, sent)); err != nil {
		t.Fatalf("already dispatched vendor manifest lost its authority: %v", err)
	}
	f.answered(t, sent, m.CommandUUID, "Acknowledged")
	retirementQueueState(t, f, m, "acknowledged", true)
	f.answered(t, late, l.CommandUUID, "NotNow")
	retirementQueueState(t, f, l, "cancelled", true)
	if n := f.count(t, `SELECT count(*) FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id WHERE c.command_uuid=$1 AND r.status='NotNow'`, l.CommandUUID); n != 1 {
		t.Fatalf("late NotNow result lost: count=%d", n)
	}
}

func TestCatalogueRetirementHostedDispatch(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	sent, _ := f.queuedInstall(t)
	deferred, _ := f.queuedInstall(t)
	sentID, sentURL := f.sent(t, sent)
	deferredID, deferredURL := f.sent(t, deferred)
	sentPackage, original := f.fetched(t, sentURL, f.first)
	deferredPackage, _ := f.fetched(t, deferredURL, f.first)
	f.answered(t, deferred, deferredID, "NotNow")
	if _, err := f.service.RetireItem(f.ctx, f.owner, f.item); err != nil {
		t.Fatal(err)
	}
	f.refuses(t, "cancelled hosted delivery", deferredURL, deferredPackage)
	for _, e := range []uuid.UUID{sent, deferred} {
		if reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"}); err != nil || reply.Command != nil && reply.Command.RequestType == "InstallEnterpriseApplication" {
			t.Fatalf("retirement emitted a new hosted command: %v", err)
		}
	}
	if again, err := f.fetch(t, sentPackage); err != nil || !bytes.Equal(again, original) {
		t.Fatalf("already-issued hosted bytes were not retained: %v", err)
	}
	f.answered(t, sent, sentID, "Acknowledged")
	var state string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT q.state FROM mdm_enrolment_queue q
 JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, sentID).Scan(&state); err != nil || state != "acknowledged" {
		t.Fatalf("already-issued hosted result did not settle: state=%s err=%v", state, err)
	}
	if again, err := f.fetch(t, sentPackage); err != nil || !bytes.Equal(again, original) {
		t.Fatalf("acknowledged hosted bytes were not retained: %v", err)
	}
}

func TestCatalogueRetirementTargetLockReread(t *testing.T) {
	t.Parallel()
	f, _, _, _ := retirementLinkFixture(t)
	known, other := f.mac(t, 8191), f.mac(t, 8191)
	first := selectForRetirementLink(t, f, known, uuid.Nil, "fixture-retirement-known-target")
	holder, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	if _, err := mdm.LockTargetMutationScope(f.ctx, holder, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{known}}); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := holder.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := f.service.RetireItem(f.ctx, f.owner, f.item)
		result <- err
	}()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
waitForTarget:
	for {
		select {
		case err := <-result:
			t.Fatalf("retirement finished before acquiring the known target: %v", err)
		case <-f.ctx.Done():
			t.Fatal("retirement did not reach the target lock")
		case <-tick.C:
			var blocked bool
			if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break waitForTarget
			}
		}
	}
	second := selectForRetirementLink(t, f, other, uuid.Nil, "fixture-retirement-new-target")
	if err := holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, pkgcatalogue.ErrConflict) {
			t.Fatalf("retirement did not refuse its stale target set: %v", err)
		}
	case <-f.ctx.Done():
		t.Fatal("retirement did not finish after releasing the lock")
	}
	retirementQueueState(t, f, first, "queued", false)
	retirementQueueState(t, f, second, "queued", false)
	if _, err := f.service.RetireItem(f.ctx, f.owner, f.item); err != nil {
		t.Fatal(err)
	}
	retirementQueueState(t, f, first, "cancelled", false)
	retirementQueueState(t, f, second, "cancelled", false)
}

func TestCatalogueRetirementOptionalAndCompanion(t *testing.T) {
	t.Parallel()
	t.Run("optional", func(t *testing.T) {
		f := newDeliveryFixture(t)
		f.enableHosted(t)
		f.route(t, pkgcatalogue.RouteDeclaration)
		e := f.mac(t, 8191)
		engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true).WithOptionalPackageMaterialiser(f.service)
		req := f.optionalDevice(t, engine, e)
		group := f.groupOf(t, e)
		offer, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: group.String(),
			RevisionID: f.first.ID, VersionPolicy: pkgcatalogue.PolicyFixed, Approval: pkgcatalogue.ApprovalNotRequired, SystemViewEnrolmentID: e.String()})
		if err != nil {
			t.Fatal(err)
		}
		id := declarative.OptionalPackagePrefix + offer.ID
		req.Endpoint = "declaration/configuration/" + id
		response, err := engine.Serve(f.ctx, req)
		var body struct {
			Payload struct {
				ManifestURL       string
				InstallBehavior   struct{ Install string }
				UninstallBehavior *struct{ Remove bool }
			}
		}
		if err != nil || json.Unmarshal(response.Body, &body) != nil || body.Payload.InstallBehavior.Install != "Optional" ||
			(body.Payload.UninstallBehavior != nil && body.Payload.UninstallBehavior.Remove) {
			t.Fatalf("fixture did not serve a non-removing Optional declaration: %v", err)
		}
		if _, err := f.manifest(t, body.Payload.ManifestURL); err != nil {
			t.Fatal(err)
		}
		other := f.mac(t, 8191)
		otherRequest := f.optionalDevice(t, engine, other)
		otherRevision := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "2.0.0", "2.0.0" })
		otherOffer, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: f.groupOf(t, other).String(),
			RevisionID: otherRevision.ID, VersionPolicy: pkgcatalogue.PolicyFixed, Approval: pkgcatalogue.ApprovalNotRequired, SystemViewEnrolmentID: other.String()})
		if err != nil {
			t.Fatal(err)
		}
		otherRequest.Endpoint = "declaration/configuration/" + declarative.OptionalPackagePrefix + otherOffer.ID
		if _, err := f.service.RetireRevision(f.ctx, f.owner, f.item, uuid.MustParse(f.first.ID), sha256.Sum256(f.readBack(t, f.item, f.first.ID))); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Serve(f.ctx, otherRequest); err != nil {
			t.Fatalf("retirement removed a sibling Optional declaration: %v", err)
		}
		if _, err := engine.Serve(f.ctx, req); !errors.Is(err, declarative.ErrDeclarationNotFound) {
			t.Fatalf("retired declaration remained available: %v", err)
		}
		if _, err := f.manifest(t, body.Payload.ManifestURL); !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Fatalf("retired optional asset remained available: %v", err)
		}
		if n := f.count(t, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND d.identifier IN ($2,$3)`, e, id, id+".activation"); n != 0 {
			t.Fatal("retirement left a reserved optional assignment on the Mac")
		}
		if n := f.count(t, `SELECT count(*) FROM mdm_declarations WHERE identifier IN ($1,$2)`, id, id+".activation"); n != 2 {
			t.Fatal("retirement deleted declaration history")
		}
		if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeclarativeManagement'`, e); n == 0 {
			t.Fatal("retirement did not queue ordinary manifest sync")
		}
		if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type IN ('InstallEnterpriseApplication','RemoveApplication','EraseDevice')`, e); n != 0 {
			t.Fatal("retirement queued an install or removal command rather than ordinary sync")
		}
	})
	t.Run("companion", func(t *testing.T) {
		f := newDeliveryFixture(t)
		left := 5
		if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
			t.Fatal(err)
		}
		e := f.mac(t, 8191)
		token, _ := f.agentMac(t, e)
		offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
		const key = "fixture-retire-pending-request"
		request, _ := f.submit(t, token, offer, key)
		if len(f.offered(t, token)) != 1 || request.State != pkgcatalogue.RequestAwaitingApproval {
			t.Fatal("fixture did not expose an offer with an undecided request")
		}
		if _, err := f.service.RetireRevision(f.ctx, f.owner, f.item, uuid.MustParse(f.first.ID), sha256.Sum256(f.readBack(t, f.item, f.first.ID))); err != nil {
			t.Fatal(err)
		}
		if len(f.offered(t, token)) != 0 {
			t.Fatal("request history kept a retired offer available")
		}
		if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) {
			t.Fatalf("retired offer remained approvable: %v", err)
		}
		if _, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID), "No longer offered"); !errors.Is(err, pkgcatalogue.ErrConflict) {
			t.Fatalf("retired request remained actionable: %v", err)
		}
		if replay, created := f.submit(t, token, offer, key); created || replay.ID != request.ID || replay.State != pkgcatalogue.RequestFailed || replay.DeliveryID != nil {
			t.Fatal("same-key request replay did not return the closed request")
		}
		if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("fixture-fresh-retired-request", "install", offer)); !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Fatalf("a new retired offer request was not refused: %v", err)
		}
	})
}
