package pkgcatalogue_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// requestBudget admits a fixed number of new requests.
type requestBudget struct{ left *int }

func (b requestBudget) AdmitCatalogueRequest(context.Context, pgx.Tx, string, uint64) error {
	if *b.left == 0 {
		return quota.ErrExhausted
	}
	*b.left--
	return nil
}

func newSelfServiceFixture(t *testing.T) deliveryFixture {
	t.Helper()
	f, left := newDeliveryFixture(t), 100
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	return f
}

// agentMac is silentMac after a fresh inventory answer without the item.
func (f deliveryFixture) agentMac(t *testing.T, e uuid.UUID) (endpoint.SessionTokenDigest, uuid.UUID) {
	t.Helper()
	token, deviceID := f.silentMac(t, e)
	f.reported(t, e, apps())
	return token, deviceID
}

// silentMac gives enrolment e an enrolled agent device with an active device
// session and one verified correlation, as a Mac running the daemon has. It has
// answered no inventory query.
func (f deliveryFixture) silentMac(t *testing.T, e uuid.UUID) (endpoint.SessionTokenDigest, uuid.UUID) {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	secret := selfServiceFixtureSecret(deviceID)
	token := sha256.Sum256(secret[:])
	evidence := sha256.Sum256([]byte("evidence-" + deviceID.String()))
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$2,'test','active',clock_timestamp(),$3,'macos','/opt/homebrew')`, []any{deviceID, "self-service mac " + deviceID.String(), f.owner.UserID}},
		{`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,'key','active',clock_timestamp())`, []any{keyID, deviceID}},
		{`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
VALUES($1,$2,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challengeID, deviceID, keyID}},
		{`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{sessionID, deviceID, keyID, challengeID, token[:]}},
		{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
VALUES(gen_random_uuid(),$1,$2,'verified','verified','{}'::jsonb,$3,clock_timestamp())`, []any{channel, deviceID, evidence[:]}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return endpoint.SessionTokenDigest(token[:]), deviceID
}

func selfServiceFixtureSecret(deviceID uuid.UUID) [sha256.Size]byte {
	return sha256.Sum256([]byte("self-service-session-" + deviceID.String()))
}

// groupOf creates a static group whose current revision holds the enrolments
// as agentless members.
func (f deliveryFixture) groupOf(t *testing.T, enrolments ...uuid.UUID) uuid.UUID {
	t.Helper()
	id := f.group(t, enrolments[0])
	for _, e := range enrolments[1:] {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, id, e); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

var staff = pkgcatalogue.DeviceLocalUser{UID: 501, AuditSessionID: 100017}

func (f deliveryFixture) offered(t *testing.T, token endpoint.SessionTokenDigest) []pkgcatalogue.DeviceOfferedItem {
	t.Helper()
	listed, err := f.service.DeviceSelfServiceCatalogue(f.ctx, token, pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: 2, LocalUser: staff})
	if err != nil {
		t.Fatal(err)
	}
	return listed.Items
}

func submission(key, body string, offer pkgcatalogue.Offer) pkgcatalogue.DeviceRequestInput {
	digest, fingerprint := sha256.Sum256([]byte(key)), sha256.Sum256([]byte(body))
	return pkgcatalogue.DeviceRequestInput{ItemID: uuid.MustParse(offer.ItemID), OfferID: uuid.MustParse(offer.ID), RevisionID: uuid.MustParse(*offer.RevisionID),
		LocalUser: staff, IdempotencyDigest: digest[:], RequestFingerprint: fingerprint[:]}
}

func (f deliveryFixture) submit(t *testing.T, token endpoint.SessionTokenDigest, offer pkgcatalogue.Offer, key string) (pkgcatalogue.SelfServiceRequest, bool) {
	t.Helper()
	request, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission(key, "install", offer))
	if err != nil {
		t.Fatal(err)
	}
	return request, created
}

func (f deliveryFixture) offer(t *testing.T, group uuid.UUID, approval string) pkgcatalogue.Offer {
	t.Helper()
	offer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: approval})
	if err != nil || !created {
		t.Fatalf("offer = %+v created %v: %v", offer, created, err)
	}
	return offer
}

func (f deliveryFixture) requestState(t *testing.T, id string) pkgcatalogue.SelfServiceRequest {
	t.Helper()
	page, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range page.Items {
		if request.ID == id {
			return request
		}
	}
	t.Fatalf("request %s not in %+v", id, page)
	return pkgcatalogue.SelfServiceRequest{}
}

// #1573 AC1: an Owner offers one approved revision to a group. A Mac in the
// group whose enrolment can take the delivery lists it; a Mac outside the
// group, and a Mac in the group without the issued install rights, do not. A
// withdrawn offer is listed nowhere.
func TestSelfServiceOfferIsListedOnlyOnEligibleMacs(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	inGroup, outside, noRights := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 0)
	inToken, _ := f.agentMac(t, inGroup)
	outToken, _ := f.agentMac(t, outside)
	noRightsToken, _ := f.silentMac(t, noRights)
	group := f.groupOf(t, inGroup, noRights)

	if items := f.offered(t, inToken); len(items) != 0 {
		t.Fatalf("listed before any offer: %+v", items)
	}
	offer := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	if again, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalRequired}); err != nil || created || again.ID != offer.ID {
		t.Fatalf("replayed offer = %+v created %v: %v", again, created, err)
	}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalNotRequired}); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("a different live offer for the group = %v, want ErrConflict", err)
	}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.auditor, f.item, pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved, Approval: pkgcatalogue.ApprovalRequired}); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("an auditor's offer = %v, want ErrForbidden", err)
	}

	items := f.offered(t, inToken)
	if len(items) != 1 || items[0].ItemID != f.item.String() || items[0].Source != "signed-package" || items[0].RevisionID != f.first.ID ||
		items[0].TargetVersion != "1.2.3" || items[0].Approval != "required" || items[0].OfferID != offer.ID || items[0].Request != nil {
		t.Fatalf("eligible Mac lists %+v", items)
	}
	if items := f.offered(t, outToken); len(items) != 0 {
		t.Fatalf("a Mac outside the group lists %+v", items)
	}
	if items := f.offered(t, noRightsToken); len(items) != 0 {
		t.Fatalf("a Mac without the install rights lists %+v", items)
	}
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, outToken, submission("outside", "install", offer)); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("a request from outside the group = %v, want ErrNotFound", err)
	}
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	if items := f.offered(t, inToken); len(items) != 0 {
		t.Fatalf("a withdrawn offer is still listed: %+v", items)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type IN ('mdm.self-service.offer-set','mdm.self-service.offer-withdrawn') AND subject_id=$1 AND actor_user_id=$2`, f.item, f.owner.UserID); n != 2 {
		t.Fatalf("offer audits = %d, want 2", n)
	}
	if n := f.deliveries(t, inGroup); n != 0 {
		t.Fatalf("an offer queued %d deliveries; only a request may", n)
	}
}

// #2901 AC2: the companion's browse carries the operator's description,
// category and icon. A category narrows the list by exact code points, as
// managed catalogue v2 defines it; an untrimmed category is invalid.
func TestSelfServiceCatalogueCarriesPresentationAndFiltersByCategory(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	group := f.groupOf(t, e)
	f.offer(t, group, pkgcatalogue.ApprovalNotRequired)

	if items := f.offered(t, token); len(items) != 1 || items[0].Description != "" || items[0].Category != "" || len(items[0].IconPNG) != 0 {
		t.Fatalf("an item without presentation lists %+v", items)
	}
	if _, err := f.service.SetPresentation(f.ctx, f.owner, f.item, "Draw diagrams", "Design", ""); err != nil {
		t.Fatal(err)
	}
	items := f.offered(t, token)
	if len(items) != 1 || items[0].Description != "Draw diagrams" || items[0].Category != "Design" {
		t.Fatalf("presentation not listed: %+v", items)
	}
	for category, want := range map[string]int{"Design": 1, "design": 0, "DESIGN": 0, "Utilities": 0} {
		listed, err := f.service.DeviceSelfServiceCatalogue(f.ctx, token, pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: 2, LocalUser: staff, Category: category})
		if err != nil || len(listed.Items) != want {
			t.Fatalf("category %q lists %d items, want %d: %v", category, len(listed.Items), want, err)
		}
	}
	for _, category := range []string{" Design ", "Design\n", "Des\u0085ign"} {
		if listed, err := f.service.DeviceSelfServiceCatalogue(f.ctx, token, pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: 2, LocalUser: staff, Category: category}); !errors.Is(err, pkgcatalogue.ErrInvalid) || len(listed.Items) != 0 {
			t.Fatalf("category %q = %d items, %v; want ErrInvalid", category, len(listed.Items), err)
		}
	}
	if listed, err := f.service.DeviceSelfServiceCatalogue(f.ctx, token, pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: 1, LocalUser: staff, Category: "Design"}); !errors.Is(err, pkgcatalogue.ErrInvalid) || len(listed.Items) != 0 {
		t.Fatalf("a version 1 category = %d items, %v; want ErrInvalid", len(listed.Items), err)
	}
}

// #1573 AC2, AC3: a request records the source, the stable item identifier and
// the revision. It waits for approval; retries and concurrent approvals give
// one fulfilment. It is queued, then awaits confirmation after the Mac
// acknowledges the install, and is confirmed only by a later inventory answer
// reporting the expected version.
func TestSelfServiceRequestWaitsForApprovalAndIsConfirmedOnlyByTheExpectedVersion(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	nameQuery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, e, nameQuery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"DeviceName": "Example Mac", "ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	token, deviceID := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)

	request, created := f.submit(t, token, offer, "first-submission")
	if !created || request.State != pkgcatalogue.RequestAwaitingApproval || request.Source != "signed-package" || request.ItemID != f.item.String() ||
		request.RevisionID != f.first.ID || request.TargetVersion != "1.2.3" || request.DeviceID != deviceID.String() || request.EnrolmentID != e.String() || request.LocalUID != 501 {
		t.Fatalf("new request = %+v created %v", request, created)
	}
	if replay, created := f.submit(t, token, offer, "first-submission"); created || replay.ID != request.ID {
		t.Fatalf("daemon retry = %+v created %v; want the same request", replay, created)
	}
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("first-submission", "a different body", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("the same key with a different body = %v, want ErrConflict", err)
	}
	if open, created := f.submit(t, token, offer, "second-submission"); created || open.ID != request.ID {
		t.Fatalf("a second request while one is open = %+v created %v; want the open request", open, created)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.self-service.requested' AND subject_id=$1 AND actor_device_id=$2 AND actor_user_id IS NULL`, request.ID, deviceID); n != 1 {
		t.Fatalf("request audits = %d, want 1", n)
	}
	if f.deliveries(t, e) != 0 {
		t.Fatal("a request that needs approval queued a delivery before approval")
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.auditor, uuid.MustParse(request.ID)); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("an auditor's approval = %v, want ErrForbidden", err)
	}

	var wg sync.WaitGroup
	results := make([]pkgcatalogue.SelfServiceRequest, 4)
	failures := make([]error, 4)
	for index := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[index], failures[index] = f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID))
		}()
	}
	wg.Wait()
	for index, failure := range failures {
		if failure != nil || results[index].State != pkgcatalogue.RequestQueued || results[index].DeliveryID == nil {
			t.Fatalf("approval %d = %+v: %v", index, results[index], failure)
		}
	}
	if f.deliveries(t, e) != 1 || f.count(t, `SELECT count(*) FROM mdm_self_service_fulfilments WHERE request_id=$1`, request.ID) != 1 {
		t.Fatalf("four approvals queued %d deliveries; want one fulfilment", f.deliveries(t, e))
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.application.delivery-requested' AND subject_id=$1 AND actor_user_id=$2`, e, f.owner.UserID); n != 1 {
		t.Fatalf("delivery audits = %d, want 1 attributed to the approver", n)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.self-service.approved' AND subject_id=$1 AND actor_user_id=$2`, request.ID, f.owner.UserID); n != 1 {
		t.Fatalf("approval audits = %d, want 1", n)
	}
	if listed := f.offered(t, token); len(listed) != 1 || listed[0].Request == nil || listed[0].Request.State != pkgcatalogue.RequestQueued {
		t.Fatalf("the Mac sees %+v", listed)
	}

	installUUID, requestType := f.next(t, e)
	if requestType != "InstallEnterpriseApplication" {
		t.Fatalf("the Mac was sent %s, want the install", requestType)
	}
	f.answer(t, e, installUUID, nil)
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestAwaitingConfirmation {
		t.Fatalf("after acknowledgement = %+v; an acknowledgement is not a confirmation", got)
	}
	verifyUUID, requestType := f.next(t, e)
	if requestType != "InstalledApplicationList" {
		t.Fatalf("the Mac was sent %s, want the verification query", requestType)
	}
	f.answer(t, e, verifyUUID, apps(tool("1.2.2")))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestAwaitingConfirmation {
		t.Fatalf("after an answer with another version = %+v; want awaiting-confirmation", got)
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerInventory(t, e, apps(tool("1.2.3")))
	got := f.requestState(t, request.ID)
	if got.State != pkgcatalogue.RequestConfirmed || got.Reason != nil || !got.StateAt.After(got.RequestedAt) {
		t.Fatalf("after the expected version = %+v; want confirmed with its time", got)
	}
	live, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, "")
	if err != nil {
		t.Fatal(err)
	}
	assertConsoleFixtureShape(t, live, "self-service-requests.json")
	liveOffers, err := f.service.ReadSelfServiceOffers(f.ctx, f.auditor, f.item, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	assertConsoleFixtureShape(t, liveOffers, "self-service-offers.json")
	if again, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); err != nil || again.State != pkgcatalogue.RequestConfirmed || f.deliveries(t, e) != 1 {
		t.Fatalf("approving again = %+v %v (deliveries %d)", again, err, f.deliveries(t, e))
	}
}

// #1573 AC2, AC3: an offer that needs no approval is fulfilled when the Mac
// asks, with no requester on the delivery and the request fact naming it. A
// refused install shows failed with its reason, and a new request after the
// failure is a new fulfilment.
func TestSelfServiceRequestWithoutApprovalQueuesAtOnceAndShowsFailure(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, deviceID := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)

	request, created := f.submit(t, token, offer, "unattended")
	if !created || request.State != pkgcatalogue.RequestQueued || request.DeliveryID == nil || request.DecidedByUserID != nil {
		t.Fatalf("request = %+v created %v; want queued at once", request, created)
	}
	if replay, created := f.submit(t, token, offer, "unattended"); created || replay.ID != request.ID || f.deliveries(t, e) != 1 {
		t.Fatalf("retry = %+v created %v deliveries %d; want one fulfilment", replay, created, f.deliveries(t, e))
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE id=$1 AND requested_by_user_id IS NULL AND requested_by_session_id IS NULL`, *request.DeliveryID); n != 1 {
		t.Fatal("a self-service delivery names a requester")
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.self-service.requested' AND subject_id=$1 AND actor_device_id=$2 AND data->>'deliveryId'=$3`, request.ID, deviceID, *request.DeliveryID); n != 1 {
		t.Fatalf("request audits naming the delivery = %d, want 1", n)
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("approving a request that needs none = %v, want ErrConflict", err)
	}
	f.failInstall(t, e)
	got := f.requestState(t, request.ID)
	if got.State != pkgcatalogue.RequestFailed || got.Reason == nil || *got.Reason != pkgcatalogue.FailureInstallRefused {
		t.Fatalf("after a refused install = %+v", got)
	}
	// The answer from before the failed delivery no longer decides a delivery.
	again, created := f.submit(t, token, offer, "after-failure")
	if !created || again.ID == request.ID || again.State != pkgcatalogue.RequestAwaitingInventory || f.deliveries(t, e) != 1 {
		t.Fatalf("a request after a failure = %+v created %v deliveries %d; want it waiting for a newer answer", again, created, f.deliveries(t, e))
	}
	f.answerInventory(t, e, apps())
	if queued, created := f.submit(t, token, offer, "after-the-answer"); created || queued.ID != again.ID || queued.State != pkgcatalogue.RequestQueued || f.deliveries(t, e) != 2 {
		t.Fatalf("asking again = %+v created %v deliveries %d; want the waiting request queued", queued, created, f.deliveries(t, e))
	}
}

// #1573 AC3: a rejection shows its reason and time and can be neither approved
// nor rejected again with another outcome; a request whose offer was withdrawn
// cannot be approved.
func TestSelfServiceRejectionAndWithdrawnOffer(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)

	request, _ := f.submit(t, token, offer, "to-reject")
	if _, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID), "line one\nline two"); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("a multi-line reason = %v, want ErrInvalid", err)
	}
	rejected, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID), "Use the licensed suite instead")
	if err != nil || rejected.State != pkgcatalogue.RequestRejected || rejected.Reason == nil || *rejected.Reason != "Use the licensed suite instead" || rejected.DecidedByUserID == nil {
		t.Fatalf("rejection = %+v %v", rejected, err)
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("approving a rejected request = %v, want ErrConflict", err)
	}
	if listed := f.offered(t, token); len(listed) != 1 || listed[0].Request == nil || listed[0].Request.State != pkgcatalogue.RequestRejected {
		t.Fatalf("the Mac sees %+v", listed)
	}

	pending, created := f.submit(t, token, offer, "after-rejection")
	if !created || pending.ID == request.ID {
		t.Fatalf("a request after a rejection = %+v created %v", pending, created)
	}
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(pending.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("approving under a withdrawn offer = %v (deliveries %d)", err, f.deliveries(t, e))
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.self-service.rejected' AND subject_id=$1 AND NOT (data ? 'reason')`, request.ID); n != 1 {
		t.Fatalf("rejection audits = %d, want 1 without free text", n)
	}
}

func TestSelfServiceRequestsShowWithdrawnOfferBeforeDelivery(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	request, _ := f.submit(t, token, offer, "fixture-withdraw-before-delivery")
	if request.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("initial state = %s; want awaiting approval", request.State)
	}
	withdrawn, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID))
	if err != nil || withdrawn.WithdrawnAt == nil {
		t.Fatalf("withdrawal = %+v: %v", withdrawn, err)
	}
	got := f.requestState(t, request.ID)
	if got.State != pkgcatalogue.RequestFailed || got.Reason == nil || *got.Reason != "offer-withdrawn" || !got.StateAt.Equal(*withdrawn.WithdrawnAt) || got.DeliveryID != nil {
		t.Fatalf("request after withdrawal = %+v; want failed with offer-withdrawn at %v and no delivery", got, withdrawn.WithdrawnAt)
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("approval after withdrawal = %v; want conflict and no delivery", err)
	}
}

// #1573 AC3: evidence from before a re-enrolment confirms nothing, and a Mac
// that authenticated again never leaves its request open.
func TestSelfServiceRequestEndsWhenTheMacEnrolsAgain(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "before")
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices d SET authentication_generation=gen_random_uuid() FROM mdm_enrolments e WHERE e.id=$1 AND d.device_channel_id=e.device_channel_id`, e); err != nil {
		t.Fatal(err)
	}
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestFailed || got.Reason == nil || *got.Reason != pkgcatalogue.FailureReenrolled {
		t.Fatalf("after enrolling again = %+v; want failed, re-enrolled", got)
	}
}

// #1573 AC3: a failure's time is when the Mac refused, not when it was queued.
func TestSelfServiceFailureTimeIsWhenTheMacRefused(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "refused")
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enterprise_application_deliveries SET requested_at=requested_at - interval '1 hour' WHERE id=$1`, *request.DeliveryID); err != nil {
		t.Fatal(err)
	}
	f.failInstall(t, e)
	got := f.requestState(t, request.ID)
	if got.State != pkgcatalogue.RequestFailed || got.StateAt.Before(request.RequestedAt) {
		t.Fatalf("failure = %+v; want a time after the request", got)
	}
}

// #1573 AC1, AC2: approval rechecks the Mac is still in the offered group, and
// a delivery of the same app already in progress is never duplicated.
func TestSelfServiceApprovalRechecksTheMac(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e, other := f.mac(t, 8191), f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	group := f.groupOf(t, e, other)
	offer := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	request, _ := f.submit(t, token, offer, "leaves-group")
	// The group moves to a revision without the Mac.
	digest := sha256.Sum256([]byte(other.String()))
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,2,'moved',$2,$3,clock_timestamp(),1)`, []any{group, digest[:], f.owner.UserID}},
		{`SELECT end_device_group_memberships($1,2,NULL,NULL)`, []any{group}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,2,$2)`, []any{group, other}},
		{`UPDATE device_groups SET current_revision=2 WHERE id=$1`, []any{group}},
	} {
		if _, err := tx.Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("approving a Mac outside the group = %v (deliveries %d)", err, f.deliveries(t, e))
	}
}

func TestSelfServiceNeverQueuesBesideAnAssignmentDelivery(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	group := f.groupOf(t, e)
	assign(t, f, "group", group, pkgcatalogue.PolicyFixed, f.first.ID)
	f.freshAbsence(t, e)
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("assignment reconcile = %+v", result)
	}
	offer := f.offer(t, group, pkgcatalogue.ApprovalNotRequired)
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("beside", "install", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 1 {
		t.Fatalf("request beside an assignment delivery = %v (deliveries %d)", err, f.deliveries(t, e))
	}
}

// A local user's request budget bounds new requests; replays cost nothing.
func TestSelfServiceRequestsAreBounded(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	left := 1
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("no-admission", "install", offer)); !errors.Is(err, pkgcatalogue.ErrDeliveryUnavailable) {
		t.Fatalf("without an admission quota = %v; want refused", err)
	}
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	request, _ := f.submit(t, token, offer, "one")
	f.submit(t, token, offer, "one")
	if _, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID), "no"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("two", "install", offer)); !errors.Is(err, pkgcatalogue.ErrSelfServiceQuota) {
		t.Fatalf("past the budget = %v; want ErrSelfServiceQuota", err)
	}
}

// The no-approval producer path installs only what the Owner's live offer and
// the recorded request name: never an unrecorded request, one that still needs
// approval, or another package.
func TestSelfServiceProducerTrustsOnlyTheRecordedOffer(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	request, _ := f.submit(t, token, offer, "needs-approval")
	producer, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	var digest [32]byte
	copy(digest[:], mustHex(t, f.first.PackageSHA256))
	for name, id := range map[string]uuid.UUID{"unrecorded": uuid.New(), "awaiting approval": uuid.MustParse(request.ID)} {
		err := storepkg.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{e}})
			if err != nil {
				return err
			}
			_, err = producer.CreateSelfServiceTx(f.ctx, tx, scope, id, appinstall.Input{EnrolmentID: e.String(), BundleIdentifier: "com.example.tool", ExpectedVersion: "1.2.3",
				Package: appinstall.Package{URL: packageOrigin + "/mdm/v1/package-catalogue/revisions/" + f.first.ID + "/package", SHA256: digest, Size: f.first.PackageSize}})
			return err
		})
		if !errors.Is(err, appinstall.ErrForbidden) || f.deliveries(t, e) != 0 {
			t.Errorf("%s request = %v (deliveries %d); want ErrForbidden", name, err, f.deliveries(t, e))
		}
	}
}

// A no-approval offer is the only authority for its deliveries, so it names one
// exact revision and names the browser session or the agent credential's use that
// made it. Neither reaches an unpinned install through one by promoting a revision
// under a following offer.
func TestSelfServiceOfferWithoutApprovalIsFixedAndNamesItsMaker(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	group := f.groupOf(t, e)
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved, Approval: pkgcatalogue.ApprovalNotRequired}); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("a following offer without approval = %v, want ErrInvalid", err)
	}
	for name, insert := range map[string]string{
		"following":   `INSERT INTO mdm_self_service_offers(id,source,item_id,group_id,version_policy,approval,created_by_user_id,created_by_session_id,created_at) VALUES(gen_random_uuid(),'signed-package',$1,$2,'follow-approved','not-required',$3,gen_random_uuid(),clock_timestamp())`,
		"from no one": `INSERT INTO mdm_self_service_offers(id,source,item_id,group_id,version_policy,revision_id,approval,created_by_user_id,created_at) VALUES(gen_random_uuid(),'signed-package',$1,$2,'fixed','` + f.first.ID + `','not-required',$3,clock_timestamp())`,
	} {
		var refused *pgconn.PgError
		if _, err := f.h.ApplicationPool().Exec(f.ctx, insert, f.item, group, f.owner.UserID); !errors.As(err, &refused) || refused.ConstraintName != "mdm_self_service_offers_unattended_check" {
			t.Errorf("%s offer row = %v; want the unattended check", name, err)
		}
	}
}

// An agent credential has its issuing Owner's authority, so its offer without approval
// installs as the Owner's does. The offer is a standing choice: revoking the credential
// does not withdraw it.
func TestAgentOfferWithoutApprovalInstalls(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	agent := f.agent(t, "POST /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers", authz.OperationsCreate)
	use, credential := agent.AgentGrant.UseID, agent.AgentGrant.TokenID
	offer, created, err := f.service.SetSelfServiceOffer(auth.WithAdmittedAgent(f.ctx, agent), agent, f.item,
		pkgcatalogue.OfferInput{GroupID: f.groupOf(t, e).String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalNotRequired})
	if err != nil || !created {
		t.Fatalf("agent offer = %+v created %v: %v", offer, created, err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_self_service_offers o JOIN api_agent_resource_effects r ON r.resource_id=o.id AND r.use_event_id=o.created_by_agent_use_id
 JOIN audit_events a ON a.event_type='mdm.self-service.offer-set' AND a.data->>'offerId'=o.id::text AND a.actor_user_id=o.created_by_user_id
 WHERE o.id=$1 AND o.created_by_agent_use_id=$2 AND o.created_by_session_id IS NULL AND a.data->>'agentCredentialId'=$3 AND a.data->>'approval'='not-required' AND NOT a.data ? 'sessionId'`,
		offer.ID, use, credential.String()); n != 1 {
		t.Fatalf("the offer names its use in %d records, want 1", n)
	}
	f.exec(t, revokeAgent, credential)
	if request, _ := f.submit(t, token, offer, "agent-offer"); request.State != pkgcatalogue.RequestQueued || f.deliveries(t, e) != 1 {
		t.Fatalf("request = %+v with %d deliveries, want one queued", request, f.deliveries(t, e))
	}
}

func TestUnattendedOfferRefusesIneligibleRoster(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	group := f.groupOf(t, f.mac(t, 8192))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE device_group_revisions SET protected_target_eligible=false WHERE group_id=$1 AND revision=1`, group); err != nil {
		t.Fatal(err)
	}
	input := pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalNotRequired}
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, input); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("unattended offer to ineligible roster = %v, want conflict", err)
	}
	f.offer(t, group, pkgcatalogue.ApprovalRequired)
}

var otherStaff = pkgcatalogue.DeviceLocalUser{UID: 502, AuditSessionID: 100018}

func submissionBy(user pkgcatalogue.DeviceLocalUser, key string, offer pkgcatalogue.Offer) pkgcatalogue.DeviceRequestInput {
	input := submission(key, "install", offer)
	input.LocalUser = user
	return input
}

// reported settles one fresh inventory answer on the Mac.
func (f deliveryFixture) reported(t *testing.T, e uuid.UUID, body map[string]any) {
	t.Helper()
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerInventory(t, e, body)
}

// reenrol does what a later MDM Authenticate does to the evidence: the device's
// queue, and every answer with it, is gone and the generation has moved.
func (f deliveryFixture) reenrol(t *testing.T, e uuid.UUID) {
	t.Helper()
	for _, statement := range []string{
		`DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`,
		`UPDATE mdm_devices d SET authentication_generation=gen_random_uuid() FROM mdm_enrolments e WHERE e.id=$1 AND d.device_channel_id=e.device_channel_id`,
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement, e); err != nil {
			t.Fatal(err)
		}
	}
}

// moveGroup moves the group to its next revision holding exactly member.
func (f deliveryFixture) moveGroup(t *testing.T, group uuid.UUID, revision int, member uuid.UUID) {
	t.Helper()
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s %d", member, revision)))
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,$2,'moved',$3,$4,clock_timestamp(),NULLIF($2::bigint-1,0))`, []any{group, revision, digest[:], f.owner.UserID}},
		{`SELECT end_device_group_memberships($1,$2,NULL,NULL)`, []any{group, revision}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,$2,$3)`, []any{group, revision, member}},
		{`UPDATE device_groups SET current_revision=$2 WHERE id=$1`, []any{group, revision}},
	} {
		if _, err := tx.Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// #1573 AC2: a request belongs to the local user who made it. Another local user
// of the Mac neither reads it nor its rejection reason, cannot replay its key,
// and adds no second fulfilment while it is open.
func TestSelfServiceRequestBelongsToItsLocalUser(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	mine, _ := f.submit(t, token, offer, "mine")

	refused := func(name, key string) {
		t.Helper()
		got, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, key, offer))
		if !errors.Is(err, pkgcatalogue.ErrConflict) || created || got != (pkgcatalogue.SelfServiceRequest{}) {
			t.Fatalf("%s = %+v created %v: %v; want ErrConflict and nothing of the request", name, got, created, err)
		}
	}
	refused("another user while a request is open", "theirs")
	refused("another user replaying the key", "mine")
	if n := f.count(t, `SELECT count(*) FROM mdm_self_service_request_receipts`); n != 1 {
		t.Fatalf("receipts = %d, want only the requester's", n)
	}
	listed, err := f.service.DeviceSelfServiceCatalogue(f.ctx, token, pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: 1, LocalUser: otherStaff})
	if err != nil || len(listed.Items) != 1 || listed.Items[0].Request != nil {
		t.Fatalf("another user lists %+v: %v; want the item without the request", listed, err)
	}

	if _, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(mine.ID), "Only for the first person"); err != nil {
		t.Fatal(err)
	}
	refused("another user replaying a rejected request's key", "mine")
	theirs, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, "theirs", offer))
	if err != nil || !created || theirs.ID == mine.ID || theirs.LocalUID != otherStaff.UID || theirs.Reason != nil {
		t.Fatalf("another user's own request = %+v created %v: %v", theirs, created, err)
	}
	if replay, created := f.submit(t, token, offer, "mine"); created || replay.ID != mine.ID || replay.State != pkgcatalogue.RequestRejected || replay.Reason == nil {
		t.Fatalf("the requester's replay = %+v created %v; want their rejected request", replay, created)
	}

	// One fulfilment while a delivery is on its way, whoever asks.
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	offer = f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	if queued, created := f.submit(t, token, offer, "queued"); !created || queued.State != pkgcatalogue.RequestQueued {
		t.Fatalf("request under the new offer = %+v created %v", queued, created)
	}
	refused("another user while a delivery is queued", "theirs-too")
	if f.deliveries(t, e) != 1 {
		t.Fatalf("deliveries = %d, want 1", f.deliveries(t, e))
	}
}

// Every recorded submission is charged, so fresh keys against an open request
// end at the local user's budget; other local users add nothing to it.
func TestSelfServiceFreshKeysAgainstAnOpenRequestAreCharged(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	const budget = 5
	admission, err := quota.NewCatalogueRequestController(quota.CatalogueRequestPolicy{LocalUserMaximum: budget, LocalUserWindow: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.EnableSelfService(admission); err != nil {
		t.Fatal(err)
	}
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	request, _ := f.submit(t, token, offer, "key 0")
	refused := 0
	for index := 1; index < 4*budget; index++ {
		got, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission(fmt.Sprintf("key %d", index), "install", offer))
		switch {
		case errors.Is(err, pkgcatalogue.ErrSelfServiceQuota):
			refused++
		case err != nil || created || got.ID != request.ID:
			t.Fatalf("key %d = %+v created %v: %v", index, got, created, err)
		}
	}
	for uid := uint64(600); uid < 620; uid++ {
		_, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(pkgcatalogue.DeviceLocalUser{UID: uid, AuditSessionID: 1}, fmt.Sprintf("uid %d", uid), offer))
		if !errors.Is(err, pkgcatalogue.ErrConflict) {
			t.Fatalf("uid %d = %v, want ErrConflict", uid, err)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_self_service_request_receipts`); n != budget || refused != 4*budget-budget {
		t.Fatalf("receipts = %d with %d refused; want %d receipts and the rest refused", n, refused, budget)
	}
	if replay, created := f.submit(t, token, offer, "key 1"); created || replay.ID != request.ID {
		t.Fatalf("a replay past the budget = %+v created %v; want the request", replay, created)
	}
}

// The Mac has its own bound, so rotating local users gains nothing. Receipts
// older than the window do not count.
func TestSelfServiceSubmissionsAreBoundedPerDevice(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	e := f.mac(t, 8191)
	token, deviceID := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	request, _ := f.submit(t, token, offer, "first")
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_self_service_request_receipts(idempotency_digest,request_fingerprint,request_id,device_id,recorded_at)
SELECT sha256(convert_to('seed '||n,'UTF8')), decode(repeat('00',32),'hex'), $1, $2, clock_timestamp() FROM generate_series(2,$3::int) n`, request.ID, deviceID, limits.SelfServiceDeviceSubmissions-1); err != nil {
		t.Fatal(err)
	}
	if _, created := f.submit(t, token, offer, "last"); created {
		t.Fatal("a second key made a second request")
	}
	if _, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID), "no"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, "past", offer)); !errors.Is(err, pkgcatalogue.ErrSelfServiceQuota) {
		t.Fatalf("a fresh local user past the Mac's bound = %v, want ErrSelfServiceQuota", err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_self_service_request_receipts WHERE device_id=$1`, deviceID); n != limits.SelfServiceDeviceSubmissions {
		t.Fatalf("receipts = %d, want %d", n, limits.SelfServiceDeviceSubmissions)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_self_service_request_receipts SET recorded_at=recorded_at-make_interval(secs=>$1)`, limits.SelfServiceDeviceWindow.Seconds()); err != nil {
		t.Fatal(err)
	}
	if _, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, "past", offer)); err != nil || !created {
		t.Fatalf("after the window = created %v: %v", created, err)
	}
}

// #1573 AC2: a request never replaces what the Mac reports with an older
// version, or with one it cannot compare: not when asked, and not when an Owner
// approves after the Mac moved on. An older or the same version may be
// replaced, and a Mac that has answered nothing may still ask (and waits).
func TestSelfServiceNeverQueuesOverANewerInstalledVersion(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	cases := []struct {
		name    string
		body    map[string]any
		refused bool
	}{
		{"newer", apps(tool("1.2.4")), true},
		{"incomparable", apps(tool("2.0-beta")), true},
		{"two different copies", apps(tool("1.2.2"), tool("1.2.4")), true},
		{"still installing", apps(map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.2", "Version": "122", "Installing": true}), true},
		{"same", apps(tool("1.2.3")), false},
		{"older", apps(tool("1.2.2")), false},
		{"absent", apps(), false},
		{"nothing answered", nil, false},
	}
	macs, tokens := make([]uuid.UUID, len(cases)), make([]endpoint.SessionTokenDigest, len(cases))
	for index := range cases {
		macs[index] = f.mac(t, 8191)
		tokens[index], _ = f.silentMac(t, macs[index])
	}
	group := f.groupOf(t, macs...)
	for _, approval := range []string{pkgcatalogue.ApprovalRequired, pkgcatalogue.ApprovalNotRequired} {
		offer := f.offer(t, group, approval)
		for index, c := range cases {
			if approval == pkgcatalogue.ApprovalRequired && c.body != nil {
				f.reported(t, macs[index], c.body)
			}
			request, created, err := f.service.SubmitSelfServiceRequest(f.ctx, tokens[index], submission(approval+c.name, "install", offer))
			if c.refused && (!errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, macs[index]) != 0) {
				t.Errorf("%s, approval %s = %+v: %v (deliveries %d); want ErrConflict and nothing queued", c.name, approval, request, err, f.deliveries(t, macs[index]))
			}
			if !c.refused && (err != nil || !created) {
				t.Errorf("%s, approval %s = created %v: %v; want a request", c.name, approval, created, err)
			}
			if want := approval == pkgcatalogue.ApprovalNotRequired && !c.refused && c.body != nil; (f.deliveries(t, macs[index]) == 1) != want {
				t.Errorf("%s, approval %s queued %d deliveries; want one only over a fresh answer and without approval", c.name, approval, f.deliveries(t, macs[index]))
			}
		}
		if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
			t.Fatal(err)
		}
	}

	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	waiting, _ := f.submit(t, token, offer, "before the update")
	f.reported(t, e, apps(tool("1.2.4")))
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(waiting.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("approving over a newer version = %v (deliveries %d); want ErrConflict", err, f.deliveries(t, e))
	}
	if got := f.requestState(t, waiting.ID); got.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("a refused approval left %+v; want it undecided", got)
	}
}

// #1573 AC2: one delivery owner for a Mac and title. While a standing assignment
// covers the Mac the assignment delivers the item: the Mac is offered nothing,
// and neither a request nor an approval queues beside it.
func TestSelfServiceLeavesACoveredItemToItsStandingAssignment(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	group := f.groupOf(t, e)
	offer := f.offer(t, group, pkgcatalogue.ApprovalNotRequired)
	standing := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)

	if items := f.offered(t, token); len(items) != 0 {
		t.Fatalf("a Mac the assignment covers is offered %+v", items)
	}
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("covered", "install", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("request under an assignment = %v (deliveries %d); want ErrConflict", err, f.deliveries(t, e))
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(standing.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	offer = f.offer(t, group, pkgcatalogue.ApprovalRequired)
	if items := f.offered(t, token); len(items) != 1 {
		t.Fatalf("after the assignment was withdrawn the Mac is offered %+v", items)
	}
	waiting, _ := f.submit(t, token, offer, "waiting")
	assign(t, f, "group", group, pkgcatalogue.PolicyFixed, f.first.ID)
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("covered by the group", "install", offer)); err != nil {
		t.Fatalf("asking again while the request is open = %v; want the open request", err)
	}
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(waiting.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("approving under an assignment = %v (deliveries %d); want ErrConflict", err, f.deliveries(t, e))
	}
	if items := f.offered(t, token); len(items) != 1 || items[0].Request == nil || items[0].Request.ID != waiting.ID {
		t.Fatalf("the requester lost sight of the request: %+v", items)
	}
	if _, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(waiting.ID), "Already assigned"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("after rejection", "install", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("a request that needs approval under an assignment = %v; want ErrConflict", err)
	}
}

// An undecided request that can no longer be approved does not hold the Mac's
// place: a replacement offer takes a new request, and the old one stays
// refused even when its offer reaches the Mac again.
func TestSelfServiceReplacementOfferIsNotBlocked(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e, other := f.mac(t, 8191), f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	group := f.groupOf(t, e)
	withdrawn := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	first, _ := f.submit(t, token, withdrawn, "first")
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(withdrawn.ID)); err != nil {
		t.Fatal(err)
	}
	replacement := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	second, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, "second", replacement))
	if err != nil || !created || second.ID == first.ID || second.OfferID != replacement.ID {
		t.Fatalf("a request under the replacement = %+v created %v: %v", second, created, err)
	}

	elsewhere := f.groupOf(t, e)
	newOffer := f.offer(t, elsewhere, pkgcatalogue.ApprovalRequired)
	f.moveGroup(t, group, 2, other)
	third, created := f.submit(t, token, newOffer, "third")
	if !created || third.ID == second.ID {
		t.Fatalf("a request after leaving the group = %+v created %v", third, created)
	}
	f.moveGroup(t, group, 3, e)
	if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(second.ID)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("approving a replaced request = %v (deliveries %d); want ErrConflict", err, f.deliveries(t, e))
	}
	if approved, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(third.ID)); err != nil || approved.State != pkgcatalogue.RequestQueued || f.deliveries(t, e) != 1 {
		t.Fatalf("approving the current request = %+v: %v (deliveries %d)", approved, err, f.deliveries(t, e))
	}
}

// #1573 AC3: a confirmation is history. A later enrolment removes the evidence
// it rested on and neither undoes it nor moves its time; evidence from a later
// enrolment never confirms an earlier delivery.
func TestSelfServiceConfirmationOutlivesAnotherEnrolment(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	confirmed, unconfirmed := f.mac(t, 8191), f.mac(t, 8191)
	confirmedToken, _ := f.agentMac(t, confirmed)
	unconfirmedToken, _ := f.agentMac(t, unconfirmed)
	offer := f.offer(t, f.groupOf(t, confirmed, unconfirmed), pkgcatalogue.ApprovalNotRequired)
	accept := func(e uuid.UUID) {
		t.Helper()
		installUUID, _ := f.next(t, e)
		f.answer(t, e, installUUID, nil)
	}
	done, _ := f.submit(t, confirmedToken, offer, "done")
	accept(confirmed)
	f.answerInventory(t, confirmed, apps(tool("1.2.3")))
	before := f.requestState(t, done.ID)
	if before.State != pkgcatalogue.RequestConfirmed {
		t.Fatalf("before = %+v; want confirmed", before)
	}
	f.reenrol(t, confirmed)
	if after := f.requestState(t, done.ID); after.State != pkgcatalogue.RequestConfirmed || after.Reason != nil || !after.StateAt.Equal(before.StateAt) {
		t.Fatalf("after enrolling again = %+v; want the same confirmation as %+v", after, before)
	}

	open, _ := f.submit(t, unconfirmedToken, offer, "open")
	accept(unconfirmed)
	f.reenrol(t, unconfirmed)
	f.reported(t, unconfirmed, apps(tool("1.2.3")))
	if got := f.requestState(t, open.ID); got.State != pkgcatalogue.RequestFailed || got.Reason == nil || *got.Reason != pkgcatalogue.FailureReenrolled {
		t.Fatalf("evidence from a later enrolment = %+v; want failed, re-enrolled", got)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_self_service_fulfilments SET confirmed_at=clock_timestamp() WHERE request_id=$1`, done.ID); err == nil {
		t.Fatal("a recorded confirmation was rewritten")
	}
}

// #1573 AC3: a delivery is confirmed once. A later answer that still reports
// the expected version is settled as usual and does not move the confirmation.
func TestSelfServiceConfirmationIsRecordedOnce(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "once")
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	f.answerInventory(t, e, apps(tool("1.2.3")))
	before := f.requestState(t, request.ID)
	if before.State != pkgcatalogue.RequestConfirmed {
		t.Fatalf("after the expected version = %+v; want confirmed", before)
	}
	f.reported(t, e, apps(tool("1.2.3")))
	if after := f.requestState(t, request.ID); after.State != pkgcatalogue.RequestConfirmed || !after.StateAt.Equal(before.StateAt) {
		t.Fatalf("after the same answer again = %+v; want the same confirmation as %+v", after, before)
	}
}

// Approval and withdrawal lock the item before its offer. An approval waiting
// for the item must hold no lock the withdrawal still needs.
func TestSelfServiceApprovalLocksTheItemBeforeTheOffer(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	request, _ := f.submit(t, token, offer, "ordered")
	withdrawal, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = withdrawal.Rollback(f.ctx) }()
	var pid int
	if err := withdrawal.QueryRow(f.ctx, `SELECT pg_backend_pid() FROM mdm_package_catalogue_items WHERE id=$1 FOR UPDATE`, f.item).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	approved := make(chan error, 1)
	go func() {
		_, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID))
		approved <- err
	}()
	waiting := false
	for deadline := time.Now().Add(30 * time.Second); !waiting; {
		if time.Now().After(deadline) {
			t.Fatal("the approval never waited for the item")
		}
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	for _, lock := range []string{
		`SELECT 1 FROM mdm_self_service_offers WHERE id=$1 FOR UPDATE NOWAIT`,
		`SELECT 1 FROM mdm_self_service_requests WHERE offer_id=$1 FOR UPDATE NOWAIT`,
	} {
		var one int
		if err := withdrawal.QueryRow(f.ctx, lock, offer.ID).Scan(&one); err != nil {
			t.Fatalf("the waiting approval holds a lock the withdrawal needs: %v", err)
		}
	}
	if err := withdrawal.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-approved; err != nil {
		t.Fatal(err)
	}
}

// #1573 AC3: an answer from before the Mac accepted the install confirms
// nothing, even when it already reports the expected version.
func TestSelfServiceConfirmationNeedsTheMacsAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	request, _ := f.submit(t, token, offer, "reinstall")
	f.answerInventory(t, e, apps(tool("1.2.3")))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestQueued {
		t.Fatalf("after an answer from before the acknowledgement = %+v; want queued", got)
	}
	f.failInstall(t, e)
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestFailed || got.Reason == nil || *got.Reason != pkgcatalogue.FailureInstallRefused {
		t.Fatalf("after the Mac refused = %+v; want failed, install-refused", got)
	}
}

func TestSelfServiceConfirmationIgnoresInventoryQueuedBeforeAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "old-query")
	prior, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList")
	if err != nil {
		t.Fatal(err)
	}
	install, kind := f.next(t, e)
	if kind != "InstallEnterpriseApplication" {
		t.Fatalf("first command = %s, want InstallEnterpriseApplication", kind)
	}
	f.answer(t, e, install, nil)
	f.answer(t, e, prior.CommandUUID, apps(tool("1.2.3")))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestAwaitingConfirmation {
		t.Fatalf("answer to the earlier query = %s, want awaiting-confirmation", got.State)
	}
	f.answerInventory(t, e, apps(tool("1.2.3")))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestConfirmed {
		t.Fatalf("answer to the verification query = %s, want confirmed", got.State)
	}
}

func TestSelfServiceConfirmationIgnoresInventoryAfterVerificationDeadline(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "late-answer")
	install, _ := f.next(t, e)
	f.answer(t, e, install, nil)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enterprise_application_deliveries
 SET verification_deadline=acknowledged_at WHERE id=$1`, *request.DeliveryID); err != nil {
		t.Fatal(err)
	}
	f.answerInventory(t, e, apps(tool("1.2.3")))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestFailed || reasonOf(got) != pkgcatalogue.FailureNotVerified {
		t.Fatalf("late answer = %s (%s), want failed (not-verified)", got.State, reasonOf(got))
	}
}

// openQueries counts the Mac's InstalledApplicationList queries queued or sent.
func (f deliveryFixture) openQueries(t *testing.T, e uuid.UUID) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND q.state IN ('queued','in_flight')`, e)
}

// ageAnswers moves every inventory answer the Mac holds to just past the
// published freshness.
func (f deliveryFixture) ageAnswers(t *testing.T, e uuid.UUID) {
	t.Helper()
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_command_results SET received_at=clock_timestamp()-make_interval(secs=>$2) WHERE enrolment_id=$1`, e, limits.InventoryFreshness.Seconds()+1); err != nil {
		t.Fatal(err)
	}
}

func reasonOf(request pkgcatalogue.SelfServiceRequest) string {
	if request.Reason == nil {
		return ""
	}
	return *request.Reason
}

// notFresh are the ways a Mac has no answer that decides a delivery. Every one
// of them would have allowed an install over whatever the Mac has now.
var notFresh = map[string]func(*testing.T, deliveryFixture, uuid.UUID){
	"never answered": func(*testing.T, deliveryFixture, uuid.UUID) {},
	"stale answer":   func(t *testing.T, f deliveryFixture, e uuid.UUID) { f.reported(t, e, apps()); f.ageAnswers(t, e) },
	"stale older": func(t *testing.T, f deliveryFixture, e uuid.UUID) {
		f.reported(t, e, apps(tool("1.2.2")))
		f.ageAnswers(t, e)
	},
	"stale newer": func(t *testing.T, f deliveryFixture, e uuid.UUID) {
		f.reported(t, e, apps(tool("1.2.4")))
		f.ageAnswers(t, e)
	},
	"clock moved back": func(t *testing.T, f deliveryFixture, e uuid.UUID) {
		// Do not fall back to an earlier answer that showed the app absent.
		f.reported(t, e, apps())
		// The later reply at the corrected time must also win over this one.
		f.reported(t, e, apps(tool("1.2.4")))
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_command_results SET received_at=clock_timestamp()+interval '1 hour'
 WHERE queue_id=(SELECT id FROM mdm_enrolment_queue WHERE enrolment_id=$1 ORDER BY queue_position DESC LIMIT 1)`, e); err != nil {
			t.Fatal(err)
		}
	},
	"after Authenticate": func(t *testing.T, f deliveryFixture, e uuid.UUID) { f.reported(t, e, apps()); f.reenrol(t, e) },
}

// #1573 AC2: without approval, a Mac with no fresh answer is asked for one and
// its request waits with nothing queued. Once it answers, the same user's next
// submission queues the one delivery; a replayed key never does.
func TestSelfServiceWithoutApprovalWaitsForAFreshAnswer(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	for name, arrange := range notFresh {
		t.Run(name, func(t *testing.T) {
			e := f.mac(t, 8191)
			token, deviceID := f.silentMac(t, e)
			offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
			defer func() {
				if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
					t.Error(err)
				}
			}()
			arrange(t, f, e)
			waiting, created := f.submit(t, token, offer, name+" first")
			if !created || waiting.State != pkgcatalogue.RequestAwaitingInventory || reasonOf(waiting) != pkgcatalogue.ReasonAwaitingInventory || waiting.DeliveryID != nil || f.deliveries(t, e) != 0 {
				t.Fatalf("request = %+v (%s) created %v deliveries %d; want it waiting with nothing queued", waiting, reasonOf(waiting), created, f.deliveries(t, e))
			}
			if n := f.openQueries(t, e); n != 1 {
				t.Fatalf("open inventory queries = %d, want the Mac asked once", n)
			}
			if again, created := f.submit(t, token, offer, name+" second"); created || again.ID != waiting.ID || again.State != pkgcatalogue.RequestAwaitingInventory || f.deliveries(t, e) != 0 || f.openQueries(t, e) != 1 {
				t.Fatalf("asking before the answer = %+v created %v deliveries %d queries %d", again, created, f.deliveries(t, e), f.openQueries(t, e))
			}
			f.answerInventory(t, e, apps(tool("1.2.2")))
			if got := f.requestState(t, waiting.ID); got.State != pkgcatalogue.RequestAwaitingInventory || reasonOf(got) != pkgcatalogue.ReasonAskAgain {
				t.Fatalf("after the answer = %+v (%s); want waiting, ask-again", got, reasonOf(got))
			}
			if replay, created := f.submit(t, token, offer, name+" first"); created || replay.ID != waiting.ID || f.deliveries(t, e) != 0 {
				t.Fatalf("a replay = %+v created %v deliveries %d; want it to change nothing", replay, created, f.deliveries(t, e))
			}
			queued, created := f.submit(t, token, offer, name+" third")
			if created || queued.ID != waiting.ID || queued.State != pkgcatalogue.RequestQueued || queued.Reason != nil || queued.DeliveryID == nil || f.deliveries(t, e) != 1 {
				t.Fatalf("asking after the answer = %+v created %v deliveries %d; want the one delivery", queued, created, f.deliveries(t, e))
			}
			if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.self-service.requested' AND subject_id=$1 AND actor_device_id=$2 AND data->>'deliveryId'=$3`, waiting.ID, deviceID, *queued.DeliveryID); n != 1 {
				t.Fatalf("request audits naming the delivery = %d, want 1", n)
			}
		})
	}
}

// #1573 AC2: with approval, an Owner's approval of a Mac with no fresh answer
// decides and queues nothing: it asks the Mac, and the request stays undecided
// with that reason until a fresh answer lets the next approval deliver.
func TestSelfServiceApprovalWaitsForAFreshAnswer(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	for name, arrange := range notFresh {
		t.Run(name, func(t *testing.T) {
			e := f.mac(t, 8191)
			token, _ := f.silentMac(t, e)
			offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
			defer func() {
				if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
					t.Error(err)
				}
			}()
			// Asked while the answer is fresh, which is not what approval reads.
			f.reported(t, e, apps())
			request, created := f.submit(t, token, offer, name)
			if !created || request.State != pkgcatalogue.RequestAwaitingApproval || request.Reason != nil || f.openQueries(t, e) != 0 {
				t.Fatalf("request on a fresh answer = %+v created %v queries %d", request, created, f.openQueries(t, e))
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, e); err != nil {
				t.Fatal(err)
			}
			arrange(t, f, e)
			for attempt := range 2 {
				got, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID))
				if err != nil || got.State != pkgcatalogue.RequestAwaitingApproval || reasonOf(got) != pkgcatalogue.ReasonAwaitingInventory || got.DecidedByUserID != nil || f.deliveries(t, e) != 0 {
					t.Fatalf("approval %d = %+v (%s): %v deliveries %d; want it undecided, awaiting inventory", attempt, got, reasonOf(got), err, f.deliveries(t, e))
				}
				if n := f.openQueries(t, e); n != 1 {
					t.Fatalf("approval %d: open inventory queries = %d, want 1", attempt, n)
				}
			}
			if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.self-service.approved' AND subject_id=$1`, request.ID); n != 0 {
				t.Fatalf("approval audits = %d, want none yet", n)
			}
			f.answerInventory(t, e, apps(tool("1.2.2")))
			if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestAwaitingApproval || got.Reason != nil {
				t.Fatalf("after the answer = %+v (%s); want awaiting approval with no reason", got, reasonOf(got))
			}
			approved, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID))
			if err != nil || approved.State != pkgcatalogue.RequestQueued || approved.DecidedByUserID == nil || f.deliveries(t, e) != 1 {
				t.Fatalf("approval after the answer = %+v: %v deliveries %d; want queued", approved, err, f.deliveries(t, e))
			}
		})
	}
}

// A request that needs approval asks a silent Mac at once, so its answer can be
// there when the Owner decides. A fresh answer asks nothing.
func TestSelfServiceRequestForApprovalAsksASilentMac(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	request, created := f.submit(t, token, offer, "silent")
	if !created || request.State != pkgcatalogue.RequestAwaitingApproval || reasonOf(request) != pkgcatalogue.ReasonAwaitingInventory || f.openQueries(t, e) != 1 {
		t.Fatalf("request = %+v (%s) created %v queries %d; want it recorded and the Mac asked", request, reasonOf(request), created, f.openQueries(t, e))
	}
}

// A fresh answer refuses what it always refused, waiting request or not, and a
// waiting request holds the Mac's place against nobody: an Owner cannot reject
// it, so another local user must not be held by it.
func TestSelfServiceWaitingRequestIsDecidedByTheAnswerAndHoldsNobody(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	mine, _ := f.submit(t, token, offer, "mine")
	f.answerInventory(t, e, apps(tool("1.2.4")))
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("over a newer version", "install", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 0 {
		t.Fatalf("a waiting request over a newer version = %v (deliveries %d); want ErrConflict", err, f.deliveries(t, e))
	}
	f.reported(t, e, apps(tool("1.2.3")))
	theirs, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, "theirs", offer))
	if err != nil || !created || theirs.ID == mine.ID || theirs.State != pkgcatalogue.RequestQueued {
		t.Fatalf("another user beside a waiting request = %+v created %v: %v; want their own delivery", theirs, created, err)
	}
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("mine again", "install", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) || f.deliveries(t, e) != 1 {
		t.Fatalf("the waiting request beside the other user's delivery = %v (deliveries %d); want ErrConflict and one delivery", err, f.deliveries(t, e))
	}
}

// A waiting request has queued nothing, so it does not hold the Mac to the offer
// it was made under: the next submission is decided by the offer the Mac is
// listed now, though the older one still reaches it.
func TestSelfServiceWaitingRequestGivesWayToTheOfferTheMacIsListed(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	older := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	waiting, _ := f.submit(t, token, older, "waiting")
	if waiting.State != pkgcatalogue.RequestAwaitingInventory || waiting.OfferID != older.ID {
		t.Fatalf("first request = %+v, want it waiting under the older offer", waiting)
	}
	newer := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124" })
	replacement, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{GroupID: f.groupOf(t, e).String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: newer.ID, Approval: pkgcatalogue.ApprovalNotRequired})
	if err != nil {
		t.Fatal(err)
	}
	if listed := f.offered(t, token); len(listed) != 1 || listed[0].OfferID != replacement.ID || listed[0].TargetVersion != "1.2.4" {
		t.Fatalf("listed = %+v, want the newer offer", listed)
	}
	// The Mac already runs the older offer's version and more.
	f.answerInventory(t, e, apps(tool("1.2.4")))
	queued, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("again", "install", replacement))
	if err != nil || !created || queued.ID == waiting.ID || queued.OfferID != replacement.ID || queued.RevisionID != newer.ID || queued.State != pkgcatalogue.RequestQueued || f.deliveries(t, e) != 1 {
		t.Fatalf("asking again = %+v created %v: %v (deliveries %d); want the listed offer's one delivery", queued, created, err, f.deliveries(t, e))
	}
	if open, created := f.submit(t, token, replacement, "and again"); created || open.ID != queued.ID || f.deliveries(t, e) != 1 {
		t.Fatalf("asking over the queued request = %+v created %v (deliveries %d); want the queued request", open, created, f.deliveries(t, e))
	}
}

// An offer without approval is the deployment's standing choice, as an assignment
// is: it outlives its creator's role and account, and any other Owner withdraws
// it. docs/device-administration.md says so.
func TestSelfServiceOfferOutlivesItsCreatorUntilWithdrawn(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	asks := func() (endpoint.SessionTokenDigest, uuid.UUID, uuid.UUID) {
		e := f.mac(t, 8191)
		token, _ := f.agentMac(t, e)
		return token, e, f.groupOf(t, e)
	}
	for _, loss := range []string{`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, `UPDATE users SET state='disabled' WHERE id=$1`} {
		creator := session(f.ctx, t, f.h, "owner")
		token, e, group := asks()
		offer, _, err := f.service.SetSelfServiceOffer(f.ctx, creator, f.item, pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Approval: pkgcatalogue.ApprovalNotRequired})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.MigrationPool().Exec(f.ctx, loss, creator.UserID); err != nil {
			t.Fatal(err)
		}
		if request, _ := f.submit(t, token, offer, loss); request.State != pkgcatalogue.RequestQueued || f.deliveries(t, e) != 1 {
			t.Fatalf("%s: request = %+v (deliveries %d), want queued", loss, request, f.deliveries(t, e))
		}
		if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, creator, f.item, uuid.MustParse(offer.ID)); !errors.Is(err, pkgcatalogue.ErrForbidden) {
			t.Fatalf("%s: the creator's withdrawal = %v, want ErrForbidden", loss, err)
		}
		if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
			t.Fatalf("%s: another Owner's withdrawal: %v", loss, err)
		}
		if listed := f.offered(t, token); len(listed) != 0 && listed[0].OfferID == offer.ID {
			t.Fatalf("%s: a withdrawn offer is listed: %+v", loss, listed)
		}
	}
}
