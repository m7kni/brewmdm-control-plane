package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

const (
	managedQueryRoute   = "/agent/v1/catalogue/managed-items/query"
	managedRequestRoute = "/agent/v1/catalogue/managed-items/requests"
)

func (f deliveryFixture) managedCatalogueRouter(t *testing.T) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := httpapi.MountAgentManagedItemsRoutes(router, httpapi.AgentManagedItemsRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(f.h.ApplicationPool()), Service: f.service, IngressBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

func sendManagedCatalogue(t *testing.T, router http.Handler, path string, token [sha256.Size]byte, value any, key string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

func managedLocalUser(uid uint64, session int64) map[string]any {
	return map[string]any{"kind": "local-macos-user", "uid": uid, "auditSessionId": session}
}

func TestManagedCatalogueServedSearchContract(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	_, device := f.silentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	router := f.managedCatalogueRouter(t)
	response := sendManagedCatalogue(t, router, managedQueryRoute, selfServiceFixtureSecret(device), map[string]any{
		"schemaVersion": 1, "localUser": managedLocalUser(staff.UID, staff.AuditSessionID), "search": "  eXAMPLE TOOL  ",
	}, "")
	var body struct {
		Items      []map[string]json.RawMessage
		NextCursor json.RawMessage
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Items) != 1 || string(body.NextCursor) != "null" {
		t.Fatalf("literal title query = %d %s; want the one offer and null nextCursor", response.Code, response.Body)
	}
	item := body.Items[0]
	if string(item["itemId"]) != `"`+offer.ItemID+`"` || string(item["offerId"]) != `"`+offer.ID+`"` || string(item["requestAvailable"]) != "true" || string(item["request"]) != "null" {
		t.Fatalf("offered selection = %s", response.Body)
	}
}

func TestManagedCatalogueReadIgnoresOtherLocalUsersPendingRequest(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	enrolment := f.mac(t, 8191)
	_, device := f.agentMac(t, enrolment)
	offer := f.offer(t, f.groupOf(t, enrolment), pkgcatalogue.ApprovalRequired)
	router, secret := f.managedCatalogueRouter(t), selfServiceFixtureSecret(device)
	userA, userB := staff, staff
	userB.UID++
	userB.AuditSessionID++

	read := func(user pkgcatalogue.DeviceLocalUser) map[string]json.RawMessage {
		t.Helper()
		response := sendManagedCatalogue(t, router, managedQueryRoute, secret, map[string]any{
			"schemaVersion": 1, "localUser": managedLocalUser(user.UID, user.AuditSessionID),
		}, "")
		var page struct{ Items []map[string]json.RawMessage }
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 1 ||
			string(page.Items[0]["itemId"]) != `"`+offer.ItemID+`"` || string(page.Items[0]["offerId"]) != `"`+offer.ID+`"` ||
			string(page.Items[0]["revisionId"]) != `"`+*offer.RevisionID+`"` {
			t.Fatalf("catalogue did not return the exact offer: %d %s", response.Code, response.Body)
		}
		return page.Items[0]
	}
	submit := func(user pkgcatalogue.DeviceLocalUser, key string) *httptest.ResponseRecorder {
		t.Helper()
		return sendManagedCatalogue(t, router, managedRequestRoute, secret, map[string]any{
			"schemaVersion": 1, "source": "signed-package", "itemId": offer.ItemID, "offerId": offer.ID, "revisionId": *offer.RevisionID,
			"localUser": managedLocalUser(user.UID, user.AuditSessionID),
		}, key)
	}

	before := read(userA)
	if string(before["request"]) != "null" || string(before["requestAvailable"]) != "true" {
		t.Fatalf("user A before submission: request=%s requestAvailable=%s; want null and true", before["request"], before["requestAvailable"])
	}
	created := submit(userB, "fixture-user-b-first-selection")
	var receipt struct{ Request json.RawMessage }
	var summary struct{ ID, State string }
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &receipt) != nil ||
		json.Unmarshal(receipt.Request, &summary) != nil || summary.ID == "" || summary.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("user B did not create a pending approval: %d %s", created.Code, created.Body)
	}
	own := read(userB)
	if !bytes.Equal(own["request"], receipt.Request) || string(own["requestAvailable"]) != "true" {
		t.Fatalf("user B did not see their own pending request and available action: request=%s requestAvailable=%s", own["request"], own["requestAvailable"])
	}
	after := read(userA)
	if !bytes.Equal(after["request"], before["request"]) || !bytes.Equal(after["requestAvailable"], before["requestAvailable"]) {
		t.Errorf("user A read changed: before (request=%s requestAvailable=%s), after (request=%s requestAvailable=%s)",
			before["request"], before["requestAvailable"], after["request"], after["requestAvailable"])
	}
	// A fresh key reaches the device-wide admission check, not the replay check.
	refused := submit(userA, "fixture-user-a-fresh-selection")
	if refused.Code != http.StatusConflict || bytes.Contains(refused.Body.Bytes(), []byte(summary.ID)) {
		t.Fatalf("user A submit = %d %s; want a conflict without user B's request", refused.Code, refused.Body)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_self_service_requests WHERE item_id = $1`, f.item); n != 1 {
		t.Fatalf("request count = %d, want one", n)
	}
}

func readStaffManagedSelection(t *testing.T, router http.Handler, device uuid.UUID, offer pkgcatalogue.Offer) (catalogueprotocol.ManagedCatalogueItemV1, []byte) {
	t.Helper()
	response := sendManagedCatalogue(t, router, managedQueryRoute, selfServiceFixtureSecret(device), map[string]any{
		"schemaVersion": 1, "localUser": managedLocalUser(staff.UID, staff.AuditSessionID),
	}, "")
	var page catalogueprotocol.ManagedCatalogueQueryResponseV1
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.NextCursor != nil {
		t.Fatalf("catalogue = %d %s; want one item without a continuation", response.Code, response.Body)
	}
	item := page.Items[0]
	if item.ItemID != offer.ItemID || item.OfferID != offer.ID || item.RevisionID != *offer.RevisionID {
		t.Fatalf("catalogue did not return the exact selection: %s", response.Body)
	}
	return item, response.Body.Bytes()
}

func TestManagedCatalogueReadAvailabilityWithUnchangedOwnHistory(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	enrolment, elsewhere := f.mac(t, 8191), f.mac(t, 8191)
	token, device := f.agentMac(t, enrolment)
	router := f.managedCatalogueRouter(t)
	group := f.groupOf(t, enrolment)
	original := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	own, created := f.submit(t, token, original, "own original approval")
	if !created || own.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("own request = %+v created %v; want a new pending approval", own, created)
	}
	replacement := f.offer(t, f.groupOf(t, enrolment), pkgcatalogue.ApprovalRequired)
	read := func(stage string) []byte {
		t.Helper()
		item, body := readStaffManagedSelection(t, router, device, replacement)
		if req := item.Request; req == nil || req.ID != own.ID || req.OfferID != own.OfferID || req.RevisionID != own.RevisionID || string(req.State) != own.State {
			t.Fatalf("%s: catalogue did not show the reader's original pending approval: %s", stage, body)
		}
		if !item.RequestAvailable {
			t.Errorf("%s: requestAvailable = false, want true", stage)
		}
		return body
	}

	before := read("before the other user's request")
	// Let the second user submit while the original approval no longer holds
	// the Mac's place. Restore exactly the same coverage before reading again.
	f.moveGroup(t, group, 2, elsewhere)
	other, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, "other approval", replacement))
	if err != nil || !created || other.ID == own.ID || other.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("other request = %+v created %v: %v; want a distinct pending approval", other, created, err)
	}
	if rejected, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(other.ID), "Not needed"); err != nil || rejected.State != pkgcatalogue.RequestRejected {
		t.Fatalf("other request decision = %+v: %v; want rejection", rejected, err)
	}
	f.moveGroup(t, group, 3, enrolment)
	after := read("after the other user's rejection")
	if !bytes.Equal(before, after) {
		t.Errorf("only the other user's history changed, but the reader's catalogue differed:\nbefore: %s\nafter: %s", before, after)
	}
}

func TestManagedCatalogueReadAvailabilityIgnoresOtherUsersDelivery(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	enrolment, elsewhere := f.mac(t, 8191), f.mac(t, 8191)
	token, device := f.silentMac(t, enrolment)
	f.reported(t, enrolment, apps(tool("1.2.4")))
	older := f.offer(t, f.groupOf(t, enrolment), pkgcatalogue.ApprovalRequired)
	newer := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion, p.BundleVersion = "1.2.5", "1.2.5", "125" })
	group := f.groupOf(t, elsewhere)
	newOffer, created, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: newer.ID, Approval: pkgcatalogue.ApprovalNotRequired,
	})
	if err != nil || !created {
		t.Fatalf("newer offer = %+v created %v: %v", newOffer, created, err)
	}
	router := f.managedCatalogueRouter(t)
	before, beforeBody := readStaffManagedSelection(t, router, device, older)
	if before.Request != nil || !before.RequestAvailable {
		t.Errorf("before the other user's delivery: request = %+v, requestAvailable = %t; want nil and true", before.Request, before.RequestAvailable)
	}
	f.moveGroup(t, group, 2, enrolment)
	other, created, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submissionBy(otherStaff, "other delivery", newOffer))
	if err != nil || !created || other.State != pkgcatalogue.RequestQueued {
		t.Fatalf("other request = %+v created %v: %v; want its delivery queued", other, created, err)
	}
	// Restore the original offer and leave the same inventory answer in place.
	// The queued delivery is not part of the reader's view.
	f.moveGroup(t, group, 3, elsewhere)
	after, afterBody := readStaffManagedSelection(t, router, device, older)
	if after.Request != nil || !after.RequestAvailable || !bytes.Equal(beforeBody, afterBody) {
		t.Errorf("other user's delivery changed the read (want nil request and true availability both times):\nbefore: %s\nafter: %s", beforeBody, afterBody)
	}
}

func TestManagedCatalogueExactRequestReceipt(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e, other := f.mac(t, 8191), f.mac(t, 8191)
	_, device := f.agentMac(t, e)
	_, otherDevice := f.silentMac(t, other)
	offer := f.offer(t, f.groupOf(t, e, other), pkgcatalogue.ApprovalRequired)
	router := f.managedCatalogueRouter(t)
	body := func(uid uint64, session int64, revision string) map[string]any {
		return map[string]any{"schemaVersion": 1, "source": "signed-package", "itemId": offer.ItemID, "offerId": offer.ID, "revisionId": revision,
			"localUser": managedLocalUser(uid, session)}
	}
	const receipt = "fixture-managed-selection-key"
	selected := body(staff.UID, staff.AuditSessionID, *offer.RevisionID)
	send := func(who uuid.UUID, selected map[string]any, key string) *httptest.ResponseRecorder {
		t.Helper()
		return sendManagedCatalogue(t, router, managedRequestRoute, selfServiceFixtureSecret(who), selected, key)
	}
	first := send(device, selected, receipt)
	retry := send(device, selected, receipt)
	if first.Code != http.StatusCreated || retry.Code != http.StatusOK || first.Body.String() != retry.Body.String() {
		t.Fatalf("first/replay = %d %s / %d %s; want 201 then identical 200", first.Code, first.Body, retry.Code, retry.Body)
	}
	var result struct {
		SchemaVersion int
		Request       map[string]json.RawMessage
	}
	if json.Unmarshal(first.Body.Bytes(), &result) != nil || result.SchemaVersion != 1 || len(result.Request) != 10 {
		t.Fatalf("selection returned data outside the native summary: %s", first.Body)
	}
	for _, key := range []string{"id", "source", "itemId", "offerId", "revisionId", "targetVersion", "requestedAt", "state", "stateAt", "reason"} {
		if _, ok := result.Request[key]; !ok {
			t.Fatalf("selection did not report %s: %s", key, first.Body)
		}
	}
	requestID := string(result.Request["id"])
	if string(result.Request["itemId"]) != `"`+offer.ItemID+`"` || string(result.Request["offerId"]) != `"`+offer.ID+`"` ||
		string(result.Request["revisionId"]) != `"`+*offer.RevisionID+`"` || string(result.Request["state"]) != `"awaiting-approval"` {
		t.Fatalf("selection does not report the requested tuple and approval state: %s", first.Body)
	}
	for _, wrong := range []struct {
		who  uuid.UUID
		body map[string]any
	}{
		{device, body(staff.UID+1, staff.AuditSessionID, *offer.RevisionID)},
		{device, body(staff.UID, staff.AuditSessionID+1, *offer.RevisionID)},
		{device, body(staff.UID, staff.AuditSessionID, uuid.NewString())},
		{otherDevice, selected},
	} {
		response := send(wrong.who, wrong.body, receipt)
		if response.Code != http.StatusConflict || bytes.Contains(response.Body.Bytes(), []byte(requestID)) {
			t.Fatalf("not an exact replay: %d %s", response.Code, response.Body)
		}
	}
	var page struct {
		Items []struct{ Request json.RawMessage }
	}
	response := sendManagedCatalogue(t, router, managedQueryRoute, selfServiceFixtureSecret(device), map[string]any{
		"schemaVersion": 1, "localUser": managedLocalUser(staff.UID+1, staff.AuditSessionID),
	}, "")
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 1 || string(page.Items[0].Request) != "null" {
		t.Fatalf("another local user's catalogue read did not hide the first user's request: %d %s", response.Code, response.Body)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_self_service_requests WHERE item_id = $1`, f.item); n != 1 {
		t.Fatalf("request count = %d, want one", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_self_service_request_receipts WHERE device_id = $1`, device); n != 1 {
		t.Fatalf("receipt count = %d, want one", n)
	}
}

// Submission refuses an app that another delivery route holds on the Mac, so the
// page must not say that it can be requested.
func TestManagedCatalogueOffersNoRequestForAnAppAnotherRouteHolds(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	enrolment := f.mac(t, 8191)
	token, device := f.agentMac(t, enrolment)
	offer := f.offer(t, f.groupOf(t, enrolment), pkgcatalogue.ApprovalRequired)
	router := f.managedCatalogueRouter(t)
	if item, body := readStaffManagedSelection(t, router, device, offer); !item.RequestAvailable {
		t.Fatalf("before another route holds the app: %s", body)
	}
	f.seedManagedAppOwnership(t, enrolment, "com.example.tool")
	if _, _, err := f.service.SubmitSelfServiceRequest(f.ctx, token, submission("held app", "install", offer)); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("a request for a held app = %v; want ErrConflict", err)
	}
	if item, body := readStaffManagedSelection(t, router, device, offer); item.RequestAvailable {
		t.Errorf("a held app is offered with a request that the server refuses: %s", body)
	}
}
