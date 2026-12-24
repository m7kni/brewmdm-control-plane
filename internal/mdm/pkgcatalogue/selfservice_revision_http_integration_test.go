package pkgcatalogue_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestManagedPackageSubmissionBindsDisplayedOfferAndRevision(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	enrolment := f.mac(t, 8191)
	_, deviceID := f.agentMac(t, enrolment)
	secret := selfServiceFixtureSecret(deviceID)
	group := f.groupOf(t, enrolment)
	f.promote(t, f.first)
	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved, Approval: pkgcatalogue.ApprovalRequired,
	}); err != nil {
		t.Fatal(err)
	}

	router := chi.NewRouter()
	if err := httpapi.MountAgentManagedItemsRoutes(router, httpapi.AgentManagedItemsRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(f.h.ApplicationPool()), Service: f.service, IngressBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	const user = `"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":100017}`
	send := func(path, body, key string, status int) []byte {
		t.Helper()
		req := httptest.NewRequestWithContext(f.ctx, http.MethodPost, "/agent/v1/catalogue/managed-items/"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(secret[:]))
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("%s = %d %s; want %d", path, response.Code, response.Body, status)
		}
		return response.Body.Bytes()
	}
	list := func(revision pkgcatalogue.Revision) pkgcatalogue.DeviceOfferedItem {
		t.Helper()
		var page pkgcatalogue.DeviceSelfService
		body := send("query", `{"schemaVersion":1,`+user+`}`, "", http.StatusOK)
		if err := json.Unmarshal(body, &page); err != nil || len(page.Items) != 1 || page.Items[0].RevisionID != revision.ID || page.Items[0].TargetVersion != revision.TargetVersion {
			t.Fatalf("listed = %+v (%v); want revision %s", page, err, revision.ID)
		}
		return page.Items[0]
	}
	submit := func(item pkgcatalogue.DeviceOfferedItem, key string, status int) pkgcatalogue.SelfServiceRequest {
		t.Helper()
		// The list omits source, but a selection still requires it.
		body := fmt.Sprintf(`{"schemaVersion":1,"source":%q,"itemId":%q,"offerId":%q,"revisionId":%q,%s}`, pkgcatalogue.SelfServiceSourceSignedPackage, item.ItemID, item.OfferID, item.RevisionID, user)
		result := send("requests", body, key, status)
		var out struct {
			Request pkgcatalogue.SelfServiceRequest
		}
		if (status == http.StatusOK || status == http.StatusCreated) && json.Unmarshal(result, &out) != nil {
			t.Fatalf("invalid submission response: %s", result)
		}
		return out.Request
	}

	displayed := list(f.first)
	newer := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124" })
	f.promote(t, newer)
	current := list(newer)
	if current.OfferID != displayed.OfferID {
		t.Fatal("promoting a revision changed the offer ID")
	}
	// Missing offer and revision IDs must be refused, even with a valid source.
	send("requests", fmt.Sprintf(`{"schemaVersion":1,"source":%q,"itemId":%q,%s}`, pkgcatalogue.SelfServiceSourceSignedPackage, displayed.ItemID, user), "fixture-unbound-key", http.StatusBadRequest)
	submit(displayed, "fixture-stale-key", http.StatusConflict)
	if requests := f.count(t, `SELECT count(*) FROM mdm_self_service_requests WHERE item_id=$1`, f.item); requests != 0 || f.deliveries(t, enrolment) != 0 {
		t.Fatalf("refusals created %d requests or queued a delivery", requests)
	}
	const acceptedKey = "fixture-current-key"
	accepted := submit(current, acceptedKey, http.StatusCreated)
	if accepted.OfferID != current.OfferID || accepted.RevisionID != current.RevisionID || accepted.TargetVersion != current.TargetVersion || accepted.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("recorded request = %+v; want current selection awaiting approval", accepted)
	}
	submit(displayed, acceptedKey, http.StatusConflict)

	// A new click must not coalesce onto an open request for a different revision.
	f.promote(t, f.first)
	submit(list(f.first), "fixture-open-mismatch", http.StatusConflict)
	f.promote(t, newer)
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(current.OfferID)); err != nil {
		t.Fatal(err)
	}
	submit(current, "fixture-withdrawn-key", http.StatusNotFound)
	replay := submit(current, acceptedKey, http.StatusOK)
	if replay.ID != accepted.ID || replay.RevisionID != current.RevisionID {
		t.Fatalf("accepted retry = %+v; want the original request", replay)
	}

	if _, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: newer.ID, Approval: pkgcatalogue.ApprovalRequired,
	}); err != nil {
		t.Fatal(err)
	}
	replacement := list(newer)
	submit(current, "fixture-replaced-key", http.StatusConflict)
	submit(replacement, acceptedKey, http.StatusConflict)
	requests := f.count(t, `SELECT count(*) FROM mdm_self_service_requests WHERE item_id=$1`, f.item)
	receipts := f.count(t, `SELECT count(*) FROM mdm_self_service_request_receipts WHERE device_id=$1`, deviceID)
	if requests != 1 || receipts != 1 || f.deliveries(t, enrolment) != 0 {
		t.Fatalf("refusals or replay left %d requests and %d receipts or queued a delivery", requests, receipts)
	}
}
