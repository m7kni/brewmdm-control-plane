package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
)

const genericDeliveryPath = "/api/v1/mdm/applications"

func withKey(key string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Idempotency-Key", key) }
}

func (f agentRouteFixture) get(path string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	request := ownerLogRequestWithCredentials(http.MethodGet, path, nil, f.token, f.csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if mutate != nil {
		mutate(request)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

// Both delivery routes take one optional, requester-scoped Idempotency-Key:
// a replay returns the original receipt and queues nothing; a changed request
// under the same key is a 409; no key keeps the existing behaviour.
func TestMDMApplicationRoutesReplayAnOptionalIdempotencyKey(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "admin")
	key := "console-submission-http-0001"
	first := f.post(genericDeliveryPath, agentRouteBody(), withKey(key))
	second := f.post(genericDeliveryPath, agentRouteBody(), withKey(key))
	if first.Code != http.StatusAccepted || second.Code != http.StatusAccepted || first.Body.String() != second.Body.String() {
		t.Fatalf("replay status %d/%d bodies %s / %s; want the same 202 receipt", first.Code, second.Code, first.Body.String(), second.Body.String())
	}
	if _, enterprise, queued := f.effects(t); enterprise != 1 || queued != 1 {
		t.Fatalf("replay queued enterprise=%d commands=%d; want one", enterprise, queued)
	}
	changed := strings.Replace(agentRouteBody(), `"expectedVersion":"2.0"`, `"expectedVersion":"2.1"`, 1)
	for name, response := range map[string]*httptest.ResponseRecorder{
		"changed body": f.post(genericDeliveryPath, changed, withKey(key)),
		"other route":  f.post(agentRoutePath, agentRouteBody(), withKey(key)),
	} {
		if response.Code != http.StatusConflict {
			t.Fatalf("%s status = %d body = %s; want 409", name, response.Code, response.Body.String())
		}
	}
	for name, mutate := range map[string]func(*http.Request){
		"short key":    withKey("short"),
		"space in key": withKey("console submission 0001"),
		"two key values": func(r *http.Request) {
			r.Header.Add("Idempotency-Key", "console-submission-http-0001")
			r.Header.Add("Idempotency-Key", "console-submission-http-0002")
		},
		"too long": withKey(strings.Repeat("k", 257)),
	} {
		if response := f.post(genericDeliveryPath, agentRouteBody(), mutate); response.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d body = %s; want 400", name, response.Code, response.Body.String())
		}
	}
	if agent, enterprise, queued := f.effects(t); agent != 0 || enterprise != 1 || queued != 1 {
		t.Fatalf("refusals queued agent=%d enterprise=%d commands=%d", agent, enterprise, queued)
	}
	for range 2 {
		if response := f.post(genericDeliveryPath, agentRouteBody(), nil); response.Code != http.StatusAccepted {
			t.Fatalf("keyless status = %d body = %s", response.Code, response.Body.String())
		}
	}
	if _, enterprise, queued := f.effects(t); enterprise != 3 || queued != 3 {
		t.Fatalf("keyless requests did not each queue: enterprise=%d commands=%d", enterprise, queued)
	}
}

func TestMDMApplicationRoutesDoNotDiscloseAUsedKeyAfterDemotion(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "admin")
	const used = "console-submission-used-0001"
	const unused = "console-submission-unused-0001"
	body := agentRouteBody()
	missing := strings.Replace(body, agentRouteEnrolment, "66666666-6666-4666-8666-666666666666", 1)
	if response := f.post(genericDeliveryPath, body, withKey(used)); response.Code != http.StatusAccepted {
		t.Fatalf("initial submission status = %d; want 202", response.Code)
	}
	for _, path := range []string{genericDeliveryPath, agentRoutePath} {
		if response := f.post(path, missing, withKey(unused)); response.Code != http.StatusNotFound {
			t.Errorf("%s authorised request for missing target = %d; want 404", path, response.Code)
		}
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.session.UserID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{genericDeliveryPath, agentRoutePath} {
		for _, attempt := range []struct{ name, body, key string }{
			{"same target with used key", body, used},
			{"missing target with used key", missing, used},
			{"missing target with unused key", missing, unused},
		} {
			response := f.post(path, attempt.body, withKey(attempt.key))
			if response.Code != http.StatusForbidden {
				t.Errorf("%s %s after demotion = %d; want 403", path, attempt.name, response.Code)
			}
		}
	}
	if agent, enterprise, queued := f.effects(t); agent != 0 || enterprise != 1 || queued != 1 {
		t.Errorf("unexpected effects: agent=%d enterprise=%d commands=%d", agent, enterprise, queued)
	}
	var audits, receipts int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.application.delivery-requested'),
 (SELECT count(*) FROM mdm_remote_operation_receipts)`).Scan(&audits, &receipts); err != nil || audits != 1 || receipts != 1 {
		t.Fatalf("audit and receipt counts = %d/%d (%v); want 1/1", audits, receipts, err)
	}
}

func TestMDMApplicationDeliveriesTruncateAtPublishedPageItems(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f := newAgentRouteFixture(t, "admin")
	path := "/api/v1/mdm/enrolments/" + agentRouteEnrolment + "/applications"
	body := agentRouteBody()
	queue := func() string {
		t.Helper()
		response := f.post(genericDeliveryPath, body, nil)
		var receipt appinstall.Delivery
		if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &receipt) != nil {
			t.Fatalf("delivery status = %d; want a valid 202 receipt", response.Code)
		}
		return receipt.ID
	}
	oldest := queue()
	for i := uint64(1); i < limits.PageItems; i++ {
		queue()
	}
	read := func() appinstall.Deliveries {
		t.Helper()
		response := f.get(path, nil)
		var result appinstall.Deliveries
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil {
			t.Fatalf("read status = %d; want a valid 200 response", response.Code)
		}
		if uint64(len(result.Items)) != limits.PageItems {
			t.Fatalf("read %d items; want published pageItems %d", len(result.Items), limits.PageItems)
		}
		return result
	}
	if atLimit := read(); atLimit.Truncated || atLimit.Items[len(atLimit.Items)-1].ID != oldest {
		t.Fatal("at the exact bound, the read should retain the oldest delivery without truncation")
	}
	newest := queue()
	overLimit := read()
	if !overLimit.Truncated || overLimit.Items[0].ID != newest {
		t.Error("past the bound, the read should be truncated and return the newest delivery first")
	}
	for _, item := range overLimit.Items {
		if item.ID == oldest {
			t.Error("the oldest delivery should fall outside the bounded read")
		}
	}
}

func TestMDMApplicationDeliveriesReadRoute(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	const download = "https://packages.example.test/synthetic-path-access/fixture.pkg"
	body := strings.Replace(agentRouteBody(), "https://packages.example.test/operator-chosen.pkg", download, 1)
	accepted := f.post(genericDeliveryPath, body, nil)
	var receipt appinstall.Delivery
	if accepted.Code != http.StatusAccepted || json.Unmarshal(accepted.Body.Bytes(), &receipt) != nil {
		t.Fatalf("delivery status = %d; want a valid 202 receipt", accepted.Code)
	}
	path := "/api/v1/mdm/enrolments/" + agentRouteEnrolment + "/applications"
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role='auditor'`); err != nil {
		t.Fatal(err)
	}
	response := f.get(path, nil)
	var read appinstall.Deliveries
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &read) != nil {
		t.Fatalf("read status = %d; want a valid 200 response with no-store", response.Code)
	}
	if strings.Contains(response.Body.String(), `"packageUrl"`) || strings.Contains(response.Body.String(), download) {
		t.Fatal("Auditor status exposes the package download URL or its key")
	}
	if len(read.Items) != 1 || read.Items[0].ID != receipt.ID || read.Items[0].Queued.Command != "queued" || read.Items[0].Acknowledgement.State != "awaiting" || read.Items[0].Verification.State != "not-started" {
		t.Fatalf("read = %+v", read)
	}

	// The separate Mac manifest still contains the submitted asset URL.
	manifestURL, err := url.Parse(receipt.ManifestURL)
	if err != nil {
		t.Fatal("invalid manifest URL in receipt")
	}
	manifest := httptest.NewRecorder()
	f.router.ServeHTTP(manifest, httptest.NewRequest(http.MethodGet, manifestURL.Path, nil))
	if manifest.Code != http.StatusOK || !strings.Contains(manifest.Body.String(), download) {
		t.Fatalf("manifest status = %d; want the submitted asset URL in the manifest", manifest.Code)
	}
	for name, test := range map[string]struct {
		path   string
		mutate func(*http.Request)
		want   int
	}{
		"unknown enrolment":   {"/api/v1/mdm/enrolments/66666666-6666-4666-8666-666666666666/applications", nil, http.StatusNotFound},
		"non-canonical id":    {"/api/v1/mdm/enrolments/NOT-A-UUID/applications", nil, http.StatusBadRequest},
		"idempotency key":     {path, withKey("console-submission-http-0001"), http.StatusBadRequest},
		"missing CSRF header": {path, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
	} {
		if response := f.get(test.path, test.mutate); response.Code != test.want {
			t.Fatalf("%s status = %d body = %s; want %d", name, response.Code, response.Body.String(), test.want)
		}
	}
}
