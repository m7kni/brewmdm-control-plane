package mdmreadsuite

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// A supervised Mac fixture follows Apple's software update enforcement phases
// and 27.3 status schemas. The signed reports are synthetic, not device evidence.
func TestMountedMDMUpdateEnforcementDeliveryAndStatus(t *testing.T) {
	t.Parallel()
	const (
		identifier       = "com.example.update.enforcement"
		activation       = identifier + ".activation"
		version          = "26.1"
		build            = "25B100"
		deadline         = "2026-12-01T18:00:00"
		subscriptionType = "com.apple.configuration.management.status-subscriptions"
		osVersion        = "device.operating-system.version"
		buildVersion     = "device.operating-system.build-version"
		modelFamily      = "device.model.family"
		installState     = "softwareupdate.install-state"
		installReason    = "softwareupdate.install-reason"
		pendingVersion   = "softwareupdate.pending-version"
		failureReason    = "softwareupdate.failure-reason"
	)
	f := newManagementFixture(t)
	device := newSignedDDMFixtureDevice(t, f)
	enrolment := f.identity.enrolment.String()
	status := func(body string) {
		t.Helper()
		out := device.send(t, device.channel, "status", []byte(body))
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	status(`{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + updateEnforcementType + `","` + subscriptionType + `"]},"status-items":["` + osVersion + `","` + buildVersion + `","` + modelFamily + `","` + installState + `","` + installReason + `","` + pendingVersion + `","` + failureReason + `"]}}}},"Errors":[]}`)

	post := func(path, key string, body map[string]any) []byte {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := mountedSyncRequest(f.identity).WithContext(t.Context())
		request.URL.Path = path
		request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
		request.Header.Set("Idempotency-Key", "update-enforcement-"+key)
		out := httptest.NewRecorder()
		f.router.ServeHTTP(out, request)
		if out.Code != http.StatusOK {
			t.Fatalf("Owner %s = HTTP %d, want 200: %s", path, out.Code, out.Body)
		}
		return out.Body.Bytes()
	}
	// Owner creation requires an initial target. Use a second supervised Mac
	// so this device still has to receive a distinct assignment.
	initial := seedDeclarationsReader(t.Context(), t, f.harness, 1, "operator").enrolment
	if err := f.engine.Enable(t.Context(), initial, f.identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	payload := enforcementBuild(version, build, deadline)
	var saved struct {
		DeclarationID string `json:"declarationId"`
	}
	created := post("/api/v1/mdm/declarations", "create", map[string]any{
		"class": "configuration", "type": updateEnforcementType, "identifier": identifier,
		"payload": base64.StdEncoding.EncodeToString([]byte(payload)), "enrolmentIds": []string{initial.String()},
	})
	if err := json.Unmarshal(created, &saved); err != nil || saved.DeclarationID == "" {
		t.Fatalf("Owner create did not return the enforcement ID: %v", err)
	}
	readManifest := func() declarative.Manifest {
		t.Helper()
		out := device.checkIn(t, "declaration-items")
		var manifest declarative.Manifest
		if err := json.Unmarshal(out.Body.Bytes(), &manifest); err != nil || out.Code != http.StatusOK || manifest.DeclarationsToken == "" {
			t.Fatalf("signed declaration-items = HTTP %d, want a versioned manifest: %v", out.Code, err)
		}
		return manifest
	}
	unassigned := readManifest()
	if slices.ContainsFunc(unassigned.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == identifier }) {
		t.Fatal("unassigned enforcement appeared in the device manifest")
	}
	post("/api/v1/mdm/declarations/assignments", "assign", map[string]any{"enrolmentId": enrolment, "declarationId": saved.DeclarationID})
	activationPayload := `{"StandardConfigurations":["` + identifier + `"]}`
	f.mustSave("", "activation", activationType, activation, activationPayload, "update-enforcement-activation")
	manifest := readManifest()
	if manifest.DeclarationsToken == unassigned.DeclarationsToken {
		t.Fatal("assigned enforcement and activation did not change the device manifest")
	}
	fetch := func(items []declarative.Item, class, name, kind string) json.RawMessage {
		t.Helper()
		out := device.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Identifier != name ||
			served.Type != kind || served.ServerToken == "" || !slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) {
			t.Fatalf("signed fetch of %s = HTTP %d, want the exact revision from the manifest", name, out.Code)
		}
		return served.Payload
	}
	requireJSON := func(label string, raw json.RawMessage, expected string) {
		t.Helper()
		var got, want any
		if json.Unmarshal(raw, &got) != nil || json.Unmarshal([]byte(expected), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s = %s, want %s", label, raw, expected)
		}
	}
	requireJSON("served enforcement", fetch(manifest.Declarations.Configurations, "configuration", identifier, updateEnforcementType), payload)
	requireJSON("served activation", fetch(manifest.Declarations.Activations, "activation", activation, activationType), activationPayload)
	subscription := fetch(manifest.Declarations.Configurations, "configuration", "com.brewmdm.status-subscriptions."+enrolment, subscriptionType)
	var subscribed struct{ StatusItems []struct{ Name string } }
	if err := json.Unmarshal(subscription, &subscribed); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{osVersion, buildVersion, modelFamily, installState, installReason, pendingVersion, failureReason} {
		if !slices.ContainsFunc(subscribed.StatusItems, func(item struct{ Name string }) bool { return item.Name == name }) {
			t.Fatalf("served subscription omits %s", name)
		}
	}

	pool := f.harness.ApplicationPool()
	reader, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{
		Sessions: auth.NewStore(pool), Service: reader, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]statusfacts.Item {
		t.Helper()
		request := mountedSyncRequest(f.identity).WithContext(t.Context())
		request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/enrolments/"+enrolment
		request.Body, request.ContentLength = http.NoBody, 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		out := httptest.NewRecorder()
		router.ServeHTTP(out, request)
		var detail deviceread.EnrolmentDetail
		if err := json.Unmarshal(out.Body.Bytes(), &detail); err != nil || out.Code != http.StatusOK || detail.Enrolment.EnrolmentID != enrolment {
			t.Fatalf("Owner enrolment read = HTTP %d, want the assigned Mac: %v", out.Code, err)
		}
		items := make(map[string]statusfacts.Item, len(detail.DeviceFacts.Items))
		for _, item := range detail.DeviceFacts.Items {
			items[item.StatusItem] = item
		}
		return items
	}
	requireReport := func(items map[string]statusfacts.Item, expected map[string]string) string {
		t.Helper()
		var report string
		for name, want := range expected {
			item := items[name]
			if item.State != "reported" || item.ReportID == nil || *item.ReportID == "" || item.ObservedAt == nil {
				t.Fatalf("Owner %s has no report evidence: %+v", name, item)
			}
			if report != "" && report != *item.ReportID {
				t.Fatalf("Owner %s came from a different report", name)
			}
			report = *item.ReportID
			requireJSON(name, item.Value, want)
		}
		return report
	}

	// Neither delivering the enforcement nor the earlier capability report is
	// an observation of update progress or of the installed target.
	before := read()
	for _, name := range []string{installState, failureReason, osVersion, buildVersion} {
		item := before[name]
		if item.State != "unreported" || item.ReportID != nil || item.ObservedAt != nil || string(item.Value) != "null" {
			t.Fatalf("fetch or capabilities produced %s evidence: %+v", name, item)
		}
	}

	status(`{"StatusItems":{"device":{"operating-system":{"version":"26.0","build-version":"25A100"}},"softwareupdate":{"install-state":"failed","install-reason":{"reason":["declaration"],"declaration-id":"` + identifier + `"},"pending-version":{"os-version":"` + version + `","build-version":"` + build + `","target-local-date-time":"` + deadline + `"},"failure-reason":{"count":1,"reason":"Synthetic installation failed","timestamp":"2026-12-01T18:05:00Z"}}},"Errors":[]}`)
	failure := map[string]string{
		installState:   `"failed"`,
		installReason:  `{"reason":["declaration"],"declaration-id":"` + identifier + `"}`,
		pendingVersion: `{"os-version":"` + version + `","build-version":"` + build + `","target-local-date-time":"` + deadline + `"}`,
		failureReason:  `{"count":1,"reason":"Synthetic installation failed","timestamp":"2026-12-01T18:05:00Z"}`,
	}
	oldOS := map[string]string{osVersion: `"26.0"`, buildVersion: `"25A100"`}
	failed := read()
	failedReport := requireReport(failed, failure)
	if requireReport(failed, oldOS) != failedReport {
		t.Fatal("failure report did not establish the device was still on the old OS")
	}

	status(`{"StatusItems":{"device":{"model":{"family":"Mac"}}},"Errors":[]}`)
	unrelated := read()
	if requireReport(unrelated, map[string]string{modelFamily: `"Mac"`}) == failedReport ||
		requireReport(unrelated, failure) != failedReport || requireReport(unrelated, oldOS) != failedReport ||
		!unrelated[installState].ObservedAt.Equal(*failed[installState].ObservedAt) {
		t.Fatal("unrelated partial report refreshed the older update evidence")
	}

	// Clearing update progress doesn't identify which OS was installed. The
	// version and build must be observed separately, as in Apple's final phase.
	status(`{"StatusItems":{"softwareupdate":{"install-state":"none","install-reason":{"reason":[]},"pending-version":{"os-version":"","build-version":""},"failure-reason":{"count":0}}},"Errors":[]}`)
	cleared := read()
	clearance := map[string]string{installState: `"none"`, installReason: `{"reason":[]}`, pendingVersion: `{"os-version":"","build-version":""}`, failureReason: `{"count":0}`}
	clearReport := requireReport(cleared, clearance)
	if clearReport == failedReport || requireReport(cleared, oldOS) != failedReport {
		t.Fatal("clearing progress replaced or refreshed the installed OS evidence")
	}

	status(`{"StatusItems":{"device":{"operating-system":{"version":"` + version + `","build-version":"` + build + `"}}},"Errors":[]}`)
	completed := read()
	installedReport := requireReport(completed, map[string]string{osVersion: `"` + version + `"`, buildVersion: `"` + build + `"`})
	if installedReport == failedReport || installedReport == clearReport || requireReport(completed, clearance) != clearReport {
		t.Fatal("Owner read did not distinguish the installed target from earlier progress reports")
	}
}
