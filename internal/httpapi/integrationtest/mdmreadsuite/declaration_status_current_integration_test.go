package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

// The implicit management reports follow Apple's 27.3 release schemas
// (4247d8083a5d). These synthetic reports prove the server's read, not that a
// device applied an activation.
func TestMDMDeclarationsReadCurrentStatusAfterReenrolment(t *testing.T) {
	t.Parallel()
	const (
		identifier       = "com.example.current-status"
		subscriptionType = "com.apple.configuration.management.status-subscriptions"
		previousItem     = "device.model.family"
		currentItem      = "device.operating-system.version"
	)
	f := newManagementFixture(t)
	device := newSignedDDMFixtureDevice(t, f)
	udid := device.channel.DeviceChannelID
	subscription := "com.brewmdm.status-subscriptions." + f.identity.enrolment.String()

	requireEmptyOK := func(label string, got *httptest.ResponseRecorder) {
		t.Helper()
		if got.Code != http.StatusOK || got.Body.Len() != 0 {
			t.Fatalf("%s = HTTP %d with %d response bytes, want empty 200", label, got.Code, got.Body.Len())
		}
	}
	report := func(device signedDDMFixtureDevice, body string) {
		t.Helper()
		requireEmptyOK("signed status", device.send(t, device.channel, "status", []byte(body)))
	}
	advertisement := func(item string) string {
		return `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"assets":[],"configurations":["` + subscriptionType + `"],"management":[]},"status-items":["` + item + `"]}}}},"Errors":[]}`
	}
	fetch := func(device signedDDMFixtureDevice, class, name, kind string) servedDeclaration {
		t.Helper()
		got := device.checkIn(t, "declaration/"+class+"/"+name)
		var declaration servedDeclaration
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &declaration) != nil ||
			declaration.Identifier != name || declaration.Type != kind || declaration.ServerToken == "" {
			t.Fatalf("signed fetch of %s = HTTP %d, want exact versioned declaration", name, got.Code)
		}
		return declaration
	}
	checkSubscription := func(device signedDDMFixtureDevice, name string) string {
		t.Helper()
		served := fetch(device, "configuration", subscription, subscriptionType)
		var payload struct{ StatusItems []struct{ Name string } }
		if err := json.Unmarshal(served.Payload, &payload); err != nil || len(payload.StatusItems) != 1 || payload.StatusItems[0].Name != name {
			t.Fatalf("served subscription = %s, want only %q", served.Payload, name)
		}
		return served.ServerToken
	}

	report(device, advertisement(previousItem))
	id := f.mustSave("", "activation", activationType, identifier, `{"StandardConfigurations":[]}`, "current-status")
	initialSubscription := checkSubscription(device, previousItem)
	activation := fetch(device, "activation", identifier, activationType)
	declarationReport := func(token string, active bool) string {
		return `{"StatusItems":{"management":{"declarations":{"activations":[{"identifier":"` + identifier + `","server-token":` + strconv.Quote(token) + `,"active":` + strconv.FormatBool(active) + `,"valid":"valid"}],"configurations":[],"assets":[],"management":[]}}},"Errors":[]}`
	}
	read := func() (string, httpapi.MDMDeclarationReadAssignment) {
		t.Helper()
		item := f.read()[identifier]
		if item.ID != id || item.RevisionID == nil || len(item.Assignments) != 1 ||
			item.Assignments[0].EnrolmentID != f.identity.enrolment.String() || item.Assignments[0].Channel != "device" {
			t.Fatalf("operator read lost the saved activation or its device assignment: %+v", item)
		}
		return *item.RevisionID, item.Assignments[0]
	}
	requireReported := func(label, state string, active bool) string {
		t.Helper()
		revision, row := read()
		got := row.Reported
		if row.ObservationStatus != "reported" || row.LastReportAt == nil || got == nil || got.State != state ||
			got.Active == nil || *got.Active != active || got.Valid == nil || *got.Valid != "valid" ||
			got.RevisionID == nil || *got.RevisionID != revision || got.ObservedAt == nil {
			t.Fatalf("%s: operator read did not show the reported %s state for the saved revision: %+v", label, state, got)
		}
		return revision
	}
	report(device, declarationReport(activation.ServerToken, true))
	initialRevision := requireReported("original enrolment", "matched", true)

	// The channel and assignment survive, but Authenticate starts a new
	// generation. A different issued signer takes the normal check-in path.
	successor := newSignedDDMFixtureSigner(t, f, device.der)
	requireEmptyOK("successor Authenticate", successor.request(t, map[string]any{
		"MessageType": "Authenticate", "UDID": udid, "OSVersion": "26.0", "Topic": "com.example.mounted-sync",
	}))
	requireEmptyOK("successor TokenUpdate", successor.request(t, map[string]any{
		"MessageType": "TokenUpdate", "UDID": udid, "Topic": "com.example.mounted-sync", "PushMagic": "fixture-magic", "Token": []byte{1, 2, 3},
	}))
	if revision, row := read(); revision != initialRevision || row.ObservationStatus != "unavailable" || row.LastReportAt != nil || row.Reported != nil {
		t.Fatal("operator read carried an earlier generation's declaration observation into the successor")
	}

	// A capability-only status is a current report, not current evidence of
	// the activation. Only the supported subscription changes at this point.
	report(successor, advertisement(currentItem))
	if revision, row := read(); revision != initialRevision || row.ObservationStatus != "reported" || row.LastReportAt == nil || row.Reported != nil {
		t.Fatal("operator read treated the successor's capability report as a declaration observation")
	}
	if got := checkSubscription(successor, currentItem); got == initialSubscription {
		t.Fatal("the changed capability kept the earlier subscription revision")
	}
	next := fetch(successor, "activation", identifier, activationType)
	if next.ServerToken != activation.ServerToken {
		t.Fatal("the capability change unexpectedly revised the assigned activation")
	}
	report(successor, declarationReport(next.ServerToken, false))
	if revision := requireReported("successor enrolment", "inactive", false); revision != initialRevision {
		t.Fatal("the successor observation did not describe the same activation revision")
	}
}
