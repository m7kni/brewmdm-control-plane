package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Account Settings example 1 at Apple's release pin (4247d8083) suppresses
// retirement alerts, not account creation. The signed fixture does not show
// that macOS changed an alert or interacted with any Exchange account.
func TestMDMReleaseAccountSettingsMountedMacDelivery(t *testing.T) {
	t.Parallel()
	const (
		kind              = "com.apple.configuration.account.settings"
		identifier        = "com.example.release-account-settings"
		activation        = identifier + ".activation"
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		original          = `{"Exchange":{"AllowEWSRetirementAlerts":false}}`
		revised           = `{"Exchange":{"AllowEWSRetirementAlerts":true}}`
		capabilities      = `"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `"]}}}}`
	)
	f := newManagementFixture(t) // The synthetic Mac device channel is supervised.
	device := newSignedDDMFixtureDevice(t, f)
	status := func(items string) {
		t.Helper()
		out := device.send(t, device.channel, "status", []byte(`{"StatusItems":{`+items+`},"Errors":[]}`))
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed Mac status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	advertise := func(version string) {
		t.Helper()
		status(`"device":{"operating-system":{"version":"` + version + `"}},` + capabilities)
	}
	manifest := func() declarative.Manifest {
		t.Helper()
		out := device.checkIn(t, "declaration-items")
		var listed declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &listed) != nil || listed.DeclarationsToken == "" {
			t.Fatalf("signed Mac declaration-items = HTTP %d, want a versioned manifest", out.Code)
		}
		return listed
	}
	fetch := func(items []declarative.Item, class, name, typ, payload string) string {
		t.Helper()
		out := device.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		var got, want map[string]any
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" || json.Unmarshal(out.Body.Bytes(), &served) != nil ||
			served.Type != typ || served.Identifier != name || served.ServerToken == "" ||
			!slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) ||
			json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("signed Mac fetch of %s = HTTP %d, want the manifest item with payload %s", name, out.Code, payload)
		}
		return served.ServerToken
	}

	// Use the same channel, capabilities and Owner payload on either side of
	// the macOS 27.2 floor. Advertisement alone does not make 27.1 eligible.
	advertise("27.1")
	older := manifest()
	if code, id := f.save("", "configuration", kind, identifier, original, "account-settings-older"); code != http.StatusBadRequest || id != "" {
		t.Fatalf("Account Settings save on macOS 27.1 = HTTP %d, want 400 without a declaration ID", code)
	}
	if _, found := f.read()[identifier]; found || !reflect.DeepEqual(manifest(), older) {
		t.Fatal("refused Account Settings save persisted a declaration or changed the signed manifest")
	}
	if out := device.checkIn(t, "declaration/configuration/"+identifier); out.Code != http.StatusNotFound || out.Body.Len() != 0 {
		t.Fatalf("signed fetch after refusal = HTTP %d with %d bytes, want empty 404", out.Code, out.Body.Len())
	}

	advertise("27.2")
	before := manifest()
	id := f.mustSave("", "configuration", kind, identifier, original, "account-settings-save")
	f.mustSave("", "activation", activationType, activation, activationPayload, "account-settings-activate")
	first := manifest()
	if first.DeclarationsToken == before.DeclarationsToken {
		t.Fatal("Account Settings assignment did not change the signed manifest token")
	}
	firstToken := fetch(first.Declarations.Configurations, "configuration", identifier, kind, original)
	activationToken := fetch(first.Declarations.Activations, "activation", activation, activationType, activationPayload)
	assignment := func() (string, httpapi.MDMDeclarationReadAssignment) {
		t.Helper()
		item := f.read()[identifier]
		if item.ID != id || item.Type != kind || item.RevisionID == nil || *item.RevisionID == "" || len(item.Assignments) != 1 {
			t.Fatalf("Owner read did not identify the Account Settings revision and its sole assignment: %+v", item)
		}
		row := item.Assignments[0]
		if row.Channel != "device" || row.EnrolmentID != f.identity.enrolment.String() || row.SentAt == nil ||
			row.SentRevisionID == nil || *row.SentRevisionID != *item.RevisionID {
			t.Fatalf("Owner read did not identify the configured revision served to the Mac device channel: %+v", row)
		}
		return *item.RevisionID, row
	}
	firstRevision, _ := assignment()

	if saved := f.mustSave(id, "configuration", kind, identifier, revised, "account-settings-revise"); saved != id {
		t.Fatal("editing the alert policy created a different declaration")
	}
	next := manifest()
	nextToken := fetch(next.Declarations.Configurations, "configuration", identifier, kind, revised)
	nextRevision, row := assignment()
	if nextRevision == firstRevision || nextToken == firstToken || next.DeclarationsToken == first.DeclarationsToken ||
		fetch(next.Declarations.Activations, "activation", activation, activationType, activationPayload) != activationToken {
		t.Fatal("editing the alert policy did not change the revision and manifest while retaining its activation")
	}
	if row.Reported != nil {
		t.Fatal("fetching the Account Settings revision appeared as an observed report")
	}

	status(`"management":{"declarations":{"activations":[],"configurations":[{"identifier":"` + identifier + `","server-token":"` + nextToken + `","active":true,"valid":"valid"}],"assets":[],"management":[]}}`)
	revision, row := assignment()
	if got := row.Reported; revision != nextRevision || got == nil || got.State != "matched" || got.RevisionID == nil || *got.RevisionID != revision ||
		got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
		t.Fatalf("Owner read did not show the matched active, valid report for the revised policy: %+v", row.Reported)
	}
}
