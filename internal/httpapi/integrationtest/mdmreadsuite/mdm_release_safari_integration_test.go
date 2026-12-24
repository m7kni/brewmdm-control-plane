package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Safari Settings example 1 at Apple's 27.2 release pin (9e7fdbe23990)
// sets the new-tab home page. The signed reports are synthetic, not evidence
// that Safari applied the setting.
func TestMDMReleaseSafariSettingsMountedUserChannelDelivery(t *testing.T) {
	t.Parallel()
	const (
		kind              = "com.apple.configuration.safari.settings"
		identifier        = "com.example.release-safari"
		firstPayload      = `{"NewTabStartPage":{"PageType":"Home","HomepageURL":"https://home.example.test"}}`
		nextPayload       = `{"NewTabStartPage":{"PageType":"Home","HomepageURL":"https://next.example.test"}}`
		activation        = identifier + ".activation"
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		advertise         = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `"]}}}}},"Errors":[]}`
	)
	device := newManagementFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := device.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id=$1`, device.channel.DeviceChannelID)
	target := newManagementUserChannel(t, device, uuid.NewString(), exec)
	signer := newSignedDDMFixtureDevice(t, target)
	status := func(channel mdm.EnrolmentChannel, report string) {
		t.Helper()
		out := signer.send(t, channel, "status", []byte(report))
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed %s status = HTTP %d with %d response bytes, want empty 200", channel.Type, out.Code, out.Body.Len())
		}
	}
	manifest := func(channel mdm.EnrolmentChannel) declarative.Manifest {
		t.Helper()
		out := signer.send(t, channel, "declaration-items", nil)
		var result declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &result) != nil || result.DeclarationsToken == "" {
			t.Fatalf("signed %s declaration-items = HTTP %d, want a versioned manifest", channel.Type, out.Code)
		}
		return result
	}
	fetch := func(items []declarative.Item, class, name, declarationType, payload string) string {
		t.Helper()
		out := signer.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		var got, want any
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Type != declarationType || served.Identifier != name ||
			json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("signed user fetch of %s did not return the expected declaration (HTTP %d)", name, out.Code)
		}
		if served.ServerToken == "" || !slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) {
			t.Fatalf("fetched %s did not match its versioned user manifest item", name)
		}
		return served.ServerToken
	}
	status(device.channel, advertise)
	status(target.channel, advertise)
	systemBefore, targetBefore := manifest(device.channel), manifest(target.channel)

	if code, _ := device.save("", "configuration", kind, identifier, firstPayload, "safari-system"); code != http.StatusBadRequest {
		t.Fatalf("Safari Settings save to the Mac system channel = HTTP %d, want 400", code)
	}
	if _, found := device.read()[identifier]; found || !reflect.DeepEqual(manifest(device.channel), systemBefore) {
		t.Fatal("refused system-channel save persisted a declaration or changed the manifest")
	}
	id := target.mustSave("", "configuration", kind, identifier, firstPayload, "safari-save")
	target.mustSave("", "activation", activationType, activation, activationPayload, "safari-activate")
	first := manifest(target.channel)
	firstToken := fetch(first.Declarations.Configurations, "configuration", identifier, kind, firstPayload)
	activationToken := fetch(first.Declarations.Activations, "activation", activation, activationType, activationPayload)
	if first.DeclarationsToken == targetBefore.DeclarationsToken || !reflect.DeepEqual(manifest(device.channel), systemBefore) {
		t.Fatal("assigning Safari Settings did not change only the user manifest")
	}
	if out := signer.send(t, device.channel, "declaration/configuration/"+identifier, nil); out.Code != http.StatusNotFound || out.Body.Len() != 0 {
		t.Fatalf("signed system fetch = HTTP %d with %d bytes, want empty 404", out.Code, out.Body.Len())
	}

	currentAssignment := func() (string, httpapi.MDMDeclarationReadAssignment) {
		t.Helper()
		item := device.read()[identifier]
		if item.ID != id || item.RevisionID == nil || *item.RevisionID == "" || len(item.Assignments) != 1 ||
			item.Assignments[0].Channel != "user" || item.Assignments[0].EnrolmentID != target.identity.enrolment.String() {
			t.Fatalf("Owner read did not identify the assigned user and saved revision: %+v", item)
		}
		return *item.RevisionID, item.Assignments[0]
	}
	firstRevision, _ := currentAssignment()
	target.mustSave(id, "configuration", kind, identifier, nextPayload, "safari-revise")
	next := manifest(target.channel)
	nextToken := fetch(next.Declarations.Configurations, "configuration", identifier, kind, nextPayload)
	if nextToken == firstToken || next.DeclarationsToken == first.DeclarationsToken ||
		fetch(next.Declarations.Activations, "activation", activation, activationType, activationPayload) != activationToken {
		t.Fatal("Safari revision did not change the configuration and manifest tokens while retaining the activation token")
	}
	nextRevision, assignment := currentAssignment()
	if nextRevision == firstRevision || assignment.SentRevisionID == nil || *assignment.SentRevisionID != nextRevision || assignment.SentAt == nil || assignment.Reported != nil {
		t.Fatal("Owner read did not distinguish dispatch of the exact new Safari revision from device-reported status")
	}

	report := func(token string) {
		t.Helper()
		status(target.channel, `{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[{"identifier":"`+identifier+`","server-token":"`+token+`","active":true,"valid":"valid"}],"assets":[],"management":[]}}},"Errors":[]}`)
	}
	report(firstToken)
	if revision, row := currentAssignment(); revision != nextRevision || row.Reported == nil || row.Reported.State != "stale-token" || row.Reported.RevisionID == nil || *row.Reported.RevisionID != firstRevision {
		t.Fatalf("Owner read did not retain the prior Safari revision as stale: %+v", row.Reported)
	}
	report(nextToken)
	if revision, row := currentAssignment(); revision != nextRevision || row.Reported == nil || row.Reported.State != "matched" || row.Reported.RevisionID == nil || *row.Reported.RevisionID != nextRevision ||
		row.Reported.Active == nil || !*row.Reported.Active || row.Reported.Valid == nil || *row.Reported.Valid != "valid" || row.Reported.ObservedAt == nil {
		t.Fatalf("Owner read did not match the assigned user's current Safari revision: %+v", row.Reported)
	}
}
