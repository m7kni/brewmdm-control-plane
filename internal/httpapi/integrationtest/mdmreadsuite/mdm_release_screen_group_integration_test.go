package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

// Adapt Apple's Screen Sharing connection, group and unresolved-connection
// examples at the 27.3 release pin (4247d8083). The report is synthetic; the
// fixture does not attempt a Screen Sharing connection or observe a Mac.
func TestMDMReleaseScreenSharingGroupMountedLifecycle(t *testing.T) {
	t.Parallel()
	const (
		connectionType   = "com.apple.configuration.screensharing.connection"
		groupType        = connectionType + ".group"
		subscriptionType = "com.apple.configuration.management.status-subscriptions"
		statusItem       = "screensharing.connection.group.unresolved-connection"
		connectionID     = "com.example.release-screen.connection"
		groupID          = "com.example.release-screen.group"
		activationID     = "com.example.release-screen.activation"
		connectionUUID   = "66666666-6666-4666-8666-666666666666"
		groupUUID        = "77777777-7777-4777-8777-777777777777"
		missingUUID      = "88888888-8888-4888-8888-888888888888"
		connection       = `{"ConnectionUUID":"` + connectionUUID + `","DisplayName":"Fixture screen","HostName":"screen.example.test","DisplayConfiguration":{"DisplayType":"Virtual1"}}`
		groupFields      = `"ConnectionGroupUUID":"` + groupUUID + `","GroupName":"Fixture screens"`
		group            = `{` + groupFields + `,"Members":["` + connectionUUID + `"]}`
		revisedGroup     = `{` + groupFields + `,"Members":["` + connectionUUID + `","` + missingUUID + `"]}`
		activation       = `{"StandardConfigurations":["` + connectionID + `","` + groupID + `"]}`
		advertise        = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + connectionType + `","` + groupType + `","` + subscriptionType + `"]},"status-items":["` + statusItem + `"]}}}},"Errors":[]}`
	)
	f := newManagementFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET os_version='27.3' WHERE device_channel_id=$1`, f.channel.DeviceChannelID)
	read := newReleaseMailReader(t, f, releaseMailMacEndpoint(f, exec))
	device := newSignedDDMFixtureDevice(t, f)
	status := func(report string) {
		t.Helper()
		out := device.send(t, device.channel, "status", []byte(report))
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	manifest := func() declarative.Manifest {
		t.Helper()
		out := device.checkIn(t, "declaration-items")
		var got declarative.Manifest
		if err := json.Unmarshal(out.Body.Bytes(), &got); out.Code != http.StatusOK || err != nil || got.DeclarationsToken == "" {
			t.Fatalf("signed declaration-items = HTTP %d, want a versioned manifest: %v", out.Code, err)
		}
		return got
	}
	fetch := func(items []declarative.Item, class, identifier, kind, payload string) string {
		t.Helper()
		out := device.checkIn(t, "declaration/"+class+"/"+identifier)
		var served servedDeclaration
		if err := json.Unmarshal(out.Body.Bytes(), &served); out.Code != http.StatusOK || err != nil || out.Header().Get("Content-Type") != "application/json" ||
			served.Identifier != identifier || served.Type != kind || served.ServerToken == "" ||
			!slices.Contains(items, declarative.Item{Identifier: identifier, ServerToken: served.ServerToken}) {
			t.Fatalf("signed fetch of %s = HTTP %d, want its versioned manifest item: %v", identifier, out.Code, err)
		}
		var got, want map[string]any
		if json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("signed payload for %s = %s, want %s", identifier, served.Payload, payload)
		}
		return served.ServerToken
	}

	status(advertise)
	before := manifest()
	subscription := "com.brewmdm.status-subscriptions." + f.identity.enrolment.String()
	fetch(before.Declarations.Configurations, "configuration", subscription, subscriptionType, `{"StatusItems":[{"Name":"`+statusItem+`"}]}`)
	f.mustSave("", "configuration", connectionType, connectionID, connection, "screen-connection")
	id := f.mustSave("", "configuration", groupType, groupID, group, "screen-group")
	f.mustSave("", "activation", activationType, activationID, activation, "screen-activate")
	first := manifest()
	if first.DeclarationsToken == before.DeclarationsToken {
		t.Fatal("assigning the group, connection and activation did not change the manifest token")
	}
	connectionToken := fetch(first.Declarations.Configurations, "configuration", connectionID, connectionType, connection)
	groupToken := fetch(first.Declarations.Configurations, "configuration", groupID, groupType, group)
	activationToken := fetch(first.Declarations.Activations, "activation", activationID, activationType, activation)

	// Add a reference without publishing another connection. The original
	// member and activation are unchanged, including their declaration tokens.
	if saved := f.mustSave(id, "configuration", groupType, groupID, revisedGroup, "screen-group-revise"); saved != id {
		t.Fatal("editing the member list created a different group declaration")
	}
	next := manifest()
	nextGroupToken := fetch(next.Declarations.Configurations, "configuration", groupID, groupType, revisedGroup)
	if next.DeclarationsToken == first.DeclarationsToken || nextGroupToken == groupToken ||
		fetch(next.Declarations.Configurations, "configuration", connectionID, connectionType, connection) != connectionToken ||
		fetch(next.Declarations.Activations, "activation", activationID, activationType, activation) != activationToken {
		t.Fatal("group edit did not revise only the group and manifest")
	}
	currentAssignment := func() (string, httpapi.MDMDeclarationReadAssignment) {
		t.Helper()
		item := f.read()[groupID]
		if item.ID != id || item.RevisionID == nil || len(item.Assignments) != 1 {
			t.Fatalf("Owner read did not identify the current group revision and its sole assignment: %+v", item)
		}
		row := item.Assignments[0]
		if row.EnrolmentID != f.identity.enrolment.String() || row.Channel != "device" || row.Ownership != "direct" ||
			row.SentRevisionID == nil || *row.SentRevisionID != *item.RevisionID || row.SentAt == nil {
			t.Fatalf("Owner read did not show the current group revision sent to the assigned device channel: %+v", row)
		}
		return *item.RevisionID, row
	}
	isUnresolved := func(fact deviceread.MDMDeclarativeFact) bool { return fact.Source == statusItem }
	if _, row := currentAssignment(); row.Reported != nil || slices.ContainsFunc(read(f).StatusFacts, isUnresolved) {
		t.Fatal("serving the group was mistaken for a device report")
	}

	// A device can report the group active and valid without resolving every
	// member. The unresolved item uses the payload UUIDs, not declaration IDs.
	const unresolved = `{"identifier":"` + groupUUID + `","unresolved_connections":["` + missingUUID + `"]}`
	status(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[{"identifier":"` + groupID + `","server-token":"` + nextGroupToken + `","active":true,"valid":"valid"}],"assets":[],"management":[]}},"screensharing":{"connection":{"group":{"unresolved-connection":[` + unresolved + `]}}}},"Errors":[]}`)
	revision, row := currentAssignment()
	if got := row.Reported; got == nil || got.State != "matched" || got.RevisionID == nil || *got.RevisionID != revision ||
		got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
		t.Fatalf("Owner read did not match the signed group report to the current revision: %+v", got)
	}
	facts := read(f).StatusFacts
	i := slices.IndexFunc(facts, isUnresolved)
	if i < 0 {
		t.Fatal("Owner read omitted the unresolved member report")
	}
	fact := facts[i]
	var got, want map[string]any
	if fact.Path != statusItem+"["+groupUUID+"]" || fact.ObservedAt.IsZero() ||
		json.Unmarshal(fact.Value, &got) != nil || json.Unmarshal([]byte(unresolved), &want) != nil || !reflect.DeepEqual(got, want) ||
		slices.ContainsFunc(facts[i+1:], isUnresolved) {
		t.Fatalf("Owner read did not show only the reported group and missing member UUID: %+v", fact)
	}
}
