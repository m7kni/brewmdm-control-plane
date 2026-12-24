package mdmreadsuite

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

// Synthetic reports follow the Apple 27.3 StatusReport, management.declarations
// and unresolved-connection schemas. The same group ID is deliberately present
// on both channels so neither an upsert nor a removal can pass by using only the
// device ID and group ID as its key.
func TestMountedDDMStatusPatchAndErrorStayOnTheirChannel(t *testing.T) {
	t.Parallel()
	const (
		statusItem = "screensharing.connection.group.unresolved-connection"
		serverID   = "com.brewmdm.server-capabilities"
		serverType = "com.apple.management.server-capabilities"
		advertise  = `"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.management.status-subscriptions"],"management":["` + serverType + `"]},"status-items":["` + statusItem + `"]}}`
	)
	device := newManagementFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := device.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET os_version='27.3' WHERE device_channel_id=$1`, device.channel.DeviceChannelID)
	user := newManagementUserChannel(t, device, uuid.NewString(), exec)
	signer := newSignedDDMFixtureDevice(t, device)
	read := newReleaseMailReader(t, device, releaseMailMacEndpoint(device, exec))

	status := func(phase string, target *managementFixture, report string) {
		t.Helper()
		out := signer.send(t, target.channel, "status", []byte(report))
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("%s: signed %s status = HTTP %d with %d bytes, want empty 200", phase, target.channel.Type, out.Code, out.Body.Len())
		}
	}
	managementStatus := func(target *managementFixture) string {
		t.Helper()
		status("advertise", target, `{"StatusItems":{"management":{`+advertise+`}},"Errors":[]}`)
		out := signer.send(t, target.channel, "declaration-items", nil)
		var manifest declarative.Manifest
		if err := json.Unmarshal(out.Body.Bytes(), &manifest); out.Code != http.StatusOK || err != nil || manifest.DeclarationsToken == "" {
			t.Fatalf("signed %s declaration-items = HTTP %d, want a versioned manifest: %v", target.channel.Type, out.Code, err)
		}
		subscription := "com.brewmdm.status-subscriptions." + target.identity.enrolment.String()
		if !slices.ContainsFunc(manifest.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == subscription }) {
			t.Fatalf("%s manifest omitted the status subscription", target.channel.Type)
		}
		for _, item := range manifest.Declarations.Management {
			if item.Identifier == serverID && item.ServerToken != "" {
				return fmt.Sprintf(`"declarations":{"activations":[],"configurations":[],"assets":[],"management":[{"identifier":%q,"server-token":%q,"active":false,"valid":"valid"}]}`, serverID, item.ServerToken)
			}
		}
		t.Fatalf("%s manifest omitted its server-capabilities revision", target.channel.Type)
		return ""
	}
	deviceManagement, userManagement := managementStatus(device), managementStatus(user)
	shared, sibling := uuid.NewString(), uuid.NewString()
	systemMember, userMember, changedMember, siblingMember := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	group := func(id, member string) string {
		return fmt.Sprintf(`{"identifier":%q,"unresolved_connections":[%q]}`, id, member)
	}
	unresolved := func(entries string) string {
		return `"screensharing":{"connection":{"group":{"unresolved-connection":[` + entries + `]}}}`
	}
	full := func(management, entries string) string {
		return `{"StatusItems":{"management":{` + advertise + `,` + management + `},` + unresolved(entries) + `},"Errors":[],"FullReport":true}`
	}
	assertRead := func(phase string, target *managementFixture, state string, groups map[string]string) {
		t.Helper()
		view := read(target)
		if view.LastFullReportAt == nil {
			t.Fatalf("%s: %s read has no full report evidence", phase, view.Channel)
		}
		if visible := slices.ContainsFunc(view.StatusFacts, func(fact deviceread.MDMDeclarativeFact) bool {
			return fact.Path == "management.declarations"
		}); visible != (state == "matched") {
			t.Fatalf("%s: %s declaration fact visibility = %t with expected state %s", phase, view.Channel, visible, state)
		}
		got := map[string]string{}
		for _, fact := range view.StatusFacts {
			if fact.Source != statusItem {
				continue
			}
			var value struct {
				Identifier string   `json:"identifier"`
				Members    []string `json:"unresolved_connections"`
			}
			if err := json.Unmarshal(fact.Value, &value); err != nil || value.Identifier == "" || len(value.Members) != 1 || got[value.Identifier] != "" {
				t.Fatalf("%s: %s read has unexpected unresolved-group fact %s: %v", phase, view.Channel, fact.Value, err)
			}
			got[value.Identifier] = value.Members[0]
		}
		if !maps.Equal(got, groups) {
			t.Fatalf("%s: %s unresolved groups = %v, want %v", phase, view.Channel, got, groups)
		}
		for _, item := range view.Declarations {
			if item.Identifier != serverID || item.Class != "management" {
				continue
			}
			if item.State != state || (state == "pending" && (item.Active != nil || item.Valid != nil)) ||
				(state == "matched" && (item.Active == nil || *item.Active || item.Valid == nil || *item.Valid != "valid")) {
				t.Fatalf("%s: %s management declaration = %+v, want %s without stale evidence", phase, view.Channel, item, state)
			}
			return
		}
		t.Fatalf("%s: %s read omitted the management declaration", phase, view.Channel)
	}

	status("full reports", device, full(deviceManagement, group(shared, systemMember)))
	status("full reports", user, full(userManagement, group(shared, userMember)+","+group(sibling, siblingMember)))
	systemGroups := map[string]string{shared: systemMember}
	assertRead("full reports", device, "matched", systemGroups)
	assertRead("full reports", user, "matched", map[string]string{shared: userMember, sibling: siblingMember})

	// A status item error in a patch withdraws just that implicit item from
	// the user read. The other item in the same report still applies.
	status("user patch and error", user, `{"StatusItems":{`+unresolved(group(shared, changedMember))+`},"Errors":[{"StatusItem":"management.declarations","Reasons":[{"Code":"example.unavailable"}]}],"FullReport":false}`)
	assertRead("user patch and error", user, "pending", map[string]string{shared: changedMember, sibling: siblingMember})
	assertRead("user patch and error", device, "matched", systemGroups)

	// _removed removes only the named user entry; a new implicit report can
	// restore the user's observed declaration state in the same patch.
	status("user removal and recovery", user, `{"StatusItems":{"management":{`+userManagement+`},`+unresolved(fmt.Sprintf(`{"identifier":%q,"_removed":true}`, shared))+`},"Errors":[]}`)
	assertRead("user removal and recovery", user, "matched", map[string]string{sibling: siblingMember})
	assertRead("user removal and recovery", device, "matched", systemGroups)
}
