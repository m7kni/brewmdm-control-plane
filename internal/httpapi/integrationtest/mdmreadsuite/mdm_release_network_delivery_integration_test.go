package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Adapt the macOS examples at Apple's 27.3 pin (4247d8083a5d). Omit the
// example's ContentFilterUUID because the schema excludes it on macOS.
// Synthetic declaration status cannot show whether either provider runs.
func TestMDMReleaseNetworkDeliveryMountedLifecycle(t *testing.T) {
	t.Parallel()
	const (
		dnsType           = "com.apple.configuration.network.dns-proxy"
		filterType        = "com.apple.configuration.webcontent-filter.plugin"
		dnsID             = "com.example.release-network.dns-proxy"
		filterID          = "com.example.release-network.socket-filter"
		activationID      = "com.example.release-network.activation"
		activationPayload = `{"StandardConfigurations":["` + dnsID + `","` + filterID + `"]}`
		advertisement     = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + dnsType + `","` + filterType + `"]}}}}},"Errors":[]}`
	)
	policies := []struct{ identifier, kind, payload string }{
		{dnsID, dnsType, `{"VisibleName":"Example DNS Proxy","AppBundleIdentifier":"com.example.dns","ProviderComposedIdentifier":"com.example.dns.provider {identifier \"com.example.dns.provider\" and anchor apple generic}"}`},
		{filterID, filterType, `{"VisibleName":"Example Socket Filter","PluginBundleID":"com.example.filter","Filter":{"Sockets":{"Enabled":true,"ProviderComposedIdentifier":"com.example.filter.provider {identifier \"com.example.filter.provider\" and anchor apple generic}"}}}`},
	}
	f := newManagementFixture(t)
	if err := mdmdb.New(f.harness.ApplicationPool()).RecordMDMDeviceInformationTarget(t.Context(), mdmdb.RecordMDMDeviceInformationTargetParams{
		DeviceChannelID: f.channel.DeviceChannelID,
		Platform:        pgtype.Text{String: "macos", Valid: true},
		ModelFamily:     pgtype.Text{String: "Mac", Valid: true},
		OperatingSystem: pgtype.Text{String: "macOS", Valid: true},
		OsVersion:       pgtype.Text{String: "27.3", Valid: true},
		ModelIdentifier: pgtype.Text{String: "Mac14,2", Valid: true},
		UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	device := newSignedDDMFixtureDevice(t, f)
	report := func(body []byte) {
		t.Helper()
		out := device.send(t, device.channel, "status", body)
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	report([]byte(advertisement))
	manifest := func() declarative.Manifest {
		t.Helper()
		out := device.checkIn(t, "declaration-items")
		var listed declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &listed) != nil || listed.DeclarationsToken == "" {
			t.Fatalf("signed declaration-items = HTTP %d, want a versioned manifest", out.Code)
		}
		return listed
	}
	fetch := func(items []declarative.Item, class, name, kind, payload string) string {
		t.Helper()
		out := device.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		var got, want map[string]any
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Type != kind || served.Identifier != name || served.ServerToken == "" ||
			json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(got, want) ||
			!slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) {
			t.Fatalf("signed fetch of %s = HTTP %d, want the listed revision and exact payload", name, out.Code)
		}
		return served.ServerToken
	}

	ids := make([]string, len(policies))
	for i, policy := range policies {
		ids[i] = f.mustSave("", "configuration", policy.kind, policy.identifier, policy.payload, "save-"+policy.identifier)
	}
	f.mustSave("", "activation", activationType, activationID, activationPayload, "activate-release-network")
	first := manifest()
	activationToken := fetch(first.Declarations.Activations, "activation", activationID, activationType, activationPayload)
	firstTokens := make([]string, len(policies))
	for i, policy := range policies {
		firstTokens[i] = fetch(first.Declarations.Configurations, "configuration", policy.identifier, policy.kind, policy.payload)
	}

	// Edit the provider bundle ID and its copy inside the designated requirement.
	for i := range policies {
		policy := &policies[i]
		policy.payload = strings.ReplaceAll(policy.payload, ".provider", ".provider-v2")
		if id := f.mustSave(ids[i], "configuration", policy.kind, policy.identifier, policy.payload, "revise-"+policy.identifier); id != ids[i] {
			t.Fatalf("editing %s created a different declaration", policy.identifier)
		}
	}
	after := manifest()
	if after.DeclarationsToken == first.DeclarationsToken ||
		fetch(after.Declarations.Activations, "activation", activationID, activationType, activationPayload) != activationToken {
		t.Fatal("network edits did not change the manifest token while retaining the unchanged activation")
	}
	reported := make([]map[string]any, len(policies))
	for i, policy := range policies {
		token := fetch(after.Declarations.Configurations, "configuration", policy.identifier, policy.kind, policy.payload)
		if token == firstTokens[i] {
			t.Fatalf("editing %s did not change its configuration token", policy.identifier)
		}
		reported[i] = map[string]any{"identifier": policy.identifier, "server-token": token, "active": true, "valid": "valid"}
	}
	requireAssignments := func(observed bool) {
		t.Helper()
		items := f.read()
		for i, policy := range policies {
			item := items[policy.identifier]
			if item.ID != ids[i] || item.RevisionID == nil || len(item.Assignments) != 1 {
				t.Fatalf("Owner read did not identify the current revision and assignment of %s", policy.identifier)
			}
			row := item.Assignments[0]
			if row.EnrolmentID != f.identity.enrolment.String() || row.Channel != "device" ||
				row.SentRevisionID == nil || *row.SentRevisionID != *item.RevisionID || row.SentAt == nil {
				t.Fatalf("Owner read did not show the current revision of %s sent on the assigned device channel: %+v", policy.identifier, row)
			}
			got := row.Reported
			if !observed {
				if got != nil {
					t.Fatalf("fetching %s was mistaken for a device report: %+v", policy.identifier, got)
				}
				continue
			}
			if got == nil || got.State != "matched" || got.RevisionID == nil || *got.RevisionID != *item.RevisionID ||
				got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
				t.Fatalf("Owner read did not match signed status to the revised %s: %+v", policy.identifier, got)
			}
		}
	}
	requireAssignments(false)
	entries, err := json.Marshal(reported)
	if err != nil {
		t.Fatal(err)
	}
	// This reports declaration processing only, not DNS or filtering behaviour.
	report([]byte(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":` + string(entries) + `,"assets":[],"management":[]}}},"Errors":[]}`))
	requireAssignments(true)
}
