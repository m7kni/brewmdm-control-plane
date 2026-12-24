package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Apple's 27.3 release (4247d8083), configurations/safari.extensions.settings
// examples 2 and 4: require one extension, then restrict its domain access.
// The status comes from a synthetic signer and does not show that Safari
// applied the policy or that an extension or its host app was installed.
func TestMDMReleaseSafariExtensionsMountedUserChannelDelivery(t *testing.T) {
	t.Parallel()
	const (
		kind              = "com.apple.configuration.safari.extensions.settings"
		identifier        = "com.example.release-safari-extensions"
		activation        = identifier + ".activation"
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		original          = `{"ManagedExtensions":{"*":{"State":"AlwaysOff"},"com.example.WebExtension (ABCDE12345)":{"State":"AlwaysOn"}}}`
		revised           = `{"ManagedExtensions":{"com.example.WebExtension (ABCDE12345)":{"DeniedDomains":["*example.org"]}}}`
		advertise         = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `"]}}}}},"Errors":[]}`
	)
	device := newManagementFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := device.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET os_version='27.3' WHERE device_channel_id=$1`, device.channel.DeviceChannelID)
	user := newManagementUserChannel(t, device, "safari-extensions-fixture-user", exec)
	signer := newSignedDDMFixtureDevice(t, user)
	status := func(channel mdm.EnrolmentChannel, report string) {
		t.Helper()
		if out := signer.send(t, channel, "status", []byte(report)); out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed %s status = HTTP %d with %d bytes, want empty 200", channel.Type, out.Code, out.Body.Len())
		}
	}
	manifest := func(channel mdm.EnrolmentChannel) declarative.Manifest {
		t.Helper()
		out := signer.send(t, channel, "declaration-items", nil)
		var got declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &got) != nil || got.DeclarationsToken == "" {
			t.Fatalf("signed %s declaration-items = HTTP %d, want a versioned manifest", channel.Type, out.Code)
		}
		return got
	}
	requirePayload := func(got json.RawMessage, want string) {
		t.Helper()
		var gotValue, wantValue map[string]any
		if json.Unmarshal(got, &gotValue) != nil || json.Unmarshal([]byte(want), &wantValue) != nil || !reflect.DeepEqual(gotValue, wantValue) {
			t.Fatalf("payload = %s, want %s", got, want)
		}
	}
	fetch := func(items []declarative.Item, class, name, typ, payload string) string {
		t.Helper()
		out := signer.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" || json.Unmarshal(out.Body.Bytes(), &served) != nil ||
			served.Identifier != name || served.Type != typ || served.ServerToken == "" {
			t.Fatalf("signed user fetch of %s = HTTP %d, want its versioned declaration", name, out.Code)
		}
		if !slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) {
			t.Fatalf("fetched %s revision was not listed in the user manifest", name)
		}
		requirePayload(served.Payload, payload)
		return served.ServerToken
	}

	// Advertise the same types on both channels so the system refusal cannot
	// be explained by the client omitting the extension capability.
	status(device.channel, advertise)
	status(user.channel, advertise)
	systemBefore, userBefore := manifest(device.channel), manifest(user.channel)
	if code, _ := device.save("", "configuration", kind, identifier, original, "safari-extensions-system"); code != http.StatusBadRequest {
		t.Fatalf("Safari Extensions save to the Mac system channel = HTTP %d, want 400", code)
	}
	if _, found := device.read()[identifier]; found {
		t.Fatal("refused system-channel save persisted a declaration")
	}
	id := user.mustSave("", "configuration", kind, identifier, original, "safari-extensions-save")
	user.mustSave("", "activation", activationType, activation, activationPayload, "safari-extensions-activate")
	open := func(payload string) string {
		t.Helper()
		request := mountedSyncRequest(user.identity)
		request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/declarations/"+id+"/document"
		request.Body, request.ContentLength = http.NoBody, 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		out := httptest.NewRecorder()
		user.router.ServeHTTP(out, request)
		var doc declarative.ProductivityDocument
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &doc) != nil ||
			doc.DeclarationID != id || doc.Identifier != identifier || doc.Type != kind || doc.RevisionID == "" {
			t.Fatalf("Owner editor document = HTTP %d, want the saved Safari Extensions revision", out.Code)
		}
		requirePayload(doc.Payload, payload)
		return doc.RevisionID
	}
	firstRevision := open(original)
	first := manifest(user.channel)
	firstToken := fetch(first.Declarations.Configurations, "configuration", identifier, kind, original)
	activationToken := fetch(first.Declarations.Activations, "activation", activation, activationType, activationPayload)
	if first.DeclarationsToken == userBefore.DeclarationsToken {
		t.Fatal("assigning Safari Extensions did not change the user manifest token")
	}

	if saved := user.mustSave(id, "configuration", kind, identifier, revised, "safari-extensions-revise"); saved != id {
		t.Fatal("editing Safari Extensions created a different declaration")
	}
	nextRevision := open(revised)
	next := manifest(user.channel)
	nextToken := fetch(next.Declarations.Configurations, "configuration", identifier, kind, revised)
	if nextRevision == firstRevision || nextToken == firstToken || next.DeclarationsToken == first.DeclarationsToken ||
		fetch(next.Declarations.Activations, "activation", activation, activationType, activationPayload) != activationToken {
		t.Fatal("editing Safari Extensions did not revise the configuration and manifest while keeping the activation")
	}
	if !reflect.DeepEqual(manifest(device.channel), systemBefore) {
		t.Fatal("the Mac user assignment or edit changed the system manifest")
	}
	if out := signer.send(t, device.channel, "declaration/configuration/"+identifier, nil); out.Code != http.StatusNotFound || out.Body.Len() != 0 {
		t.Fatalf("signed system fetch of Safari Extensions = HTTP %d with %d bytes, want empty 404", out.Code, out.Body.Len())
	}

	assignment := func() httpapi.MDMDeclarationReadAssignment {
		t.Helper()
		item := device.read()[identifier]
		if item.ID != id || item.RevisionID == nil || *item.RevisionID != nextRevision || len(item.Assignments) != 1 ||
			item.Assignments[0].Channel != "user" || item.Assignments[0].EnrolmentID != user.identity.enrolment.String() {
			t.Fatalf("Owner read did not identify the current revision and its sole user assignment: %+v", item)
		}
		return item.Assignments[0]
	}
	if row := assignment(); row.SentRevisionID == nil || *row.SentRevisionID != nextRevision || row.SentAt == nil || row.Reported != nil {
		t.Fatalf("Owner read did not distinguish serving the revised policy from a device report: %+v", row)
	}
	report := func(token string) {
		t.Helper()
		status(user.channel, `{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[{"identifier":"`+identifier+`","server-token":"`+token+`","active":true,"valid":"valid"}],"assets":[],"management":[]}}},"Errors":[]}`)
	}
	report(firstToken)
	if got := assignment().Reported; got == nil || got.State != "stale-token" || got.RevisionID == nil || *got.RevisionID != firstRevision {
		t.Fatalf("Owner read did not show the old policy report as stale: %+v", got)
	}
	report(nextToken)
	if got := assignment().Reported; got == nil || got.State != "matched" || got.RevisionID == nil || *got.RevisionID != nextRevision ||
		got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
		t.Fatalf("Owner read did not show a matching active, valid report for the revised policy: %+v", got)
	}
}
