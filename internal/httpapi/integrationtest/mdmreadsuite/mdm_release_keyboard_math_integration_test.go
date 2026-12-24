package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Adapt keyboard.settings and math.settings example1.json at Apple's 27.3 pin
// (4247d8083a5d). This is a synthetic iPhone: the reports describe declaration
// state, not whether dictation or scientific mode actually changed on a device.
func TestMDMReleaseKeyboardAndMathMountedDelivery(t *testing.T) {
	t.Parallel()
	const (
		keyboardType = "com.apple.configuration.keyboard.settings"
		mathType     = "com.apple.configuration.math.settings"
		keyboardID   = "com.example.release.keyboard"
		mathID       = "com.example.release.math"
		activationID = "com.example.release.keyboard-and-math.activation"
		activation   = `{"StandardConfigurations":["` + keyboardID + `","` + mathID + `"]}`
		advertise    = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + keyboardType + `","` + mathType + `"]}}}}},"Errors":[]}`
		// Apple's maths example also disables programmer mode, which is Mac-only.
		macMath = `{"Calculator":{"ScientificMode":{"Enabled":false},"ProgrammerMode":{"Enabled":false}}}`
	)
	type revision struct{ id, token string }
	type policy struct {
		kind, name, initial, revised string
		id                           string
		first, next                  revision
	}
	keyboard := policy{kind: keyboardType, name: keyboardID,
		initial: `{"AllowDictation":false,"AllowSlideToType":false}`,
		revised: `{"AllowDictation":true,"AllowSlideToType":false}`}
	maths := policy{kind: mathType, name: mathID,
		initial: `{"Calculator":{"ScientificMode":{"Enabled":false}}}`,
		revised: `{"Calculator":{"ScientificMode":{"Enabled":true}}}`}
	policies := []*policy{&keyboard, &maths}

	f := newManagementFixture(t) // The device enrolment is supervised.
	if err := mdmdb.New(f.harness.ApplicationPool()).RecordMDMDeviceInformationTarget(t.Context(), mdmdb.RecordMDMDeviceInformationTargetParams{
		DeviceChannelID: f.channel.DeviceChannelID,
		Platform:        pgtype.Text{String: "ios", Valid: true},
		ModelFamily:     pgtype.Text{String: "iPhone", Valid: true},
		OperatingSystem: pgtype.Text{String: "iOS", Valid: true},
		OsVersion:       pgtype.Text{String: "27.3", Valid: true},
		ModelIdentifier: pgtype.Text{String: "iPhone16,2", Valid: true},
		UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	phone := newSignedDDMFixtureDevice(t, f)
	status := func(body string) {
		t.Helper()
		if out := phone.send(t, phone.channel, "status", []byte(body)); out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	checkIn := func(endpoint string, dst any) {
		t.Helper()
		out := phone.checkIn(t, endpoint)
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" || json.Unmarshal(out.Body.Bytes(), dst) != nil {
			t.Fatalf("signed %s = HTTP %d, want a JSON response", endpoint, out.Code)
		}
	}
	manifest := func() declarative.Manifest {
		t.Helper()
		var got declarative.Manifest
		checkIn("declaration-items", &got)
		if got.DeclarationsToken == "" {
			t.Fatal("signed manifest did not include a declarations token")
		}
		return got
	}
	fetch := func(items []declarative.Item, class, name, kind, payload string) string {
		t.Helper()
		var got servedDeclaration
		checkIn("declaration/"+class+"/"+name, &got)
		var actual, want map[string]any
		if got.Identifier != name || got.Type != kind || got.ServerToken == "" ||
			!slices.Contains(items, declarative.Item{Identifier: name, ServerToken: got.ServerToken}) ||
			json.Unmarshal(got.Payload, &actual) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(actual, want) {
			t.Fatalf("signed fetch of %s did not match the manifest item and authored payload: %s", name, got.Payload)
		}
		return got.ServerToken
	}
	readDispatch := func(name, id string) string {
		t.Helper()
		item := f.read()[name]
		if item.ID != id || item.RevisionID == nil || *item.RevisionID == "" || len(item.Assignments) != 1 {
			t.Fatalf("Owner read did not identify the saved revision and assignment for %s: %+v", name, item)
		}
		row := item.Assignments[0]
		if row.EnrolmentID != f.identity.enrolment.String() || row.Channel != "device" ||
			row.SentRevisionID == nil || *row.SentRevisionID != *item.RevisionID || row.SentAt == nil || row.Reported != nil {
			t.Fatalf("Owner read did not show dispatch without a device report for %s: %+v", name, row)
		}
		return *item.RevisionID
	}

	status(advertise)
	before := manifest()
	for _, p := range policies {
		p.id = f.mustSave("", "configuration", p.kind, p.name, p.initial, "save-"+p.name)
	}
	f.mustSave("", "activation", activationType, activationID, activation, "activate-keyboard-and-math")
	first := manifest()
	if first.DeclarationsToken == before.DeclarationsToken {
		t.Fatal("assigning the settings and activation did not change the manifest token")
	}
	activationToken := fetch(first.Declarations.Activations, "activation", activationID, activationType, activation)
	for _, p := range policies {
		p.first.token = fetch(first.Declarations.Configurations, "configuration", p.name, p.kind, p.initial)
		p.first.id = readDispatch(p.name, p.id)
	}

	// Adding the Mac-only mode must not replace the working iPhone policy.
	if code, id := f.save(maths.id, "configuration", mathType, mathID, macMath, "refuse-programmer-mode"); code != http.StatusBadRequest || id != "" {
		t.Fatalf("adding programmer mode on iOS = HTTP %d with declaration ID %q, want 400 and no ID", code, id)
	}
	if !reflect.DeepEqual(manifest(), first) || readDispatch(mathID, maths.id) != maths.first.id {
		t.Fatal("refused maths edit changed the device manifest or saved revision")
	}
	for _, p := range policies {
		if got := f.mustSave(p.id, "configuration", p.kind, p.name, p.revised, "revise-"+p.name); got != p.id {
			t.Fatalf("editing %s created a different declaration", p.name)
		}
	}
	next := manifest()
	if next.DeclarationsToken == first.DeclarationsToken ||
		fetch(next.Declarations.Activations, "activation", activationID, activationType, activation) != activationToken {
		t.Fatal("revising the settings did not change the manifest token while retaining the activation")
	}
	for _, p := range policies {
		p.next.token = fetch(next.Declarations.Configurations, "configuration", p.name, p.kind, p.revised)
		p.next.id = readDispatch(p.name, p.id)
		if p.next.token == p.first.token || p.next.id == p.first.id {
			t.Fatalf("editing %s did not change both its configuration token and revision ID", p.name)
		}
	}

	report := func(keyboard, maths revision, keyboardState, mathsState string) {
		t.Helper()
		observed := []revision{keyboard, maths}
		states := []string{keyboardState, mathsState}
		entries := make([]map[string]any, len(policies))
		for i, p := range policies {
			entries[i] = map[string]any{"identifier": p.name, "server-token": observed[i].token, "active": true, "valid": "valid"}
		}
		configurations, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		status(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":` + string(configurations) + `,"assets":[],"management":[]}}},"Errors":[]}`)
		items := f.read()
		for i, p := range policies {
			item := items[p.name]
			if item.RevisionID == nil || *item.RevisionID != p.next.id || len(item.Assignments) != 1 {
				t.Fatalf("report changed the current revision or assignment for %s: %+v", p.name, item)
			}
			got := item.Assignments[0].Reported
			if got == nil || got.State != states[i] || got.RevisionID == nil || *got.RevisionID != observed[i].id ||
				got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
				t.Fatalf("Owner read for %s did not attribute the %s report to revision %s: %+v", p.name, states[i], observed[i].id, got)
			}
		}
	}
	// A single report can contain revisions from different syncs. An active,
	// valid declaration at an old token must not qualify the new revision.
	report(keyboard.first, maths.first, "stale-token", "stale-token")
	report(keyboard.first, maths.next, "stale-token", "matched")
	report(keyboard.next, maths.next, "matched", "matched")
}
