package mdmreadsuite

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The payloads adapt example1.json for each declaration at Apple's 27.3 pin
// (4247d8083a5d). The Intelligence example includes fields unavailable on Mac;
// use Mac-supported keys, including AllowVisualIntelligence (macOS 27.0+).
// These are synthetic declaration reports, not evidence of on-device behaviour.
func TestMDMReleaseIntelligenceAndMigrationMountedLifecycle(t *testing.T) {
	t.Parallel()
	policies := []struct {
		name, initial, revised string
	}{
		{"intelligence.settings",
			`{"AllowWritingTools":false,"AllowVisualIntelligence":false,"Apps":{"Mail":{"AllowSmartReplies":false}}}`,
			`{"AllowWritingTools":true,"AllowVisualIntelligence":false,"Apps":{"Mail":{"AllowSmartReplies":false}}}`},
		{"external-intelligence.settings",
			`{"Enabled":false,"AllowSignIn":false,"AllowedWorkspaceIDs":["EXAMPLEA"]}`,
			`{"Enabled":true,"AllowSignIn":true,"AllowedWorkspaceIDs":["EXAMPLEA"]}`},
		{"migration-assistant.settings",
			`{"ShouldDoManagedMigration":true,"ExcludedAccounts":["example-account"],"ExcludedPaths":["Documents/Personal Items/"],"RequiredPaths":["Documents/Work Items/"],"ShouldMigrateSecurityPrivacySettings":false}`,
			`{"ShouldDoManagedMigration":true,"ExcludedAccounts":["example-account"],"ExcludedPaths":["Documents/Personal Items/"],"RequiredPaths":["Documents/Team Items/"],"ShouldMigrateSecurityPrivacySettings":false}`},
	}
	encode := func(value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	var kinds, identifiers []string
	for _, policy := range policies {
		kinds = append(kinds, "com.apple.configuration."+policy.name)
		identifiers = append(identifiers, "com.example.release."+policy.name)
	}
	advertise := `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":` + encode(kinds) + `}}}}},"Errors":[]}`
	setTarget := func(f *managementFixture, version string) {
		t.Helper()
		// The management fixture seeds a supervised device enrolment. Use the
		// normal DeviceInformation writer to vary only the release eligibility.
		if err := mdmdb.New(f.harness.ApplicationPool()).RecordMDMDeviceInformationTarget(t.Context(), mdmdb.RecordMDMDeviceInformationTargetParams{
			DeviceChannelID: f.channel.DeviceChannelID,
			Platform:        pgtype.Text{String: "macos", Valid: true},
			ModelFamily:     pgtype.Text{String: "Mac", Valid: true},
			OperatingSystem: pgtype.Text{String: "macOS", Valid: true},
			OsVersion:       pgtype.Text{String: version, Valid: true},
			ModelIdentifier: pgtype.Text{String: "Mac14,2", Valid: true},
			UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
		}); err != nil {
			t.Fatal(err)
		}
		f.status(advertise)
	}

	older := newManagementFixture(t)
	requireRefusal := func(version string, indices ...int) {
		t.Helper()
		setTarget(older, version)
		before, library := releasePolicyManifest(t, older), older.read()
		for _, i := range indices {
			if code, id := older.save("", "configuration", kinds[i], identifiers[i], policies[i].initial, "refuse-"+version+"-"+policies[i].name); code != http.StatusBadRequest || id != "" {
				t.Fatalf("save %s on macOS %s = HTTP %d with declaration ID %q, want empty ID and 400", kinds[i], version, code, id)
			}
			response, err := older.engine.Serve(t.Context(), declarative.Request{
				SignerCertificateDER: older.signer, EnrolmentID: older.identity.enrolment,
				Channel: older.channel, Endpoint: "declaration/configuration/" + identifiers[i],
			})
			if !errors.Is(err, declarative.ErrDeclarationNotFound) || len(response.Body) != 0 {
				t.Fatalf("refused %s on macOS %s fetched %d bytes and error %v, want declaration absent", kinds[i], version, len(response.Body), err)
			}
		}
		if !reflect.DeepEqual(older.read(), library) || !reflect.DeepEqual(releasePolicyManifest(t, older), before) {
			t.Fatalf("refusal on macOS %s changed the Owner library or device manifest", version)
		}
	}
	// Identical capability advertising cannot bypass the declaration floor or
	// the higher field floor on a target that supports the declaration type.
	requireRefusal("26.3", 0, 1, 2)
	requireRefusal("26.4", 0)

	f := newManagementFixture(t)
	setTarget(f, "27.3")
	// Dispatch is recorded only after the signed check-in writes the full response.
	signer := newSignedDDMFixtureDevice(t, f)
	requireItem := func(items []declarative.Item, class, identifier, kind, payload string) string {
		t.Helper()
		index := slices.IndexFunc(items, func(item declarative.Item) bool { return item.Identifier == identifier })
		if index < 0 || items[index].ServerToken == "" {
			t.Fatalf("manifest omits the versioned item %s", identifier)
		}
		out := signer.checkIn(t, "declaration/"+class+"/"+identifier)
		var served servedDeclaration
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(out.Body.Bytes(), &served) != nil {
			t.Fatalf("signed fetch of %s did not return a JSON declaration (HTTP %d)", identifier, out.Code)
		}
		gotDecoder := json.NewDecoder(bytes.NewReader(served.Payload))
		wantDecoder := json.NewDecoder(strings.NewReader(payload))
		gotDecoder.UseNumber()
		wantDecoder.UseNumber()
		var got, want any
		if gotDecoder.Decode(&got) != nil || wantDecoder.Decode(&want) != nil ||
			served.Type != kind || served.Identifier != identifier || !reflect.DeepEqual(got, want) {
			t.Fatalf("signed fetch of %s did not return the expected declaration type, identifier and payload", identifier)
		}
		if served.ServerToken != items[index].ServerToken {
			t.Fatalf("fetch %s token = %q, want %q from manifest", identifier, served.ServerToken, items[index].ServerToken)
		}
		return served.ServerToken
	}
	before := releasePolicyManifest(t, f)
	ids := make([]string, len(policies))
	for i, policy := range policies {
		ids[i] = f.mustSave("", "configuration", kinds[i], identifiers[i], policy.initial, "save-"+policy.name)
	}
	const activationID = "com.example.release.intelligence-and-migration.activation"
	activation := encode(map[string][]string{"StandardConfigurations": identifiers})
	f.mustSave("", "activation", activationType, activationID, activation, "activate-intelligence-and-migration")
	first := releasePolicyManifest(t, f)
	if first.DeclarationsToken == before.DeclarationsToken {
		t.Fatal("assigning configurations and their activation did not change the manifest token")
	}
	activationToken := requireItem(first.Declarations.Activations, "activation", activationID, activationType, activation)

	assignment := func(item httpapi.MDMDeclarationRead, i int) httpapi.MDMDeclarationReadAssignment {
		t.Helper()
		if item.ID != ids[i] || item.RevisionID == nil || *item.RevisionID == "" || len(item.Assignments) != 1 {
			t.Fatalf("Owner read did not identify the revision and assignment for %s: %+v", identifiers[i], item)
		}
		row := item.Assignments[0]
		if row.EnrolmentID != f.identity.enrolment.String() || row.Channel != "device" || row.Ownership != "direct" ||
			row.SentRevisionID == nil || *row.SentRevisionID != *item.RevisionID || row.SentAt == nil {
			t.Fatalf("Owner read did not show the exact revision served to the assigned device for %s: %+v", identifiers[i], row)
		}
		return row
	}
	type revision struct{ id, token string }
	fetch := func(manifest declarative.Manifest, revised bool) []revision {
		t.Helper()
		revisions := make([]revision, len(policies))
		for i, policy := range policies {
			payload := policy.initial
			if revised {
				payload = policy.revised
			}
			revisions[i].token = requireItem(manifest.Declarations.Configurations, "configuration", identifiers[i], kinds[i], payload)
		}
		items := f.read()
		for i, identifier := range identifiers {
			item := items[identifier]
			if row := assignment(item, i); row.Reported != nil {
				t.Fatalf("serving %s was mistaken for a device report: %+v", identifier, row.Reported)
			}
			revisions[i].id = *item.RevisionID
		}
		return revisions
	}
	initial := fetch(first, false)
	for i, policy := range policies {
		if id := f.mustSave(ids[i], "configuration", kinds[i], identifiers[i], policy.revised, "revise-"+policy.name); id != ids[i] {
			t.Fatalf("editing %s created another declaration", identifiers[i])
		}
	}
	updated := releasePolicyManifest(t, f)
	if updated.DeclarationsToken == first.DeclarationsToken ||
		requireItem(updated.Declarations.Activations, "activation", activationID, activationType, activation) != activationToken {
		t.Fatal("revision did not change the manifest token while retaining the unchanged activation token")
	}
	current := fetch(updated, true)
	for i, identifier := range identifiers {
		if current[i].token == initial[i].token || current[i].id == initial[i].id {
			t.Fatalf("editing %s did not change both its revision ID and configuration token", identifier)
		}
	}

	report := func(revisions []revision, state string) {
		t.Helper()
		entries := make([]map[string]any, len(policies))
		for i, identifier := range identifiers {
			entries[i] = map[string]any{"identifier": identifier, "server-token": revisions[i].token, "active": true, "valid": "valid"}
		}
		f.status(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":` + encode(entries) + `,"assets":[],"management":[]}}},"Errors":[]}`)
		items := f.read()
		for i, identifier := range identifiers {
			item := items[identifier]
			got := assignment(item, i).Reported
			if *item.RevisionID != current[i].id || got == nil || got.State != state || got.RevisionID == nil || *got.RevisionID != revisions[i].id ||
				got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
				t.Fatalf("Owner read for %s did not attribute the %s report to served revision %s: %+v", identifier, state, revisions[i].id, got)
			}
		}
	}
	// A late report about a fetched revision must not qualify its successor.
	report(initial, "stale-token")
	report(current, "matched")
}
