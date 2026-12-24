package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Apple's release example mixes a Mac-only field with a field that is not
// supported on Mac. Edit each variant in place and read the signed result for
// the new configuration revision. These reports are not device observations.
func TestMDMReleaseUpdateSettingsEditDeliveryAndStatus(t *testing.T) {
	t.Parallel()
	const (
		kind              = "com.apple.configuration.softwareupdate.settings"
		identifier        = "com.example.release-update-settings"
		activation        = identifier + ".activation"
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		advertisement     = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `"]}}}}},"Errors":[]}`
	)
	for _, target := range []struct {
		os, platform, family, model, field string
	}{
		{"macOS", "macos", "Mac", "Mac14,2", `"AllowStandardUserOSUpdates":false`},
		{"iOS", "ios", "iPhone", "iPhone16,2", `"RecommendedCadence":"All"`},
	} {
		t.Run(target.os, func(t *testing.T) {
			f := newManagementFixture(t)
			if err := mdmdb.New(f.harness.ApplicationPool()).RecordMDMDeviceInformationTarget(t.Context(), mdmdb.RecordMDMDeviceInformationTargetParams{
				DeviceChannelID: f.channel.DeviceChannelID,
				Platform:        pgtype.Text{String: target.platform, Valid: true},
				ModelFamily:     pgtype.Text{String: target.family, Valid: true},
				OperatingSystem: pgtype.Text{String: target.os, Valid: true},
				OsVersion:       pgtype.Text{String: "27.3", Valid: true},
				ModelIdentifier: pgtype.Text{String: target.model, Valid: true},
				UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
			}); err != nil {
				t.Fatal(err)
			}
			device := newSignedDDMFixtureDevice(t, f)
			status := func(report string) {
				t.Helper()
				if out := device.send(t, device.channel, "status", []byte(report)); out.Code != http.StatusOK || out.Body.Len() != 0 {
					t.Fatalf("signed status = HTTP %d with %d response bytes, want empty 200", out.Code, out.Body.Len())
				}
			}
			status(advertisement)
			original := `{"Notifications":false,` + target.field + `}`
			id := f.mustSave("", "configuration", kind, identifier, original, "release-update-settings-save")
			f.mustSave("", "activation", activationType, activation, activationPayload, "release-update-settings-activate")
			openDocument := func(want string) string {
				t.Helper()
				out := releaseUpdateSettingsDocument(f, id)
				if out.Code != http.StatusOK {
					t.Fatalf("Software Update Settings editor document = HTTP %d, want 200", out.Code)
				}
				var doc declarative.ProductivityDocument
				if json.Unmarshal(out.Body.Bytes(), &doc) != nil || doc.DeclarationID != id || doc.RevisionID == "" ||
					doc.Type != kind || doc.Identifier != identifier || !equalReleaseUpdateSettingsPayload(doc.Payload, want) {
					t.Fatal("editor document did not return the selected declaration, revision and platform fields")
				}
				return doc.RevisionID
			}
			beforeRevision := openDocument(original)
			manifest := func() declarative.Manifest {
				t.Helper()
				out := device.checkIn(t, "declaration-items")
				var manifest declarative.Manifest
				if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &manifest) != nil || manifest.DeclarationsToken == "" {
					t.Fatalf("signed declaration-items = HTTP %d, want versioned manifest", out.Code)
				}
				return manifest
			}
			fetch := func(items []declarative.Item, class, name, typ, payload string) string {
				t.Helper()
				out := device.checkIn(t, "declaration/"+class+"/"+name)
				var served servedDeclaration
				if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Identifier != name ||
					served.Type != typ || !equalReleaseUpdateSettingsPayload(served.Payload, payload) || served.ServerToken == "" ||
					!slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) {
					t.Fatalf("signed fetch of %s = HTTP %d, want the listed declaration and matching payload", name, out.Code)
				}
				return served.ServerToken
			}
			first := manifest()
			firstToken := fetch(first.Declarations.Configurations, "configuration", identifier, kind, original)
			activationToken := fetch(first.Declarations.Activations, "activation", activation, activationType, activationPayload)

			mixed := `{"Notifications":false,"AllowStandardUserOSUpdates":false,"RecommendedCadence":"All"}`
			if code, _ := f.save(id, "configuration", kind, identifier, mixed, "release-update-settings-mixed"); code != http.StatusBadRequest {
				t.Fatalf("mixed-platform edit = HTTP %d, want 400", code)
			}
			if openDocument(original) != beforeRevision || manifest().DeclarationsToken != first.DeclarationsToken {
				t.Fatal("refused edit changed the saved revision or the device manifest")
			}

			revised := strings.Replace(original, `"Notifications":false`, `"Notifications":true`, 1)
			if got := f.mustSave(id, "configuration", kind, identifier, revised, "release-update-settings-revise"); got != id {
				t.Fatal("editing the settings created a different declaration")
			}
			after := manifest()
			token := fetch(after.Declarations.Configurations, "configuration", identifier, kind, revised)
			revision := openDocument(revised)
			if token == firstToken || after.DeclarationsToken == first.DeclarationsToken || revision == beforeRevision ||
				fetch(after.Declarations.Activations, "activation", activation, activationType, activationPayload) != activationToken {
				t.Fatal("revision did not update the settings item and manifest without changing its activation")
			}
			item := f.read()[identifier]
			if len(item.Assignments) != 1 || item.Assignments[0].EnrolmentID != f.identity.enrolment.String() ||
				item.Assignments[0].SentRevisionID == nil || *item.Assignments[0].SentRevisionID != revision || item.Assignments[0].Reported != nil {
				t.Fatalf("Owner read did not distinguish serving the new revision from reporting it: %+v", item.Assignments)
			}
			status(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[{"identifier":"` + identifier + `","server-token":"` + token + `","active":true,"valid":"valid"}],"assets":[],"management":[]}}},"Errors":[]}`)
			item = f.read()[identifier]
			if len(item.Assignments) != 1 {
				t.Fatal("Owner read omitted the assigned device after status")
			}
			got := item.Assignments[0].Reported
			if got == nil || got.State != "matched" || got.RevisionID == nil || *got.RevisionID != revision ||
				got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
				t.Fatalf("Owner read misattributed the report of the revised settings: %+v", got)
			}
		})
	}
	t.Run("private beta material stays out of the editor", func(t *testing.T) {
		f := newManagementFixture(t)
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := f.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
				t.Fatal(err)
			}
		}
		// Seed older rows which the ordinary save route will not accept. Neither
		// representation belongs to the ordinary document editor.
		for _, variant := range []struct{ name, payload string }{
			{"private-reference", `{"PrivateBetaMaterialToken":"` + uuid.NewString() + `"}`},
			{"inline-programme", `{"Beta":{"RequireProgram":{"Description":"Synthetic programme"}}}`},
		} {
			id, revision := uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration',$2,$3)`, id, kind, identifier+"."+variant.name)
			exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3)`, revision, id, variant.payload)
			exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, id, revision)
			out := releaseUpdateSettingsDocument(f, id.String())
			if out.Code != http.StatusNotFound || out.Header().Get("Content-Type") != "application/json" || out.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("editor document for %s = HTTP %d, want an uncached JSON 404", variant.name, out.Code)
			}
			// The mounted response writer adds the standard failure metadata.
			// Check the complete envelope so no document fields can be returned.
			requestID := out.Header().Get("X-Request-ID")
			want := map[string]any{
				"error":     "not_found",
				"cause":     "The requested resource was not found.",
				"retryable": false,
				"requestId": requestID,
			}
			if _, err := uuid.Parse(requestID); err != nil || strings.Contains(variant.payload, requestID) {
				t.Fatalf("editor refusal for %s did not carry an independent request ID", variant.name)
			}
			envelope, err := json.Marshal(want)
			if err != nil || strings.TrimSpace(out.Body.String()) != string(envelope) {
				t.Fatalf("editor document for %s did not return only the standard not-found envelope", variant.name)
			}
		}
	})
}

func releaseUpdateSettingsDocument(f *managementFixture, id string) *httptest.ResponseRecorder {
	f.t.Helper()
	request := mountedSyncRequest(f.identity)
	request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/declarations/"+id+"/document"
	request.Body, request.ContentLength = http.NoBody, 0
	request.Header.Del("Content-Type")
	request.Header.Del("Idempotency-Key")
	out := httptest.NewRecorder()
	f.router.ServeHTTP(out, request)
	return out
}

func equalReleaseUpdateSettingsPayload(raw json.RawMessage, want string) bool {
	var got, expected map[string]any
	return json.Unmarshal(raw, &got) == nil && json.Unmarshal([]byte(want), &expected) == nil && reflect.DeepEqual(got, expected)
}
