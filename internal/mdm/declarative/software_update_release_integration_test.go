package declarative

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// The 27.2 Apple softwareupdate.settings example combines a Mac-only key and
// a cadence key supported on iOS but not macOS. Use two release targets and
// prove the split at Save and at the device's manifest and item endpoints.
func TestReleaseSoftwareUpdateSettingsDeliverPlatformSpecificVariants(t *testing.T) {
	t.Parallel()
	const mixed = `{"Notifications":false,"AllowStandardUserOSUpdates":false,"RecommendedCadence":"All"}`
	fixture := newOperatorFixture(t, true)
	pool := fixture.harness.ApplicationPool()
	engine := NewPostgresEngine(pool, false)
	operator := newOperatorFixtureService(fixture)

	for _, target := range []struct {
		os, platform, model, channel string
		id                           uuid.UUID
		original, revised            string
	}{
		{"macOS", "macos", "Mac", "operator-device-a", fixture.enrolmentA,
			`{"Notifications":false,"AllowStandardUserOSUpdates":false}`,
			`{"Notifications":true,"AllowStandardUserOSUpdates":false}`},
		{"iOS", "ios", "iPhone", "operator-device-b", fixture.enrolmentB,
			`{"Notifications":false,"RecommendedCadence":"All"}`,
			`{"Notifications":true,"RecommendedCadence":"All"}`},
	} {
		t.Run(target.os, func(t *testing.T) {
			ctx := t.Context()
			if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET operating_system=$2, platform=$3, model_family=$4, os_version='27.2' WHERE device_channel_id=$1`, target.channel, target.os, target.platform, target.model); err != nil {
				t.Fatal(err)
			}
			if err := engine.Enable(ctx, target.id, fixture.session.UserID); err != nil {
				t.Fatal(err)
			}
			serve := func(endpoint, data string) []byte {
				t.Helper()
				request := declarativeRequest(target.id, endpoint, []byte(data))
				request.Channel.NormalisedID, request.Channel.DeviceChannelID = target.channel, target.channel
				response, err := engine.Serve(ctx, request)
				if err != nil {
					t.Fatalf("serve %s: %v", endpoint, err)
				}
				return response.Body
			}
			serve("status", `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"configurations":["`+softwareUpdateSettingsType+`"]}}}}},"Errors":[]}`)

			identifier := "com.example.release-update-settings." + target.platform
			read := func(want string) (string, string) {
				t.Helper()
				var manifest Manifest
				if err := json.Unmarshal(serve("declaration-items", ""), &manifest); err != nil || manifest.DeclarationsToken == "" {
					t.Fatalf("read manifest: token=%q err=%v", manifest.DeclarationsToken, err)
				}
				items := manifest.Declarations.Configurations
				index := slices.IndexFunc(items, func(item Item) bool { return item.Identifier == identifier })
				if want == "" {
					if index != -1 {
						t.Fatal("refused settings appeared in the manifest")
					}
					return manifest.DeclarationsToken, ""
				}
				if index < 0 || items[index].ServerToken == "" {
					t.Fatal("settings missing a versioned manifest entry")
				}
				var envelope struct {
					Type, Identifier, ServerToken string
					Payload                       json.RawMessage
				}
				if err := json.Unmarshal(serve("declaration/configuration/"+identifier, ""), &envelope); err != nil {
					t.Fatal(err)
				}
				if envelope.ServerToken != items[index].ServerToken {
					t.Fatalf("fetched settings revision token = %q, want manifest token %q", envelope.ServerToken, items[index].ServerToken)
				}
				if envelope.Type != softwareUpdateSettingsType || envelope.Identifier != identifier || !sameDocumentPayload(envelope.Payload, want) {
					t.Fatalf("fetched settings do not match the manifest and platform payload: %+v", envelope)
				}
				return manifest.DeclarationsToken, envelope.ServerToken
			}

			before, _ := read("")
			request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: softwareUpdateSettingsType,
				Identifier: identifier, Payload: []byte(mixed), EnrolmentIDs: []string{target.id.String()}}
			if _, err := operator.Save(ctx, fixture.session, request, "update-settings-mixed-"+target.platform); !errors.Is(err, ErrOperatorInvalidRequest) {
				t.Fatalf("mixed-platform Save error = %v, want invalid request", err)
			}
			if after, _ := read(""); after != before {
				t.Fatal("rejected settings changed the manifest token")
			}
			request.Payload = []byte(target.original)
			result, err := operator.Save(ctx, fixture.session, request, "update-settings-save-"+target.platform)
			if err != nil || result.Status != 200 {
				t.Fatalf("Save platform variant: status=%d err=%v", result.Status, err)
			}
			firstManifest, firstItem := read(target.original)
			if firstManifest == before {
				t.Fatal("accepted settings did not change the manifest token")
			}
			request.DeclarationID, request.Payload, request.EnrolmentIDs = savedDeclarationID(t, result), []byte(target.revised), nil
			if result, err := operator.Save(ctx, fixture.session, request, "update-settings-revise-"+target.platform); err != nil || result.Status != 200 {
				t.Fatalf("revise settings: status=%d err=%v", result.Status, err)
			}
			if manifestToken, itemToken := read(target.revised); manifestToken == firstManifest || itemToken == firstItem {
				t.Fatal("revision did not change both manifest and item tokens")
			}
		})
	}
}
