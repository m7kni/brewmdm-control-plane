package mdmreadsuite

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Both initial payloads follow example 1 of their declaration in Apple's 27.2
// release (9e7fdbe23990). These synthetic channels exercise the mounted Owner
// save route and the DDM engine, not storage mounts or accessory pairing.
func TestMDMReleaseStorageAndAccessoryAuthoring(t *testing.T) {
	t.Parallel()
	for _, policy := range []struct {
		name, initial, revised string
		macOnly                bool
	}{
		{
			name:    "diskmanagement.settings",
			initial: `{"Restrictions":{"ExternalStorage":"Disallowed","NetworkStorage":"Disallowed"}}`,
			revised: `{"Restrictions":{"ExternalStorage":"ReadOnly","NetworkStorage":"Disallowed"}}`,
			macOnly: true,
		},
		{
			name:    "audio-accessory.settings",
			initial: `{"TemporaryPairing":{"Configuration":{"UnpairingTime":{"Policy":"Hour","Hour":18}}}}`,
			revised: `{"TemporaryPairing":{"Disabled":true}}`,
		},
	} {
		t.Run(policy.name, func(t *testing.T) {
			for _, target := range []struct {
				name              string
				supported, useMac bool
			}{
				{"supported", true, policy.macOnly},
				{"unsupported", false, !policy.macOnly},
			} {
				t.Run(target.name, func(t *testing.T) {
					f := newManagementFixture(t)
					os, platform, model, modelID := "iOS", "ios", "iPhone", "iPhone16,2"
					if target.useMac {
						os, platform, model, modelID = "macOS", "macos", "Mac", "Mac14,2"
					}
					if err := mdmdb.New(f.harness.ApplicationPool()).RecordMDMDeviceInformationTarget(t.Context(), mdmdb.RecordMDMDeviceInformationTargetParams{
						DeviceChannelID: f.channel.DeviceChannelID,
						Platform:        pgtype.Text{String: platform, Valid: true},
						ModelFamily:     pgtype.Text{String: model, Valid: true},
						OperatingSystem: pgtype.Text{String: os, Valid: true},
						OsVersion:       pgtype.Text{String: "27.2", Valid: true},
						ModelIdentifier: pgtype.Text{String: modelID, Valid: true},
						UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
					}); err != nil {
						t.Fatal(err)
					}
					kind := "com.apple.configuration." + policy.name
					identifier := "com.example.release." + policy.name
					// Advertise the same capabilities even in the refusal case, so
					// capability filtering cannot stand in for target validation.
					f.status(`{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `"]}}}}},"Errors":[]}`)
					before := releasePolicyManifest(t, f)
					if !target.supported {
						if status, _ := f.save("", "configuration", kind, identifier, policy.initial, "wrong-platform"); status != http.StatusBadRequest {
							t.Fatalf("save on unsupported %s returned %d, want 400", os, status)
						}
						if _, found := f.read()[identifier]; found || !reflect.DeepEqual(releasePolicyManifest(t, f), before) {
							t.Fatal("refused policy persisted a declaration or changed the manifest")
						}
						response, err := f.engine.Serve(t.Context(), declarative.Request{
							SignerCertificateDER: f.signer, EnrolmentID: f.identity.enrolment,
							Channel: f.channel, Endpoint: "declaration/configuration/" + identifier,
						})
						if !errors.Is(err, declarative.ErrDeclarationNotFound) || len(response.Body) != 0 {
							t.Fatalf("refused policy fetch returned %d bytes and error %v, want declaration absent", len(response.Body), err)
						}
						return
					}
					id := f.mustSave("", "configuration", kind, identifier, policy.initial, "save-policy")
					activationID := identifier + ".activation"
					activation := `{"StandardConfigurations":["` + identifier + `"]}`
					f.mustSave("", "activation", activationType, activationID, activation, "save-activation")
					assigned := releasePolicyManifest(t, f)
					first := requireReleasePolicyItem(t, f, assigned.Declarations.Configurations, "configuration", identifier, kind, policy.initial)
					active := requireReleasePolicyItem(t, f, assigned.Declarations.Activations, "activation", activationID, activationType, activation)
					if assigned.DeclarationsToken == before.DeclarationsToken {
						t.Fatal("assigning policy and activation did not change the manifest token")
					}

					f.mustSave(id, "configuration", kind, identifier, policy.revised, "revise-policy")
					updated := releasePolicyManifest(t, f)
					second := requireReleasePolicyItem(t, f, updated.Declarations.Configurations, "configuration", identifier, kind, policy.revised)
					if second == first || updated.DeclarationsToken == assigned.DeclarationsToken {
						t.Fatal("revision did not change both the policy and manifest tokens")
					}
					if got := requireReleasePolicyItem(t, f, updated.Declarations.Activations, "activation", activationID, activationType, activation); got != active {
						t.Fatal("revising the policy changed the unchanged activation token")
					}
				})
			}
		})
	}
}

func releasePolicyManifest(t *testing.T, f *managementFixture) declarative.Manifest {
	t.Helper()
	var manifest declarative.Manifest
	if err := json.Unmarshal(f.device("declaration-items", nil), &manifest); err != nil || manifest.DeclarationsToken == "" {
		t.Fatalf("declaration-items did not return a valid manifest token: %v", err)
	}
	return manifest
}

func requireReleasePolicyItem(t *testing.T, f *managementFixture, items []declarative.Item, class, identifier, kind, payload string) string {
	t.Helper()
	index := slices.IndexFunc(items, func(item declarative.Item) bool { return item.Identifier == identifier })
	if index < 0 || items[index].ServerToken == "" {
		t.Fatalf("manifest omits the versioned item %s", identifier)
	}
	served := f.requireServed(class, identifier, kind, payload)
	if served.ServerToken != items[index].ServerToken {
		t.Fatalf("fetch %s token = %q, want %q from manifest", identifier, served.ServerToken, items[index].ServerToken)
	}
	return served.ServerToken
}
