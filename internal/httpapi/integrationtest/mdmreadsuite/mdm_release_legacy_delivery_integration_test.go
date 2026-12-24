package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// A signed configuration response and an authenticated file fetch prove what
// the server served, not that macOS presented, accepted or installed it.
func TestMDMReleaseLegacyProfilesMountedDelivery(t *testing.T) {
	t.Parallel()
	const (
		ordinary    = "com.apple.configuration.legacy"
		interactive = "com.apple.configuration.legacy.interactive"
		assetType   = "com.apple.asset.data"
		origin      = "https://profiles.example.test"
		uploadBytes = 64 << 10
		advertise   = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + ordinary + `","` + interactive + `"],"assets":["` + assetType + `"]}}}}},"Errors":[]}`
	)
	ctx := t.Context()
	first := newManagementFixture(t)
	pool := first.harness.ApplicationPool()
	exec := func(t *testing.T, query string, args ...any) {
		t.Helper()
		if _, err := first.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	second := *first
	second.identity = seedDeclarationsReader(ctx, t, first.harness, 1, "operator")
	var channel string
	if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, second.identity.enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	second.channel = mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}
	if err := second.engine.Enable(ctx, second.identity.enrolment, first.identity.session.UserID); err != nil {
		t.Fatal(err)
	}

	routing := profiles.RoutingConfig{DeclarativeEnabled: true, DDMStatusSubscriptionsEnabled: true, ProfileHostReady: true, ProfileOrigin: origin}
	store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), routing)
	first.engine.WithProfileStatusObserver(store.ObserveDeclarationStatus)
	validator, err := profiles.NewValidator(uploadBytes)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(store, validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(layercompose.NewAuthoring(pool, validator, nil, routing))
	worker := layercompose.NewWorker(pool, store, nil)
	t.Cleanup(func() {
		if err := worker.Close(); err != nil {
			t.Error(err)
		}
	})
	owner := chi.NewRouter()
	if err := httpapi.MountMDMProfileRoutes(owner, httpapi.MDMProfileRoutesConfig{
		Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: uploadBytes,
	}); err != nil {
		t.Fatal(err)
	}
	files := profiledelivery.NewHandler(profiledelivery.NewPostgresRepository(first.harness.AssetPool(), origin))

	status := func(t *testing.T, client signedDDMFixtureDevice, channel mdm.EnrolmentChannel) {
		t.Helper()
		if out := client.send(t, channel, "status", []byte(advertise)); out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed %s capability report: HTTP %d, want empty 200", channel.Type, out.Code)
		}
	}
	targets := []*managementFixture{first, &second}
	var clients [2]signedDDMFixtureDevice
	for i, target := range targets {
		exec(t, `UPDATE mdm_devices SET os_version='27.2', authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, target.channel.DeviceChannelID)
		exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, target.identity.enrolment)
		clients[i] = newSignedDDMFixtureDevice(t, target)
		status(t, clients[i], target.channel)
	}

	manifest := func(t *testing.T, client signedDDMFixtureDevice, channel mdm.EnrolmentChannel) declarative.Manifest {
		t.Helper()
		out := client.send(t, channel, "declaration-items", nil)
		var result declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &result) != nil || result.DeclarationsToken == "" {
			t.Fatalf("signed %s manifest: HTTP %d, want a versioned manifest", channel.Type, out.Code)
		}
		return result
	}
	fetch := func(t *testing.T, client signedDDMFixtureDevice, class, kind string, item declarative.Item) servedDeclaration {
		t.Helper()
		out := client.checkIn(t, "declaration/"+class+"/"+item.Identifier)
		var served servedDeclaration
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" || json.Unmarshal(out.Body.Bytes(), &served) != nil ||
			served.Type != kind || served.Identifier != item.Identifier || served.ServerToken == "" || served.ServerToken != item.ServerToken {
			t.Fatalf("signed fetch of %s %s: HTTP %d, want %s with its manifest token", class, item.Identifier, out.Code, kind)
		}
		return served
	}
	getFile := func(t *testing.T, url string, der []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if der != nil {
			req.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(der))
		}
		out := httptest.NewRecorder()
		files.ServeHTTP(out, req)
		return out
	}

	for i, scenario := range []struct{ mode, kind string }{{"interactive", interactive}, {"automatic", ordinary}} {
		t.Run(scenario.mode, func(t *testing.T) {
			target, client, other := targets[i], clients[i], clients[1-i]
			reader := *first
			reader.t = t
			user := newManagementUserChannel(t, target, uuid.NewString(), func(query string, args ...any) { exec(t, query, args...) })
			status(t, client, user.channel)
			before := manifest(t, client, client.channel)
			otherBefore, userBefore := manifest(t, other, other.channel), manifest(t, client, user.channel)
			identifier := "com.example.legacy-" + scenario.mode
			type servedRevision struct{ configuration, configurationToken, assetToken, manifestToken, url, revision string }
			publish := func(text string) servedRevision {
				t.Helper()
				raw, err := plist.Marshal(map[string]any{
					"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
					"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Login message",
					"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1,
						"PayloadIdentifier": identifier + ".login", "PayloadUUID": uuid.NewString(), "LoginwindowText": text}},
				})
				if err != nil {
					t.Fatal(err)
				}
				input := map[string]string{"enrolmentId": target.identity.enrolment.String(), "profile": base64.StdEncoding.EncodeToString(raw), "presentation": scenario.mode}
				if scenario.kind == interactive {
					input["visibleName"] = text
				}
				body, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				req := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/profiles", bytes.NewBuffer(body), first.identity.token, first.identity.csrf).WithContext(t.Context())
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", ownerEnrollmentTestOrigin)
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				req.Header.Set("Sec-Fetch-Mode", "cors")
				req.Header.Set("Idempotency-Key", "release-legacy-upload-"+uuid.NewString())
				out := httptest.NewRecorder()
				owner.ServeHTTP(out, req)
				var receipt profiles.Delivery
				if out.Code != http.StatusAccepted || json.Unmarshal(out.Body.Bytes(), &receipt) != nil || receipt.ProfileID == "" || receipt.ProfileIdentifier != identifier {
					t.Fatalf("Owner upload: HTTP %d, want 202 with a profile receipt", out.Code)
				}
				if scenario.kind == ordinary {
					if err := worker.Tick(t.Context()); err != nil {
						t.Fatal(err)
					}
				}

				current := manifest(t, client, client.channel)
				decls := current.Declarations
				if len(decls.Configurations) != 1 || len(decls.Activations) != 1 || len(decls.Assets) != 1 {
					t.Fatalf("device manifest does not contain exactly one profile chain: %+v", decls)
				}
				config := fetch(t, client, "configuration", scenario.kind, decls.Configurations[0])
				activation := fetch(t, client, "activation", activationType, decls.Activations[0])
				var linked struct{ StandardConfigurations []string }
				if json.Unmarshal(activation.Payload, &linked) != nil || !slices.Equal(linked.StandardConfigurations, []string{config.Identifier}) {
					t.Fatal("activation does not link to the profile configuration")
				}
				assetID := decls.Assets[0].Identifier
				var fields map[string]string
				wantFields := map[string]string{"ProfileAssetReference": assetID}
				if scenario.kind == interactive {
					wantFields["VisibleName"] = text
				}
				if json.Unmarshal(config.Payload, &fields) != nil || !reflect.DeepEqual(fields, wantFields) {
					t.Fatalf("signed %s configuration has the wrong presentation or profile reference", scenario.mode)
				}
				asset := fetch(t, client, "asset", assetType, decls.Assets[0])
				var payload struct {
					Authentication struct{ Type string }
					Reference      struct {
						DataURL, ContentType string
						Size                 int
						SHA256               string `json:"Hash-SHA-256"`
					}
				}
				digest := sha256.Sum256(raw)
				if json.Unmarshal(asset.Payload, &payload) != nil || payload.Authentication.Type != "MDM" ||
					payload.Reference.DataURL != origin+"/mdm/v1/profiles/"+receipt.ProfileID || payload.Reference.Size != len(raw) ||
					payload.Reference.SHA256 != hex.EncodeToString(digest[:]) || payload.Reference.ContentType == "" {
					t.Fatal("profile asset does not bind MDM authentication and the exact uploaded file")
				}
				url := payload.Reference.DataURL
				for _, der := range [][]byte{nil, other.der} {
					if denied := getFile(t, url, der); denied.Code != http.StatusBadRequest || denied.Body.Len() != 0 {
						t.Fatalf("profile fetch without the assigned certificate: HTTP %d, want empty 400", denied.Code)
					}
				}
				if served := getFile(t, url, client.der); served.Code != http.StatusOK || !bytes.Equal(served.Body.Bytes(), raw) ||
					served.Header().Get("Content-Type") != payload.Reference.ContentType {
					t.Fatalf("assigned identity's file fetch: HTTP %d, want exact bytes and the advertised content type", served.Code)
				}

				for _, scope := range []struct {
					client  signedDDMFixtureDevice
					channel mdm.EnrolmentChannel
					before  declarative.Manifest
				}{{other, other.channel, otherBefore}, {client, user.channel, userBefore}} {
					if !reflect.DeepEqual(manifest(t, scope.client, scope.channel), scope.before) {
						t.Fatalf("profile changed the manifest on unassigned %s channel", scope.channel.Type)
					}
					for _, endpoint := range []string{"declaration/configuration/" + config.Identifier, "declaration/asset/" + assetID} {
						if denied := scope.client.send(t, scope.channel, endpoint, nil); denied.Code != http.StatusNotFound || denied.Body.Len() != 0 {
							t.Fatalf("unassigned %s channel fetched %s: HTTP %d, want empty 404", scope.channel.Type, endpoint, denied.Code)
						}
					}
				}
				read := reader.read()[config.Identifier]
				if read.RevisionID == nil || len(read.Assignments) != 1 {
					t.Fatal("Owner declarations read did not identify the revision and its sole assignment")
				}
				assignment := read.Assignments[0]
				if assignment.EnrolmentID != target.identity.enrolment.String() || assignment.Channel != "device" ||
					assignment.SentRevisionID == nil || *assignment.SentRevisionID != *read.RevisionID || assignment.SentAt == nil || assignment.Reported != nil {
					t.Fatal("Owner read did not distinguish the exact profile revision served to the target from device-reported state")
				}
				return servedRevision{config.Identifier, config.ServerToken, asset.ServerToken, current.DeclarationsToken, url, *read.RevisionID}
			}

			original, revised := publish("Initial login message"), publish("Revised login message")
			if original.manifestToken == before.DeclarationsToken || revised.manifestToken == original.manifestToken ||
				original.configuration != revised.configuration || original.assetToken == revised.assetToken || original.url == revised.url {
				t.Fatal("revising the profile did not preserve its identity and change its manifest and file revision")
			}
			if scenario.kind == interactive && (original.configurationToken == revised.configurationToken || original.revision == revised.revision) {
				t.Fatal("changing the visible offer name did not revise the configuration")
			}
			if stale := getFile(t, original.url, client.der); stale.Code != http.StatusBadRequest || stale.Body.Len() != 0 {
				t.Fatalf("superseded profile URL: HTTP %d, want empty 400", stale.Code)
			}
		})
	}
}
