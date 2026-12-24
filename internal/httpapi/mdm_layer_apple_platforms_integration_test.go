package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

// An authenticated Owner authors and retracts claims at the mounted route.
// The sweep and manifest reader apply the selected platform and Apple's
// declaration restrictions to already enrolled fixture targets.
func TestMountedStandingNativeApplePlatformDelivery(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	pool := f.h.ApplicationPool()
	router := chi.NewRouter()
	if err := MountMDMLayerRoutes(router, MDMLayerRoutesConfig{
		Sessions: auth.NewStore(pool), Authoring: layercompose.NewAuthoring(pool, nil, nil),
		Correlation: standingTestCorrelation{}, Control: layercompose.NewControlWriter(pool),
		ExpectedOrigin: endpointTestOrigin, UploadBytes: 64 << 10,
	}); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/mdm/layer-assignments"
	request := func(method, path, body, key string, want int) []byte {
		t.Helper()
		r := endpointSecretOwnerRequest(method, path, body).WithContext(f.ctx)
		if method == http.MethodPost {
			r.Header.Set("Idempotency-Key", key)
		} else {
			r.Header.Del("Content-Type")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		return w.Body.Bytes()
	}
	engine := declarative.NewPostgresEngine(pool, true).WithStatusSubscriptionsEnabled(true)
	seed := func(channel, platform, family, os, version, enrolmentType string) declarative.Request {
		t.Helper()
		id := uuid.New()
		f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
VALUES($1,$2,$3,$4,$5,gen_random_uuid())`, channel, platform, family, os, version)
		f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
VALUES($1,$2,$2,$3,'com.example.standing','fixture','aa',true,1,$3='device')`, id, channel, enrolmentType)
		if err := engine.Enable(f.ctx, id, "standing-fixture"); err != nil {
			t.Fatal(err)
		}
		const report = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.passcode.settings"]}}}},"Errors":[]}`
		device := declarative.Request{EnrolmentID: id, Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: enrolmentType}}
		status := device
		status.Endpoint, status.Data = "status", []byte(report)
		status.SignerCertificateDER = seedCanonicalStatusSigner(f.ctx, t, f.h, channel)
		if _, err := engine.Serve(f.ctx, status); err != nil {
			t.Fatalf("report capabilities for %s: %v", channel, err)
		}
		device.Endpoint = "declaration-items"
		return device
	}
	mac := seed("standing-mac", "macos", "Mac", "macOS", "26.0", "device")
	devices := map[string]declarative.Request{
		"tvos":          seed("standing-tv", "tvos", "Apple TV", "tvOS", "18.4", "device"),
		"watchos":       seed("standing-watch", "watchos", "Apple Watch", "watchOS", "27.0", "device"),
		"visionos":      seed("standing-vision", "visionos", "Apple Vision", "visionOS", "27.0", "device"),
		"visionos-user": seed("standing-personal-vision", "visionos", "Apple Vision", "visionOS", "27.0", "user-enrollment-device"),
	}
	manifest := func(device declarative.Request) declarative.Manifest {
		t.Helper()
		var got declarative.Manifest
		reply, err := engine.Serve(f.ctx, device)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(reply.Body, &got); err != nil || got.DeclarationsToken == "" {
			t.Fatalf("manifest missing sync token for %s: %v", device.Channel.NormalisedID, err)
		}
		return got
	}
	assign := func(target, class, kind, identifier, payload string) string {
		t.Helper()
		declaration, err := engine.Save(f.ctx, declarative.SaveRequest{
			DeclarationClass: class, DeclarationType: kind, Identifier: identifier, Payload: []byte(payload), EnrolmentIDs: []uuid.UUID{mac.EnrolmentID},
		})
		if err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"authoringKind":"native-declaration","selector":{"kind":"all-devices","platform":%q},"displayName":"Standing test","claim":{"declarationId":%q}}`, target, declaration.String())
		var receipt layercompose.AssignmentRevision
		if err := json.Unmarshal(request(http.MethodPost, path, body, identifier+".create", http.StatusCreated), &receipt); err != nil || receipt.AssignmentID == uuid.Nil {
			t.Fatalf("invalid assignment receipt for %s: %+v, %v", target, receipt, err)
		}
		assignmentPath := path + "/" + receipt.AssignmentID.String()
		var detail layercompose.AssignmentDetail
		if err := json.Unmarshal(request(http.MethodGet, assignmentPath, "", "", http.StatusOK), &detail); err != nil || detail.Platform == nil || *detail.Platform != target {
			t.Fatalf("assignment read did not preserve %s: %+v, %v", target, detail, err)
		}
		return assignmentPath
	}
	sweep := func() {
		t.Helper()
		if err := engine.ReconcileStatusSubscriptions(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"tvos", "watchos", "visionos"} {
		identifier := "com.example.standing." + target
		assignment := assign(target, "activation", "com.apple.activation.simple", identifier, `{"StandardConfigurations":[]}`)
		sweep()
		var token string
		matches := func(item declarative.Item) bool { return item.Identifier == identifier }
		for platform, device := range devices {
			got := manifest(device)
			if listed := slices.ContainsFunc(got.Declarations.Activations, matches); listed != (platform == target) {
				t.Fatalf("claim for %s listed on %s = %t", target, platform, listed)
			}
			if platform == target {
				token = got.DeclarationsToken
			}
		}
		request(http.MethodPost, assignment+"/revisions", `{"state":"retracted"}`, identifier+".retract", http.StatusAccepted)
		sweep()
		after := manifest(devices[target])
		if after.DeclarationsToken == token || slices.ContainsFunc(after.Declarations.Activations, matches) {
			t.Fatalf("retracted %s claim still in the served manifest", target)
		}
	}
	// A platform selector is not an eligibility grant, even when the client
	// capability report advertises a declaration Apple does not allow there.
	const passcodeID = "com.example.standing.passcode"
	assign("tvos", "configuration", "com.apple.configuration.passcode.settings", passcodeID, `{"RequirePasscode":true}`)
	sweep()
	if slices.ContainsFunc(manifest(devices["tvos"]).Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == passcodeID }) {
		t.Fatal("tvOS received a Passcode declaration despite Apple's platform restriction")
	}
}
