package fleetbrewfilesuite

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/diagnostics"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

type fleetDiagNoDevices struct{}

func (fleetDiagNoDevices) Authorize(_ context.Context, _ endpoint.SessionTokenDigest) (string, error) {
	return "", errors.New("no device sessions in this fixture")
}

// fleetDiagManifest is an endpoint update manifest for the test trust root
// whose package is content. The fixture's verifier accepts its signature.
func fleetDiagManifest(t *testing.T, version string, ring update.Ring, content []byte) update.SignedManifest {
	t.Helper()
	digest := sha256.Sum256(content)
	now := time.Now().UTC()
	encoded, err := json.Marshal(endpointupdate.ManifestV1{
		SchemaID: "urn:brewmdm:protocol:endpoint-update-manifest:v1", ProtocolVersion: uint8(endpointupdate.EndpointUpdateV1ProtocolVersion),
		ManifestID: uuid.NewString(), ProjectTrustRootID: endpointupdate.ProjectReleaseTestTrustRootIDV1,
		PackageIdentifier: "dev.brewmdm.agent", DeveloperTeamIdentifier: "BREWMDM001", ReleaseVersion: version,
		PackageSizeBytes: uint64(len(content)), PackageSHA256: base64.RawURLEncoding.EncodeToString(digest[:]),
		Compatibility: endpointupdate.CompatibilityV1{MinimumAgentVersion: "0.1.0", MaximumAgentVersion: "9.9.9", MinimumMacOSVersion: "13.0", MaximumMacOSVersion: "99.0"},
		Channel:       endpointupdate.ChannelV1Stable, RolloutRing: endpointupdate.RolloutRingV1(ring),
		IssuedAt: uint64(now.Add(-time.Minute).Unix()), ExpiresAt: uint64(now.Add(time.Hour).Unix()), // #nosec G115 -- contemporary test time.
		Signature: base64.RawURLEncoding.EncodeToString(make([]byte, endpointupdate.EndpointUpdateV1SignatureBytes)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return update.SignedManifest(encoded)
}

// TestFleetDiagAgentGrantManagesDiagnosticsLogStreamsAndUpdates covers the
// diagnostics level, endpoint log stream, endpoint update rollout and update
// ring writes #1603 delegates: the agent gets the browser Owner's result, each
// effect names its exact use, and a revoked grant or one whose issuer lost the
// Owner role changes nothing.
func TestFleetDiagAgentGrantManagesDiagnosticsLogStreamsAndUpdates(t *testing.T) {
	t.Parallel()
	accept := func(endpointupdate.ManifestV1) (bool, error) { return true, nil }
	acceptRollback := func(endpointupdate.RollbackDirectiveV1) (bool, error) { return true, nil }
	var levels *diagnostics.Service
	var streams *endpointlogstream.Service
	var updates *update.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.withGroups(config)
		levels = diagnostics.NewService(kit.pool, audit.NewPostgresAppender())
		streams = endpointlogstream.New(nil, endpointlogstream.P1363Verifier{}, endpointlogstream.NewPostgresRepository(kit.pool))
		updates = update.NewService(kit.pool, audit.NewPostgresAppender(), accept, acceptRollback)
		packageRoot := t.TempDir()
		// #nosec G302 -- a directory needs its search bit; the package store refuses group or other write.
		if err := os.Chmod(packageRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		store, err := update.NewPackageStore(packageRoot)
		if err != nil {
			t.Fatal(err)
		}
		config.OwnerDiagnostics = &httpapi.OwnerDiagnosticsRoutesConfig{Sessions: kit.sessions, Service: levels, ExpectedOrigin: agentKitOrigin}
		config.OwnerEndpointLogStream = &httpapi.OwnerEndpointLogStreamRoutesConfig{Sessions: kit.sessions, Service: streams, ExpectedOrigin: agentKitOrigin}
		config.OwnerEndpointUpdate = &httpapi.OwnerEndpointUpdateRoutesConfig{Sessions: kit.sessions, Service: updates, ExpectedOrigin: agentKitOrigin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20}
		config.EndpointUpdatePackages = &httpapi.EndpointUpdatePackageRoutesConfig{Sessions: kit.sessions, Authority: fleetDiagNoDevices{}, Service: update.NewPackageService(kit.pool, store), ExpectedOrigin: agentKitOrigin}
	})
	ctx, pool := kit.ctx, kit.pool

	// Diagnostics levels for the fleet, one device and one group.
	body := `{"levels":{"daemon":"debug","containment":"info","rootHelper":"error"},"expiresInSeconds":3600}`
	kit.same("set fleet diagnostics", "PUT", "/api/v1/diagnostics-levels", "/api/v1/diagnostics-levels", body, body, "", 204)
	kit.domainEvent("PUT /api/v1/diagnostics-levels", "", "")
	browserDevice, agentDevice := kit.device(), kit.device()
	kit.same("set device diagnostics", "PUT", "/api/v1/devices/"+browserDevice+"/diagnostics-levels", "/api/v1/devices/"+agentDevice+"/diagnostics-levels", body, body, "", 204)
	kit.attributed("PUT /api/v1/devices/{deviceId}/diagnostics-levels", agentDevice)
	kit.domainEvent("PUT /api/v1/devices/{deviceId}/diagnostics-levels", "", "")
	browserGroup, agentGroup := kit.group("Browser diagnostics"), kit.group("Agent diagnostics")
	kit.same("set group diagnostics", "PUT", "/api/v1/device-groups/"+browserGroup+"/diagnostics-levels", "/api/v1/device-groups/"+agentGroup+"/diagnostics-levels", body, body, "", 204)
	kit.attributed("PUT /api/v1/device-groups/{groupId}/diagnostics-levels", agentGroup)
	kit.domainEvent("PUT /api/v1/device-groups/{groupId}/diagnostics-levels", "", "")
	for _, clear := range []struct{ route, browser, agent, resource string }{
		{"DELETE /api/v1/devices/{deviceId}/diagnostics-levels", "/api/v1/devices/" + browserDevice + "/diagnostics-levels", "/api/v1/devices/" + agentDevice + "/diagnostics-levels", agentDevice},
		{"DELETE /api/v1/device-groups/{groupId}/diagnostics-levels", "/api/v1/device-groups/" + browserGroup + "/diagnostics-levels", "/api/v1/device-groups/" + agentGroup + "/diagnostics-levels", agentGroup},
		{"DELETE /api/v1/diagnostics-levels", "/api/v1/diagnostics-levels", "/api/v1/diagnostics-levels", ""},
	} {
		if browser, agent := kit.emptyJSON("", "DELETE", clear.browser), kit.emptyJSON(kit.grant.Secret, "DELETE", clear.agent); browser.Code != 204 || agent.Code != 204 {
			t.Fatalf("%s: browser %d, agent %d %s", clear.route, browser.Code, agent.Code, agent.Body)
		}
		if clear.resource != "" {
			kit.attributed(clear.route, clear.resource)
		}
		kit.domainEvent(clear.route, "", "")
	}

	// Endpoint log streams: configure, read the configuration, query records.
	streamAudit := func(device, event string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1 AND actor_user_id=$2 AND event=$3`, device, kit.owner.UserID, event).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	browserStream, agentStream := kit.device(), kit.device()
	stream := `{"state":"enabled","expiresInSeconds":3600,"expectedRevision":0}`
	kit.same("configure log stream", "PUT", "/api/v1/devices/"+browserStream+"/endpoint-log-stream", "/api/v1/devices/"+agentStream+"/endpoint-log-stream", stream, stream, "", 200)
	kit.attributed("PUT /api/v1/devices/{deviceId}/endpoint-log-stream", agentStream)
	if streamAudit(agentStream, "configuration-set") != 1 {
		t.Fatal("agent log stream configuration has no audit event by the issuing Owner")
	}
	kit.same("read log stream", "GET", "/api/v1/devices/"+browserStream+"/endpoint-log-stream", "/api/v1/devices/"+agentStream+"/endpoint-log-stream", "", "", "", 200)
	kit.lastUse("GET /api/v1/devices/{deviceId}/endpoint-log-stream")
	now := time.Now().UTC()
	window := "?from=" + now.Add(-30*time.Minute).Format(time.RFC3339) + "&to=" + now.Add(time.Minute).Format(time.RFC3339)
	kit.same("query log stream", "GET", "/api/v1/devices/"+browserStream+"/endpoint-log-stream/records"+window, "/api/v1/devices/"+agentStream+"/endpoint-log-stream/records"+window, "", "", "", 200)
	kit.attributed("GET /api/v1/devices/{deviceId}/endpoint-log-stream/records", agentStream)
	if streamAudit(agentStream, "records-queried") != 1 {
		t.Fatal("agent log record query has no audit event by the issuing Owner")
	}

	// Endpoint update rollout: the browser Owner runs one release through its
	// steps and the agent the next, with a rollback between them and a package.
	manifests := func(version string, content []byte) (string, map[update.Ring]update.SignedManifest) {
		set := map[update.Ring]update.SignedManifest{}
		for _, ring := range []update.Ring{update.RingCanary, update.RingEarly, update.RingBroad} {
			set[ring] = fleetDiagManifest(t, version, ring, content)
		}
		encoded, err := json.Marshal(map[string]any{"endpointUpdateVariant": "test", "manifests": map[string]json.RawMessage{
			"canary": json.RawMessage(set[update.RingCanary]), "early": json.RawMessage(set[update.RingEarly]), "broad": json.RawMessage(set[update.RingBroad])}})
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded), set
	}
	releaseID := func(version string) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `SELECT id::text FROM endpoint_update_releases WHERE release_version=$1`, version).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	manifestID := func(raw update.SignedManifest) string {
		t.Helper()
		value, err := endpointupdate.DecodeManifestV1(raw)
		if err != nil {
			t.Fatal(err)
		}
		return value.ManifestID
	}
	manifestDigest := func(raw update.SignedManifest) string {
		t.Helper()
		value, err := endpointupdate.DecodeManifestV1(raw)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := endpointupdate.ManifestDigestV1(value)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	content := []byte("fixture package")
	browserRelease, browserManifests := manifests("1.0.0", content)
	agentRelease, agentManifests := manifests("1.0.1", content)
	created := kit.console("POST", "/api/v1/endpoint-update/releases", browserRelease, "")
	if created.Code/100 != 2 {
		t.Fatalf("browser release: %d %s", created.Code, created.Body)
	}
	browserID := releaseID("1.0.0")
	promoted := kit.console("POST", "/api/v1/endpoint-update/releases/"+browserID+"/promote", "{}", "")
	halted := kit.console("POST", "/api/v1/endpoint-update/releases/"+browserID+"/halt", "{}", "")
	if promoted.Code != 200 || halted.Code != 200 {
		t.Fatalf("browser promote %d %s, halt %d %s", promoted.Code, promoted.Body, halted.Code, halted.Body)
	}
	if w := kit.bearer(kit.grant.Secret, "POST", "/api/v1/endpoint-update/releases", agentRelease, ""); w.Code != created.Code {
		t.Fatalf("agent release: %d %s, browser got %d", w.Code, w.Body, created.Code)
	}
	agentID := releaseID("1.0.1")
	kit.attributed("POST /api/v1/endpoint-update/releases", agentID)
	for _, step := range []struct{ route, path string }{
		{"POST /api/v1/endpoint-update/releases/{releaseId}/promote", "/api/v1/endpoint-update/releases/" + agentID + "/promote"},
		{"POST /api/v1/endpoint-update/releases/{releaseId}/halt", "/api/v1/endpoint-update/releases/" + agentID + "/halt"},
	} {
		if w := kit.bearer(kit.grant.Secret, "POST", step.path, "{}", ""); w.Code != 200 {
			t.Fatalf("%s: %d %s", step.route, w.Code, w.Body)
		}
		kit.attributed(step.route, agentID)
	}
	rollback := func(from, to update.SignedManifest) (string, string) {
		now := time.Now().UTC()
		id := uuid.NewString()
		encoded, err := json.Marshal(endpointupdate.RollbackDirectiveV1{SchemaID: "urn:brewmdm:protocol:rollback-directive:v1", ProtocolVersion: uint8(endpointupdate.EndpointUpdateV1ProtocolVersion),
			DirectiveID: id, RollbackTrustRootID: endpointupdate.RollbackTestTrustRootIDV1, FromManifestDigest: manifestDigest(from), ToManifestDigest: manifestDigest(to),
			IssuedAt: uint64(now.Add(-time.Minute).Unix()), ExpiresAt: uint64(now.Add(time.Hour).Unix()), // #nosec G115 -- contemporary test time.
			Signature: base64.RawURLEncoding.EncodeToString(make([]byte, endpointupdate.EndpointUpdateV1SignatureBytes))})
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded), id
	}
	browserRollback, _ := rollback(agentManifests[update.RingCanary], browserManifests[update.RingCanary])
	agentRollback, agentDirective := rollback(agentManifests[update.RingEarly], browserManifests[update.RingEarly])
	kit.same("store rollback directive", "POST", "/api/v1/endpoint-update/rollback-directives", "/api/v1/endpoint-update/rollback-directives", browserRollback, agentRollback, "", 204)
	kit.attributed("POST /api/v1/endpoint-update/rollback-directives", agentDirective)
	upload := func(secret, manifest string) int {
		r := httptest.NewRequest("PUT", "/api/v1/endpoint-update/packages/"+manifest, strings.NewReader(string(content)))
		r.Header.Set("Content-Type", "application/octet-stream")
		if secret == "" {
			addBrowserSessionCredentials(r, kit.session, kit.csrf)
			r.Header.Set("Origin", agentKitOrigin)
			r.Header.Set("Sec-Fetch-Mode", "cors")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		} else {
			r.Header.Set("Authorization", "Bearer "+secret)
		}
		return kit.serve(r).Code
	}
	agentPackage := manifestID(agentManifests[update.RingCanary])
	if browser, agent := upload("", manifestID(browserManifests[update.RingCanary])), upload(kit.grant.Secret, agentPackage); browser != 204 || agent != 204 {
		t.Fatalf("package upload: browser %d, agent %d", browser, agent)
	}
	kit.attributed("PUT /api/v1/endpoint-update/packages/{manifestId}", agentPackage)

	// Update ring.
	browserRing, agentRing := kit.device(), kit.device()
	kit.same("assign update ring", "PUT", "/api/v1/devices/"+browserRing+"/update-ring", "/api/v1/devices/"+agentRing+"/update-ring", `{"ring":"early"}`, `{"ring":"early"}`, "", 204)
	kit.attributed("PUT /api/v1/devices/{deviceId}/update-ring", agentRing)
	kit.domainEvent("PUT /api/v1/devices/{deviceId}/update-ring", "", agentRing)

	// Each service rechecks the grant in its own transaction: the same
	// admitted use succeeds before revocation and is refused after it.
	levelCtx, levelSession := kit.admit("PUT /api/v1/devices/{deviceId}/diagnostics-levels", authz.DiagnosticsManage)
	streamCtx, streamSession := kit.admit("PUT /api/v1/devices/{deviceId}/endpoint-log-stream", authz.DiagnosticsManage)
	ringCtx, ringSession := kit.admit("PUT /api/v1/devices/{deviceId}/update-ring", authz.FleetRingManage)
	haltCtx, haltSession := kit.admit("POST /api/v1/endpoint-update/releases/{releaseId}/halt", authz.EndpointUpdateManage)
	set := diagnostics.Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}
	configure := func(device string) error {
		_, err := streams.ConfigureResult(streamCtx, streamSession, endpointlogstream.Configuration{DeviceID: device, State: "enabled", RetentionClass: "diagnostic", ExpiresInSeconds: 600})
		return err
	}
	early, late := kit.device(), kit.device()
	if err := levels.SetDevice(levelCtx, levelSession, early, set, 600); err != nil {
		t.Fatalf("diagnostics before revocation: %v", err)
	}
	if err := configure(early); err != nil {
		t.Fatalf("log stream before revocation: %v", err)
	}
	if err := updates.AssignRing(ringCtx, ringSession, early, update.RingBroad); err != nil {
		t.Fatalf("update ring before revocation: %v", err)
	}
	thirdRelease, _ := manifests("1.0.2", content)
	if w := kit.console("POST", "/api/v1/endpoint-update/releases", thirdRelease, ""); w.Code/100 != 2 {
		t.Fatalf("third release: %d %s", w.Code, w.Body)
	}
	kit.revoke()
	tables := []string{"managed_endpoints", "endpoint_log_stream_configurations", "endpoint_log_stream_audit_events", "endpoint_update_rollout_rings", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}
	before := kit.snapshot(tables...)
	if err := levels.SetDevice(levelCtx, levelSession, late, set, 600); !errors.Is(err, diagnostics.ErrForbidden) {
		t.Errorf("diagnostics with a revoked grant's admitted use: %v", err)
	}
	if err := configure(late); !errors.Is(err, endpointlogstream.ErrRefused) {
		t.Errorf("log stream with a revoked grant's admitted use: %v", err)
	}
	if err := updates.AssignRing(ringCtx, ringSession, late, update.RingBroad); !errors.Is(err, update.ErrForbidden) {
		t.Errorf("update ring with a revoked grant's admitted use: %v", err)
	}
	if _, err := updates.Halt(haltCtx, haltSession, releaseID("1.0.2")); !errors.Is(err, update.ErrForbidden) {
		t.Errorf("release halt with a revoked grant's admitted use: %v", err)
	}
	kit.unchanged(before)
	refusals := []struct{ method, path, body string }{
		{"PUT", "/api/v1/diagnostics-levels", body},
		{"PUT", "/api/v1/devices/" + late + "/diagnostics-levels", body},
		{"PUT", "/api/v1/devices/" + late + "/endpoint-log-stream", stream},
		{"GET", "/api/v1/devices/" + late + "/endpoint-log-stream/records" + window, ""},
		{"POST", "/api/v1/endpoint-update/releases/" + releaseID("1.0.2") + "/halt", "{}"},
		{"PUT", "/api/v1/devices/" + late + "/update-ring", `{"ring":"canary"}`},
	}
	for _, call := range refusals {
		if w := kit.bearer(kit.grant.Secret, call.method, call.path, call.body, ""); w.Code != 401 {
			t.Errorf("revoked grant %s %s: %d", call.method, call.path, w.Code)
		}
	}
	for _, lost := range kit.lostOwnerGrants() {
		for _, call := range refusals {
			if w := kit.bearer(lost.Secret, call.method, call.path, call.body, ""); w.Code != 403 {
				t.Errorf("grant whose issuer lost the Owner role %s %s: %d, want 403", call.method, call.path, w.Code)
			}
		}
	}
	kit.unchanged(before)
}
