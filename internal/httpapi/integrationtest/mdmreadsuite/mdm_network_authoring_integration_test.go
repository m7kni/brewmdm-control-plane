package mdmreadsuite

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const fixtureNetworkRelay = `{"VisibleName":"Example relay","Relays":[{"HTTP2RelayURL":"https://relay.example.test/"}],"MatchDomains":["example.test"]}`

// This assay covers credential-free examples only. It does not establish
// credential custody, provider-specific dictionaries, or device application.
func TestMDMNetworkCredentialFreeAuthoringMountedRoute(t *testing.T) {
	t.Parallel()
	harness := startMDMDeclarationSyncHarness(t)
	ctx := context.Background()
	identity := seedMountedSyncIdentity(ctx, t, harness, 0, struct {
		name       string
		role       string
		stale      bool
		disabled   bool
		unproved   bool
		wrongScope bool
		want       int
	}{name: "network owner", role: "owner"})
	service := declarative.NewOperatorService(harness.ApplicationPool(), audit.NewPostgresAppender(), false)
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeclarationRoutes(router, httpapi.MDMDeclarationRoutesConfig{
		Sessions: auth.NewStore(harness.ApplicationPool()), Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	if err := declarative.NewPostgresEngine(harness.ApplicationPool(), false).Enable(ctx, identity.enrolment, identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	// Constructed nonsecret fixtures from apple/device-management 09f249a,
	// declarative/declarations/configurations/{network.dns-settings.yaml,
	// network.dns-proxy.yaml, network.relay.yaml, webcontent-filter.plugin.yaml}.
	// These are not recorded or live device observations.
	cases := []struct{ name, declarationType, payload string }{
		{"dns-settings", "com.apple.configuration.network.dns-settings", `{"VisibleName":"Example encrypted DNS","DNSSettings":{"DNSProtocol":"HTTPS","ServerURL":"https://dns.example.test/dns-query"}}`},
		{"dns-proxy", "com.apple.configuration.network.dns-proxy", `{"VisibleName":"Example DNS proxy","AppBundleIdentifier":"com.example.dnsproxy","ProviderComposedIdentifier":"com.example.dnsproxy.extension"}`},
		{"relay", "com.apple.configuration.network.relay", fixtureNetworkRelay},
		{"content-filter", "com.apple.configuration.webcontent-filter.plugin", `{"VisibleName":"Example socket filter","PluginBundleID":"com.example.filter","Filter":{"Sockets":{"Enabled":true,"ProviderComposedIdentifier":"com.example.filter.extension {anchor apple generic}"}}}`},
	}
	// The shared fixture is macOS 26: all four declarations must be refused
	// below Apple's pinned 27.0 floor, before any revision is persisted.
	for _, candidate := range cases {
		body, err := json.Marshal(map[string]any{"class": "configuration", "type": candidate.declarationType, "identifier": "com.example.network." + candidate.name, "payload": base64.StdEncoding.EncodeToString([]byte(candidate.payload)), "enrolmentIds": []string{identity.enrolment.String()}})
		if err != nil {
			t.Fatal(err)
		}
		request := mountedSyncRequest(identity)
		request.URL.Path = "/api/v1/mdm/declarations"
		request.Body = io.NopCloser(strings.NewReader(string(body)))
		request.ContentLength = int64(len(body))
		request.Header.Set("Idempotency-Key", "network-floor-"+candidate.name)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s below-floor status=%d body=%s, want 400", candidate.name, response.Code, response.Body)
		}
	}
	var refusedRevisions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_revisions`).Scan(&refusedRevisions); err != nil {
		t.Fatal(err)
	}
	if refusedRevisions != 0 {
		t.Fatalf("below-floor requests persisted %d revisions", refusedRevisions)
	}
	seedNetworkAuthoringCapabilities(ctx, t, harness, identity.enrolment)
	for _, candidate := range cases {
		t.Run(candidate.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"class": "configuration", "type": candidate.declarationType, "identifier": "com.example.network." + candidate.name, "payload": base64.StdEncoding.EncodeToString([]byte(candidate.payload)), "enrolmentIds": []string{identity.enrolment.String()}})
			if err != nil {
				t.Fatal(err)
			}
			request := mountedSyncRequest(identity)
			request.URL.Path = "/api/v1/mdm/declarations"
			request.Body = io.NopCloser(strings.NewReader(string(body)))
			request.ContentLength = int64(len(body))
			request.Header.Set("Idempotency-Key", "network-authoring-"+candidate.name)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("save status=%d body=%s, want 200", response.Code, response.Body)
			}
			var stored, manifest []byte
			var storedType, revisionToken string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declaration.declaration_type, revision.payload, revision.server_token FROM mdm_declarations declaration JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id WHERE declaration.identifier=$1`, "com.example.network."+candidate.name).Scan(&storedType, &stored, &revisionToken); err != nil {
				t.Fatal(err)
			}
			if storedType != candidate.declarationType {
				t.Fatalf("persisted declaration type=%s, want %s", storedType, candidate.declarationType)
			}
			var expected, actual any
			if err := json.Unmarshal([]byte(candidate.payload), &expected); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(stored, &actual); err != nil {
				t.Fatal(err)
			}
			expectedJSON, _ := json.Marshal(expected)
			actualJSON, _ := json.Marshal(actual)
			if string(actualJSON) != string(expectedJSON) {
				t.Fatalf("persisted payload=%s, want %s", actualJSON, expectedJSON)
			}
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, identity.enrolment).Scan(&manifest); err != nil {
				t.Fatal(err)
			}
			var snapshot declarative.Manifest
			if err := json.Unmarshal(manifest, &snapshot); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, item := range snapshot.Declarations.Configurations {
				if item.Identifier == "com.example.network."+candidate.name {
					if item.ServerToken == "" || item.ServerToken != revisionToken {
						t.Fatal("assigned manifest server token is empty or differs from the persisted current revision token")
					}
					found = true
				}
			}
			if !found {
				t.Fatalf("assigned declaration absent from persisted manifest: %s", manifest)
			}
		})
	}
}

func seedNetworkAuthoringCapabilities(ctx context.Context, t *testing.T, harness *testdb.Harness, enrolment uuid.UUID) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0',authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.network.dns-settings","com.apple.configuration.network.dns-proxy","com.apple.configuration.network.relay","com.apple.configuration.webcontent-filter.plugin"]}}}'::jsonb WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`, enrolment); err != nil {
		t.Fatal(err)
	}
}
