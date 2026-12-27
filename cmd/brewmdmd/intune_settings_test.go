package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
)

const intuneSettingsPath = "/api/v1/settings/intune"

type intuneFixtureTransport struct {
	fallback   http.RoundTripper
	credential string
	tenant     string
	reads      int
}

func (f *intuneFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, ""
	switch r.URL.Host {
	case "login.microsoftonline.com":
		if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.URL.Path != "/"+f.tenant+"/oauth2/v2.0/token" || r.Form.Get("client_secret") != f.credential {
			status = http.StatusUnauthorized
		} else {
			body = `{"access_token":"fixture-access","token_type":"Bearer"}`
		}
	case "graph.microsoft.com":
		f.reads++
		if r.Method != http.MethodGet || r.URL.Path != "/v1.0/deviceManagement/managedDevices" || r.Header.Get("Authorization") != "Bearer fixture-access" {
			status = http.StatusForbidden
		} else {
			body = `{"value":[{"id":"fixture-device","deviceName":"Fixture Mac","serialNumber":"FIXTURE01","model":"Mac15,6","operatingSystem":"macOS","osVersion":"26.1","complianceState":"noncompliant"}]}`
		}
	default:
		return f.fallback.RoundTrip(r)
	}
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestIntuneSettingsComposeSavedConnectionAfterRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	client := idp.server.Client()
	fixture := &intuneFixtureTransport{fallback: client.Transport, tenant: uuid.NewString(), credential: "fixture-first"}
	client.Transport = fixture
	t.Cleanup(func() { client.Transport = fixture.fallback })
	environment := servingEnvironment(idp.server.URL)
	start := func() *firstOwnerConsole { return startFirstOwnerConsole(ctx, t, harness, idp, environment) }
	console := start()
	owner := console.signIn(oidcOnlySubject)
	read := func() intuneSettingsAnswer {
		t.Helper()
		var out intuneSettingsAnswer
		response := console.browserRequest(owner, http.MethodGet, intuneSettingsPath, "")
		if strings.Contains(response.Body.String(), fixture.credential) {
			t.Fatal("settings response exposed the credential")
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out) != nil {
			t.Fatalf("read settings: HTTP %d", response.Code)
		}
		return out
	}
	clientID := uuid.NewString()
	saveBody := func(expected string) string {
		return `{"expectedConnectionId":` + expected + `,"tenantId":"` + fixture.tenant + `","clientId":"` + clientID + `","cadenceSeconds":7200,"clientSecret":"` + fixture.credential + `"}`
	}
	if got := read().State; got != "disconnected" {
		t.Fatalf("initial state = %s", got)
	}
	if code := console.call(owner, http.MethodPut, intuneSettingsPath, saveBody("null"), nil); code != http.StatusForbidden {
		t.Fatalf("save without step-up: HTTP %d", code)
	}
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	mutate := func(body string) {
		t.Helper()
		if code := console.call(owner, http.MethodPut, intuneSettingsPath, body, nil); code != http.StatusOK {
			t.Fatalf("save settings: HTTP %d", code)
		}
	}
	mutate(saveBody("null"))
	first := read()
	if first.State != "restart-required" || fixture.reads != 0 || first.CadenceSeconds != 7200 {
		t.Fatalf("saved connection before restart = %+v; Graph reads = %d", first, fixture.reads)
	}
	restart := func() {
		console.stop()
		console = start()
	}
	sync := func() {
		t.Helper()
		runtime := console.waveFour.intuneRuntime
		if runtime.schedule == nil || runtime.schedule.Cadence != 2*time.Hour {
			t.Fatal("saved cadence did not reach the production schedule")
		}
		if err := runtime.task.Run(ctx, uuid.NewString(), 1); err != nil {
			t.Fatal(err)
		}
	}
	endpoint := uuid.New()
	facts := []byte(`{"hashRevision":"brewmdm.device-facts/v1","collectedAt":"2026-10-01T12:00:00Z","operatingSystem":{"name":"macOS","version":"26.1","build":"25B78"},"hardware":{"modelIdentifier":"Mac15,6","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"FIXTURE01"},"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null}}`)
	digest := sha256.Sum256(facts)
	sql := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	sql(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
VALUES ($1, 'Fixture Mac', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, endpoint)
	sql(`WITH inserted AS (
INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
VALUES (gen_random_uuid(), $1, '2026-10-01T12:00:00Z', clock_timestamp(), $2, $3::jsonb)
RETURNING device_id, id, collected_at, accepted_at)
INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) SELECT * FROM inserted`, endpoint, digest[:], facts)
	sql(`INSERT INTO external_device_metadata_owner_bindings
(id, provider_configuration_id, external_device_id, endpoint_id, revision, state, created_at)
VALUES (gen_random_uuid(), $1, 'fixture-device', $2, 1, 'active', clock_timestamp())`, first.ProviderID, endpoint)
	deviceView := func(provider string) externaldevicemetadata.DeviceMetadataView {
		t.Helper()
		var out externaldevicemetadata.DeviceMetadataView
		path := "/api/v1/devices/" + endpoint.String() + "/external-device-metadata?providerConfigurationId=" + provider
		if code := console.call(owner, http.MethodGet, path, "", &out); code != http.StatusOK {
			t.Fatalf("read external facts: HTTP %d", code)
		}
		return out
	}
	restart()
	sync()
	if got := read(); got.State != "current" || got.LastSuccessfulAt == nil || fixture.reads != 1 {
		t.Fatalf("first sync = %+v; Graph reads = %d", got, fixture.reads)
	}
	devicesPath := func(provider string) string {
		return "/api/v1/external-device-metadata/providers/" + provider + "/devices"
	}
	items := func(provider string) string {
		t.Helper()
		response := console.browserRequest(owner, http.MethodGet, devicesPath(provider), "")
		if response.Code != http.StatusOK {
			t.Fatalf("read provider records: HTTP %d", response.Code)
		}
		return response.Body.String()
	}
	if !strings.Contains(items(first.ProviderID), "fixture-device") {
		t.Fatal("production inventory did not reach the fleet read")
	}
	original := deviceView(first.ProviderID)
	if original.External == nil || original.Correlation == nil || original.Correlation.Status != externaldevicemetadata.CorrelationVerified {
		t.Fatal("the fixture connection's observation and binding did not reach the device read")
	}
	fixture.credential = "fixture-rotated"
	mutate(saveBody(`"` + first.ConnectionID + `"`))
	rotated := read()
	if rotated.ProviderID != first.ProviderID || rotated.ConnectionID == first.ConnectionID || rotated.LastSuccessfulAt != nil || strings.Contains(items(first.ProviderID), "fixture-device") {
		t.Fatalf("rotation retained the previous credential's result: %+v", rotated)
	}
	sync()
	if fixture.reads != 1 {
		t.Fatal("superseded worker read from Graph")
	}
	// A retained pointer alone is not proof of currentness. Put the old
	// pointer back and add a newer legacy receipt with no connection ID.
	sql(`UPDATE external_device_metadata_provider_configurations SET current_snapshot_id = $1 WHERE id = $2`, original.External.Record.SnapshotID, first.ProviderID)
	sql(`INSERT INTO external_device_metadata_sync_runs (id, provider_configuration_id, started_at, finished_at, outcome, failure_class)
VALUES (gen_random_uuid(), $1, clock_timestamp(), clock_timestamp(), 'failed', 'legacy-fixture')`, first.ProviderID)
	restart()
	if got := read(); got.State != "awaiting-sync" || got.LastSuccessfulAt != nil || got.FailureClass != nil || deviceView(first.ProviderID).External != nil {
		t.Fatalf("retained or untagged results presented as current: %+v", got)
	}
	sync()
	if fixture.reads != 2 || read().State != "current" {
		t.Fatal("restart did not use the rotated credential")
	}
	mutate(`{"expectedConnectionId":"` + rotated.ConnectionID + `","disconnect":true}`)
	sync()
	if got := read(); got.State != "disconnected" || got.LastSuccessfulAt != nil || fixture.reads != 2 {
		t.Fatalf("disconnect = %+v; Graph reads = %d", got, fixture.reads)
	}
	mutate(saveBody("null"))
	reconnected := read()
	if reconnected.ProviderID != first.ProviderID || reconnected.ConnectionID == rotated.ConnectionID || reconnected.LastSuccessfulAt != nil {
		t.Fatalf("reconnect must keep the provider but not the old sync: %+v", reconnected)
	}
	fixture.tenant = uuid.NewString()
	mutate(saveBody(`"` + reconnected.ConnectionID + `"`))
	second := read()
	if second.ProviderID == first.ProviderID || second.LastSuccessfulAt != nil {
		t.Fatalf("a different tenant inherited an earlier tenant's result: %+v", second)
	}
	if code := console.call(owner, http.MethodGet, devicesPath(first.ProviderID), "", nil); code != http.StatusNotFound {
		t.Fatalf("inactive tenant records are still served: HTTP %d", code)
	}
	restart()
	sync()
	if got := deviceView(second.ProviderID); got.Correlation == nil || got.Correlation.Status != externaldevicemetadata.CorrelationHigh {
		t.Fatal("the later tenant did not correlate independently of the earlier tenant's verified binding")
	}
	lastSuccess := read().LastSuccessfulAt
	if lastSuccess == nil {
		t.Fatal("missing successful sync time")
	}
	fixture.credential = "fixture-provider-now-rejects-saved-credential"
	if err := console.waveFour.intuneRuntime.task.Run(ctx, uuid.NewString(), 1); err == nil {
		t.Fatal("rejected credential did not fail the sync")
	}
	if got := read(); got.State != "failed" || got.FailureClass == nil || *got.FailureClass != "credential-rejected" || got.LastSuccessfulAt == nil {
		t.Fatalf("actionable failure status = %+v", got)
	}
	got := deviceView(second.ProviderID)
	if got.External == nil || got.External.Record.ComplianceState == nil || *got.External.Record.ComplianceState != "noncompliant" || got.Provider.LastSuccessfulAt == nil || !got.Provider.LastSuccessfulAt.Equal(*lastSuccess) || !got.External.ObservedAt.Equal(*lastSuccess) {
		t.Fatal("provider outage changed the successful compliance observation or its time")
	}

	// An envelope from another Settings consumer is not an Intune credential,
	// even when sealed for the same public UUID under the same instance DEK.
	foreign, err := console.waveFour.endpointSecretCipher.Seal(ctx, second.ConnectionID, []byte(fixture.credential))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(foreign)
	if err != nil {
		t.Fatal(err)
	}
	sql(`UPDATE external_device_metadata_provider_configurations SET sealed_credential=$2 WHERE id=$1`, second.ProviderID, encoded)
	before := fixture.reads
	if err := console.waveFour.intuneRuntime.task.Run(ctx, uuid.NewString(), 1); err == nil {
		t.Fatal("accepted a foreign credential envelope")
	}
	if got := read(); got.FailureClass == nil || *got.FailureClass != "credential-unavailable" || fixture.reads != before {
		t.Fatal("foreign envelope reached the provider or had the wrong failure receipt")
	}

	const staff, reader = "fixture-intune-admin", "fixture-intune-auditor"
	seedConsoleRole(t, harness.ApplicationPool(), "admin", staff)
	seedConsoleRole(t, harness.ApplicationPool(), "auditor", reader)
	admin, auditor := console.signIn(staff), console.signIn(reader)
	console.confirmIdentityProvider(auditor, reader)
	console.endStepUp(admin)
	fixture.credential = "fixture-replacement"
	replace := saveBody(`"` + second.ConnectionID + `"`)
	for reason, account := range map[string]consoleAccount{"confirmed Auditor": auditor, "unconfirmed Admin": admin} {
		if code := console.call(account, http.MethodPut, intuneSettingsPath, replace, nil); code != http.StatusForbidden || read().ConnectionID != second.ConnectionID {
			t.Fatalf("%s should not replace the connection: HTTP %d", reason, code)
		}
	}
	console.confirmIdentityProvider(admin, staff)
	if code := console.call(admin, http.MethodPut, intuneSettingsPath, replace, nil); code != http.StatusOK {
		t.Fatalf("confirmed Admin replacement: HTTP %d", code)
	}
	if got := read(); got.State != "restart-required" || got.ProviderID != second.ProviderID || got.ConnectionID == "" || got.ConnectionID == second.ConnectionID || fixture.reads != before {
		t.Fatal("Admin replacement did not persist a new connection without contacting Graph")
	}
}

type intuneSettingsAnswer struct {
	State            string     `json:"state"`
	ProviderID       string     `json:"providerId"`
	ConnectionID     string     `json:"connectionId"`
	CadenceSeconds   int        `json:"cadenceSeconds"`
	LastSuccessfulAt *time.Time `json:"lastSuccessfulAt"`
	FailureClass     *string    `json:"failureClass"`
}
