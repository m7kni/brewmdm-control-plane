package externaldevicemetadatadb

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Mixed Mac revisions must still project into correlation together.
func TestListCurrentAgentEndpointFactsReadsMacHeads(t *testing.T) {
	ctx := context.Background()
	// Keep the unclassified v1 and v2 rows in the same database as the v3 row.
	harness := testdb.StartWithSchema(t, fingerprinttest.EndpointPlatformBindingPredecessor(t))
	common := `"collectedAt":"2026-10-01T12:00:00Z","operatingSystem":{"name":"macOS","version":"26.1","build":"25B78"},` +
		`"hardware":{"modelIdentifier":"Mac15,6","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"%s"},` +
		`"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},` +
		`"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null}`
	documents := []struct {
		serial, template, platform, prefix string
	}{
		{serial: "V1SERIAL", template: `{"hashRevision":"brewmdm.device-facts/v1",` + common + `}`},
		{serial: "V2SERIAL", template: `{"hashRevision":"brewmdm.device-facts/v2",` + common + `,"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}}`},
		{serial: "V3SERIAL", platform: "macos", prefix: "/opt/homebrew", template: `{"hashRevision":"brewmdm.device-facts/v3","platform":"macos",` + common + `}`},
	}
	want := map[uuid.UUID]string{}
	for _, fixture := range documents {
		deviceID, observationID := uuid.New(), uuid.New()
		document := []byte(fmt.Sprintf(fixture.template, fixture.serial))
		digest := sha256.Sum256(document)
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', gen_random_uuid(), clock_timestamp(), NULLIF($3,''), NULLIF($4,''))`, deviceID, fixture.serial, fixture.platform, fixture.prefix); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts) VALUES ($1, $2, '2026-10-01T12:00:00Z', clock_timestamp(), $3, $4::jsonb)`, observationID, deviceID, digest[:], document); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) SELECT device_id, id, collected_at, accepted_at FROM device_fact_observations WHERE id = $1`, observationID); err != nil {
			t.Fatal(err)
		}
		want[deviceID] = fixture.serial
	}
	endpoints, err := New(harness.ApplicationPool()).ListCurrentAgentEndpointFacts(ctx)
	if err != nil || len(endpoints) != len(want) {
		t.Fatalf("ListCurrentAgentEndpointFacts() = %#v, %v", endpoints, err)
	}
	for _, endpoint := range endpoints {
		if endpoint.SerialNumber == nil || *endpoint.SerialNumber != want[endpoint.EndpointID] {
			t.Fatalf("endpoint facts = %#v, want serial %q", endpoint, want[endpoint.EndpointID])
		}
	}
}
