package deviceread

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeviceReadsSharedMembersFromMacFactsHeads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	v2 := `{"hashRevision":"brewmdm.device-facts/v2","collectedAt":"2026-10-01T12:00:00Z","operatingSystem":{"name":"macOS","version":"26.1","build":"25B78"},` +
		`"hardware":{"modelIdentifier":"Mac15,6","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"SERIAL"},` +
		`"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},` +
		`"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null,"daemonPrivacyGrants":{"fullDiskAccess":"granted","appManagement":"denied"}},` +
		`"configurationProfiles":[{"identifier":"test.example.profile","uuid":"11111111-1111-4111-8111-111111111111","displayName":null,"organization":null,"installedAt":null,"scope":"device"}],` +
		`"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}}`
	v3 := strings.Replace(v2, `"brewmdm.device-facts/v2"`, `"brewmdm.device-facts/v3","platform":"macos"`, 1)
	for _, fixture := range []struct {
		name, facts      string
		platform, prefix any
		start            func(*testing.T) *testdb.Harness
	}{
		{name: "legacy-v2", facts: v2, start: func(t *testing.T) *testdb.Harness {
			return testdb.StartWithSchema(t, fingerprinttest.EndpointPlatformBindingPredecessor(t))
		}},
		{name: "mac-v3", facts: v3, platform: "macos", prefix: "/opt/homebrew", start: startDeviceReadHarness},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			t.Parallel()
			harness := fixture.start(t)
			userID, sessionID := seedDeviceReadSession(ctx, t, harness)
			deviceID, observationID := uuid.New(), uuid.New()
			db := harness.ApplicationPool()
			if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', clock_timestamp(), $3, $4, $5)`, deviceID, fixture.name, userID, fixture.platform, fixture.prefix); err != nil {
				t.Fatalf("seed endpoint: %v", err)
			}
			if _, err := db.Exec(ctx, `INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts) VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, $4::jsonb)`, observationID, deviceID, bytes.Repeat([]byte{0x78}, 32), fixture.facts); err != nil {
				t.Fatalf("seed observation: %v", err)
			}
			if _, err := db.Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, deviceID, observationID); err != nil {
				t.Fatalf("seed fact head: %v", err)
			}
			service, err := NewService(db, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
			if err != nil {
				t.Fatal(err)
			}
			view, err := service.Device(ctx, auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}, deviceID.String())
			if err != nil {
				t.Fatalf("Device() error = %v", err)
			}
			if view.Agent == nil || view.Agent.ObservationID != observationID.String() || view.Agent.PrivacyGrants.FullDiskAccess == nil || *view.Agent.PrivacyGrants.FullDiskAccess != "granted" {
				t.Fatalf("Device().Agent = %#v", view.Agent)
			}
			if profiles := view.Agent.Profiles; profiles.Status != ProfileCollectionObserved || len(profiles.Items) != 1 || profiles.Items[0].Identifier != "test.example.profile" {
				t.Fatalf("Device().Agent.Profiles = %#v", profiles)
			}
			var unchanged bool
			if err := db.QueryRow(ctx, `SELECT facts = $2::jsonb FROM device_fact_observations WHERE id = $1`, observationID, fixture.facts).Scan(&unchanged); err != nil || !unchanged {
				t.Fatalf("stored facts were not preserved: unchanged=%t, err=%v", unchanged, err)
			}
		})
	}
}
