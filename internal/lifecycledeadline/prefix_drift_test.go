package lifecycledeadline

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedPrefixHead gives a device a current facts head whose JSONB document is
// the given value. The classifier reads only the head, so this isolates it
// from ingress; the ingress path is proven in internal/devicefacts.
func seedPrefixHead(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, facts string) string {
	t.Helper()
	observationID := uuid.NewString()
	digest := sha256.Sum256([]byte(observationID))
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),$3,$4::jsonb)`, observationID, deviceID, digest[:], facts); err != nil {
		t.Fatalf("seed facts: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM device_fact_observations WHERE id=$1
		ON CONFLICT (device_id) DO UPDATE SET observation_id=EXCLUDED.observation_id, collected_at=EXCLUDED.collected_at, accepted_at=EXCLUDED.accepted_at`, observationID); err != nil {
		t.Fatalf("seed head: %v", err)
	}
	return observationID
}

func v2WithPair(pair string) string {
	document := `{"hashRevision":"brewmdm.device-facts/v2","hardware":{"architecture":"arm64"}`
	if pair != "" {
		document += `,"homebrewPrefixObservations":` + pair
	}
	return document + "}"
}

func TestPrefixDriftClassifiesOnlyCurrentDeterminateDualPrefixAsAffected(t *testing.T) {
	harness := startLifecycleDeadlineSchema(t)
	ctx := context.Background()
	owner := seedLifecycleDeadlineSession(ctx, t, harness)
	ids := map[string]string{}
	// Match the Mac v4 wire shape, with no Command Line Tools installed.
	const macV4 = `{
		"hashRevision":"brewmdm.device-facts/v4","platform":"macos","collectedAt":"2030-01-02T12:00:00Z",
		"operatingSystem":{"name":"macOS","version":"27.0.0","build":"26A100"},
		"hardware":{"modelIdentifier":null,"marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":null},
		"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},
		"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null},
		"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"},
		"commandLineTools":{"state":"not-installed","version":null,"path":null}
	}`
	cases := map[string]string{
		"a-dual":             v2WithPair(`{"optHomebrew":"present","usrLocal":"present"}`),
		"b-native-only":      v2WithPair(`{"optHomebrew":"present","usrLocal":"absent"}`),
		"c-undetermined":     v2WithPair(`{"optHomebrew":"present","usrLocal":"undetermined"}`),
		"d-omitted":          v2WithPair(""),
		"e-v1":               `{"hashRevision":"brewmdm.device-facts/v1","hardware":{"architecture":"arm64"}}`,
		"f-malformed":        v2WithPair(`{"optHomebrew":"present","usrLocal":"present","extra":"present"}`),
		"g-v1-labelled-pair": `{"hashRevision":"brewmdm.device-facts/v1","homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}}`,
		"h-wrong-type":       v2WithPair(`{"optHomebrew":true,"usrLocal":"present"}`),
		"i-stale-dual":       v2WithPair(`{"optHomebrew":"present","usrLocal":"present"}`),
		"j-future-dual":      v2WithPair(`{"optHomebrew":"present","usrLocal":"present"}`),
		"m-scalar-pair":      v2WithPair(`"present"`),
		"n-mac-v3":           `{"hashRevision":"brewmdm.device-facts/v3","platform":"macos","homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}}`,
		"o-mac-v4":           macV4,
		"p-v4-linux-facts":   strings.Replace(macV4, `"platform":"macos"`, `"platform":"linux"`, 1),
		"q-unknown-revision": strings.Replace(macV4, `brewmdm.device-facts/v4`, `brewmdm.device-facts/v4-unknown`, 1),
		"r-v4-extra-member":  strings.Replace(macV4, `"usrLocal":"present"`, `"usrLocal":"present","extra":"present"`, 1),
		"s-v4-stale":         macV4,
		"t-v4-linux-device":  macV4,
	}
	observations := map[string]string{}
	for name, facts := range cases {
		ids[name] = seedLifecycleDeadlineDevice(ctx, t, harness, owner.UserID, name, "", false)
		observations[name] = seedPrefixHead(ctx, t, harness, ids[name], facts)
	}
	ids["k-no-head"] = seedLifecycleDeadlineDevice(ctx, t, harness, owner.UserID, "k-no-head", "", false)
	revoked := seedLifecycleDeadlineDevice(ctx, t, harness, owner.UserID, "l-revoked-dual", "", false)
	seedPrefixHead(ctx, t, harness, revoked, v2WithPair(`{"optHomebrew":"present","usrLocal":"present"}`))
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked' WHERE id = $1`, revoked); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform = 'linux', homebrew_prefix = '/home/linuxbrew/.linuxbrew' WHERE id = $1`, ids["t-v4-linux-device"]); err != nil {
		t.Fatal(err)
	}

	tx, err := harness.MigrationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE endpoint_liveness_runtime_policy SET stale_after = interval '1 hour', revision = revision + 1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	for name, offset := range map[string]string{
		"i-stale-dual": "-1 hour -1 microsecond", "j-future-dual": "1 microsecond", "s-v4-stale": "-1 hour -1 microsecond",
	} {
		for _, table := range []string{"device_fact_observations", "device_fact_heads"} {
			if _, err := tx.Exec(ctx, `UPDATE `+table+` SET collected_at = transaction_timestamp() + $2::interval WHERE device_id = $1`, ids[name], offset); err != nil {
				t.Fatal(err)
			}
		}
	}
	snapshot, err := evaluate(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	drift, err := NewService(harness.ApplicationPool(), 20).prefixDrift(ctx, tx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if drift.Status != "supported" || drift.Truncated || !drift.EvaluatedAt.Equal(snapshot.evaluatedAt) || !drift.StaleCutoff.Equal(snapshot.staleCutoff) || drift.PolicyRevision != snapshot.revision {
		t.Fatalf("prefix drift = %#v", drift)
	}
	wantAffected := []string{"a-dual", "n-mac-v3", "o-mac-v4"}
	if len(drift.AffectedDevices) != len(wantAffected) {
		t.Fatalf("affected = %#v, want %v", drift.AffectedDevices, wantAffected)
	}
	for index, name := range wantAffected {
		row := drift.AffectedDevices[index]
		if row.ID != ids[name] || row.Observation == nil || row.Observation.ObservationID != observations[name] || row.Observation.Freshness != "current" {
			t.Fatalf("affected[%d] = %#v, want current %s head", index, row, name)
		}
		if pair := row.Observation.HomebrewPrefixObservations; pair == nil || *pair != (PrefixObservations{OptHomebrew: "present", UsrLocal: "present"}) {
			t.Fatalf("%s dual-prefix pair not retained: %#v", name, row.Observation)
		}
	}
	wantUnknown := []string{
		"c-undetermined", "d-omitted", "e-v1", "f-malformed", "g-v1-labelled-pair", "h-wrong-type", "i-stale-dual", "j-future-dual", "k-no-head", "m-scalar-pair",
		"p-v4-linux-facts", "q-unknown-revision", "r-v4-extra-member", "s-v4-stale",
	}
	if len(drift.UnknownDevices) != len(wantUnknown) {
		t.Fatalf("unknown = %#v, want %v", drift.UnknownDevices, wantUnknown)
	}
	for index, name := range wantUnknown {
		row := drift.UnknownDevices[index]
		if row.ID != ids[name] {
			t.Fatalf("unknown[%d] = %#v, want %s", index, row, name)
		}
		switch name {
		case "k-no-head":
			if row.Observation != nil {
				t.Fatalf("no-head row has an observation: %#v", row)
			}
			continue
		case "c-undetermined":
			if pair := row.Observation.HomebrewPrefixObservations; pair == nil || pair.UsrLocal != "undetermined" {
				t.Fatalf("undetermined pair not retained: %#v", row.Observation)
			}
		case "s-v4-stale":
			if pair := row.Observation.HomebrewPrefixObservations; pair == nil || *pair != (PrefixObservations{OptHomebrew: "present", UsrLocal: "present"}) {
				t.Fatalf("stale v4 pair not retained as cached evidence: %#v", row.Observation)
			}
		case "d-omitted", "e-v1", "f-malformed", "g-v1-labelled-pair", "h-wrong-type", "m-scalar-pair", "p-v4-linux-facts", "q-unknown-revision", "r-v4-extra-member":
			if row.Observation.HomebrewPrefixObservations != nil {
				t.Fatalf("%s exposed a pair: %#v", name, row.Observation)
			}
		}
		wantFreshness := map[string]string{"i-stale-dual": "stale", "j-future-dual": "future", "s-v4-stale": "stale"}[name]
		if wantFreshness == "" {
			wantFreshness = "current"
		}
		if row.Observation.Freshness != wantFreshness || row.Observation.ObservationID != observations[name] {
			t.Fatalf("%s observation = %#v, want freshness %s", name, row.Observation, wantFreshness)
		}
	}

	// Affected and unknown rows are bounded independently, so a long unknown
	// list cannot hide affected evidence behind one shared page.
	small, err := NewService(harness.ApplicationPool(), 1).prefixDrift(ctx, tx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !small.Truncated || len(small.AffectedDevices) != 1 || small.AffectedDevices[0].ID != ids["a-dual"] || len(small.UnknownDevices) != 1 {
		t.Fatalf("bounded prefix drift = %#v", small)
	}
}
