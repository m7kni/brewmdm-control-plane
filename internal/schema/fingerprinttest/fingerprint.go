// Package fingerprinttest holds the migration fingerprint proof shared by
// internal/schema and its shard packages.
//
// TestMigrationFingerprintsPreserveStructureAndCustody walks every migration
// step twice (immediate and to-final). Run as one test binary that walk outgrew
// the per-package test watchdog, so pairs of steps are dealt round-robin across
// Shards packages under shards/. Each shard is its own test binary with its own
// PostgreSQL container. TestShardPackagesCoverEveryStep checks the static
// wiring that makes them cover every step exactly once: the shard packages on
// disk are exactly shard00..shard(Shards-1), each holds only unconstrained
// _test.go files whose sole statement in the fingerprint test is
// RunShard(t, <own index>), and ShardOf deals every current step to one shard
// in range. It does not observe the runs themselves. Do not drop a shard
// package: raise Shards and add one.
package fingerprinttest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"testing"

	"github.com/google/uuid"
	migrations "github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Shards is the number of shard packages under shards/ that split the
// fingerprint walk. Each must call RunShard with its own index.
const Shards = 12

// ShardOf keeps adjacent pairs together so the first step's fresh control
// can share a sealed template with the second step's baseline. Round-robin
// still spreads the expensive early to-final walks across the packages.
func ShardOf(index int) int {
	return (index / 2) % Shards
}

// RunShard runs the immediate and to-final fingerprint proofs for every
// migration step ShardOf assigns to shard, with the same assertions the
// unsharded test made.
func RunShard(t *testing.T, shard int) {
	if shard < 0 || shard >= Shards {
		t.Fatalf("fingerprint shard %d outside [0, %d)", shard, Shards)
	}
	ctx := context.Background()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load current schema: %v", err)
	}
	if len(current.Steps) == 0 {
		t.Fatal("current schema has no migration steps")
	}

	// A fresh install of the final shape is the catalog control. The fingerprint
	// contains no table data, so it remains comparable with every seeded upgrade.
	var finalFingerprint []byte
	t.Run("control_final", func(t *testing.T) {
		control := testdb.StartEmpty(t)
		Apply(ctx, t, control, current)
		finalFingerprint = CatalogFingerprint(ctx, t, control)
	})

	// Bound parallel database work per shard so PostgreSQL connections and
	// tmpfs usage stay well within the container's limits while exploiting
	// multi-core runners.
	sem := make(chan struct{}, 4)

	owned := 0
	var previousTarget appschema.Source
	var previousClone func(testing.TB) *testdb.Harness
	for index := range current.Steps {
		if ShardOf(index) != shard {
			continue
		}
		owned++
		stepID := current.Steps[index].ID
		fromDigest := current.Steps[index].FromDigest
		baseline, cloneBaseline := previousTarget, previousClone
		if cloneBaseline == nil {
			baseline = SnapshotSource(t, current, index)
			cloneBaseline = testdb.NewSchemaCloner(t, baseline, 2) // immediate and final
		}
		immediateTarget := current
		if index+1 < len(current.Steps) {
			immediateTarget = SnapshotSource(t, current, index+1)
		}
		var cloneTarget func(testing.TB) *testdb.Harness
		if index+1 < len(current.Steps) && ShardOf(index+1) == shard {
			// This fresh control and both walks of the next step, in any order.
			cloneTarget = testdb.NewSchemaCloner(t, immediateTarget, 3)
		}
		previousTarget, previousClone = immediateTarget, cloneTarget

		t.Run("immediate_"+stepID, func(t *testing.T) {
			t.Parallel()
			sem <- struct{}{}
			defer func() { <-sem }()

			// Both paths apply the exact target to an empty database. Only
			// keep a template when another proof will also clone it. The
			// control never comes from a database that ran an upgrade.
			var want []byte
			t.Run("fresh", func(t *testing.T) {
				var fresh *testdb.Harness
				if cloneTarget != nil {
					fresh = cloneTarget(t)
				} else {
					fresh = testdb.StartEmpty(t)
					Apply(ctx, t, fresh, immediateTarget)
				}
				want = CatalogFingerprint(ctx, t, fresh)
			})
			if want == nil {
				t.Fatal("missing fresh control fingerprint")
			}

			upgrade := cloneBaseline(t)
			fixture := seedUpgradeCustody(ctx, t, upgrade, baseline, immediateTarget)
			Apply(ctx, t, upgrade, immediateTarget)
			AssertCustodyAndBindings(ctx, t, upgrade, fixture)
			if got := CatalogFingerprint(ctx, t, upgrade); !bytes.Equal(got, want) {
				t.Fatalf("catalog fingerprint after %s differs from fresh target\n got: %x\nwant: %x", stepID, got, want)
			}
		})

		t.Run("final_"+stepID, func(t *testing.T) {
			t.Parallel()
			sem <- struct{}{}
			defer func() { <-sem }()

			upgrade := cloneBaseline(t)
			fixture := seedUpgradeCustody(ctx, t, upgrade, baseline, current)
			Apply(ctx, t, upgrade, current)
			AssertCustodyAndBindings(ctx, t, upgrade, fixture)
			if got := CatalogFingerprint(ctx, t, upgrade); !bytes.Equal(got, finalFingerprint) {
				t.Fatalf("catalog fingerprint from baseline %s to final differs\n got: %x\nwant: %x", fromDigest, got, finalFingerprint)
			}
		})
	}
	if owned == 0 {
		t.Fatalf("fingerprint shard %d owns no migration step of %d", shard, len(current.Steps))
	}
}

// Apply applies source through the production migration path or fails the test.
func Apply(ctx context.Context, t *testing.T, harness *testdb.Harness, source appschema.Source) {
	t.Helper()
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("apply %s: %v", source.HexDigest(), err)
	}
}

// SnapshotSource constructs historical Source from the stored executable
// bytes. Build must never participate here: rebuilding from today's fragments
// could silently replace the historical bytes the snapshot is intended to hold.
func SnapshotSource(t *testing.T, current appschema.Source, index int) appschema.Source {
	t.Helper()
	step := current.Steps[index]
	raw, err := fs.ReadFile(migrations.Files, path.Join("snapshots", step.FromDigest+".sql.gz"))
	if err != nil {
		t.Fatalf("read snapshot for %s: %v", step.ID, err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("open snapshot for %s: %v", step.ID, err)
	}
	sql, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("expand snapshot for %s: read=%v close=%v", step.ID, readErr, closeErr)
	}
	digest, err := hex.DecodeString(step.FromDigest)
	if err != nil || len(digest) != sha256.Size {
		t.Fatalf("decode snapshot digest for %s: %v", step.ID, err)
	}
	if got := sha256.Sum256(sql); !bytes.Equal(got[:], digest) {
		t.Fatalf("snapshot for %s has digest %x, want %s", step.ID, got, step.FromDigest)
	}
	var historicalDigest [sha256.Size]byte
	copy(historicalDigest[:], digest)
	historical := appschema.Source{SQL: sql, Digest: historicalDigest}
	if index > 0 {
		// current.Steps was already parsed and chain-validated by WithMigrations.
		// Cloning the prefix avoids re-reading and re-hashing every prior step file
		// on every snapshot lookup.
		if current.Steps[index-1].ToDigest != step.FromDigest {
			t.Fatalf("migration chain before %s ends at %s, want %s", step.ID, current.Steps[index-1].ToDigest, step.FromDigest)
		}
		historical.Steps = slices.Clone(current.Steps[:index])
	}
	if got := historical.HexDigest(); got != step.FromDigest {
		t.Fatalf("historical digest before %s = %s, want %s", step.ID, got, step.FromDigest)
	}
	return historical
}

// Fixture is the seeded custody and binding state a migration must preserve.
// Its identifiers are exported so migration-specific tests can extend the seed.
type Fixture struct {
	CustodyID, DeviceEnrolmentID, UserEnrolmentID uuid.UUID
	EndpointID, KeyID, ChallengeID, SessionID     uuid.UUID
	CorrelationID                                 uuid.UUID
	DeviceChannel, UserChannel                    string
	EndpointName                                  string
	rows                                          []rowSnapshot
}

type rowSnapshot struct {
	key          string
	query        string
	args         []any
	want         string
	addedNullKey string
	// Separate owner readback whenever private challenge columns exist.
	privateChallenge string
}

func (row *rowSnapshot) splitChallengeReadback() {
	row.privateChallenge = row.query
	row.query = `SELECT to_jsonb(t)::text FROM (SELECT id,device_id,key_id,challenge_digest,body_digest,
		reader_capabilities,purpose,status,issued_at,expires_at,consumed_at,platform,homebrew_prefix,
		setup_enrolment_id,setup_authentication_generation FROM device_authentication_challenges WHERE id=$1) t`
}

// The standard fixture must have exactly the two private defaults in addition
// to every field the application reads, both before and after an upgrade.
func (row rowSnapshot) assertPrivateChallenge(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	var full, expected string
	if err := harness.MigrationPool().QueryRow(ctx, row.privateChallenge, row.args...).Scan(&full); err != nil {
		t.Fatalf("read private challenge shape: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT ('{"proposal_kind":"standard","reader_occurrence_id":null}'::jsonb || $1::text::jsonb)::text`, row.want).Scan(&expected); err != nil || full != expected {
		t.Fatalf("unexpected private challenge: %v\n got: %s\nwant: %s", err, full, expected)
	}
}

// SeedCustodyAndBindings inserts the custody and binding rows every migration
// must preserve and captures their canonical JSONB form.
func SeedCustodyAndBindings(ctx context.Context, t *testing.T, harness *testdb.Harness) Fixture {
	t.Helper()
	fixture := Fixture{
		CustodyID:         uuid.New(),
		DeviceEnrolmentID: uuid.New(),
		UserEnrolmentID:   uuid.New(),
		EndpointID:        uuid.New(),
		KeyID:             uuid.New(),
		ChallengeID:       uuid.New(),
		SessionID:         uuid.New(),
		CorrelationID:     uuid.New(),
		DeviceChannel:     "migration-fingerprint-device",
		UserChannel:       "migration-fingerprint-user",
		EndpointName:      "migration fingerprint endpoint",
	}
	pull := harness.ApplicationPool()
	if _, err := pull.Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number, model_identifier, operating_system, os_version) VALUES ($1, 'MIGRATION-FINGERPRINT-SERIAL', 'Mac15,6', 'macos', '15.6')`, fixture.DeviceChannel); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}
	if _, err := pull.Exec(ctx, `INSERT INTO mdm_users (user_channel_id, device_channel_id, short_name, long_name) VALUES ($1, $2, 'migration', 'Migration Fingerprint')`, fixture.UserChannel, fixture.DeviceChannel); err != nil {
		t.Fatalf("seed MDM user: %v", err)
	}
	for _, enrolment := range []struct {
		id, normalisedID, userID, kind string
	}{
		{fixture.DeviceEnrolmentID.String(), fixture.DeviceChannel, "", "device"},
		{fixture.UserEnrolmentID.String(), fixture.DeviceChannel + ":" + fixture.UserChannel, fixture.UserChannel, "user"},
	} {
		if _, err := pull.Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, $2, $3, NULLIF($4, ''), $5, 'com.apple.mgmt.migration-fingerprint', 'fingerprint-push', 'f00d', true, 1)`, enrolment.id, enrolment.normalisedID, fixture.DeviceChannel, enrolment.userID, enrolment.kind); err != nil {
			t.Fatalf("seed %s enrolment: %v", enrolment.kind, err)
		}
	}
	if _, err := pull.Exec(ctx, `INSERT INTO mdm_push_custody (custody_id, custody_version, dek_generation, aad_version, key_nonce, key_ciphertext, key_tag, public_key_der, public_key_digest) VALUES ($1, 1, 1, 1, $2, $3, $4, $5, $6)`, fixture.CustodyID, bytes.Repeat([]byte{0x01}, 12), []byte("migration-fingerprint-ciphertext"), bytes.Repeat([]byte{0x02}, 16), []byte("migration-fingerprint-public-key"), bytes.Repeat([]byte{0x03}, 32)); err != nil {
		t.Fatalf("seed push custody: %v", err)
	}
	if _, err := pull.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, fixture.EndpointID, fixture.EndpointName); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := pull.Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, fixture.KeyID, fixture.EndpointID, []byte("migration-fingerprint-key")); err != nil {
		t.Fatalf("seed endpoint key: %v", err)
	}
	if _, err := pull.Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`, fixture.ChallengeID, fixture.EndpointID, fixture.KeyID, []byte("migration-fingerprint-challenge"), []byte("migration-fingerprint-body")); err != nil {
		t.Fatalf("seed endpoint challenge: %v", err)
	}
	if _, err := pull.Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, fixture.SessionID, fixture.EndpointID, fixture.KeyID, fixture.ChallengeID, []byte("migration-fingerprint-token")); err != nil {
		t.Fatalf("seed endpoint session: %v", err)
	}
	if _, err := pull.Exec(ctx, `INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES ($1, $2, $3, 'verified', 'verified', '{"source":"migration-fingerprint"}'::jsonb, $4, clock_timestamp())`, fixture.CorrelationID, fixture.DeviceChannel, fixture.EndpointID, bytes.Repeat([]byte{0x04}, 32)); err != nil {
		t.Fatalf("seed MDM endpoint binding: %v", err)
	}
	fixture.rows = captureRows(ctx, t, harness, fixture)
	return fixture
}

// seedUpgradeCustody expects the null fields introduced by each crossed step.
// The captured keys win, so no pre-existing value is replaced.
func seedUpgradeCustody(ctx context.Context, t *testing.T, harness *testdb.Harness, baseline, target appschema.Source) Fixture {
	t.Helper()
	fixture := SeedCustodyAndBindings(ctx, t, harness)
	crosses := func(id string) bool {
		matches := func(step appschema.Step) bool { return step.ID == id }
		return !slices.ContainsFunc(baseline.Steps, matches) && slices.ContainsFunc(target.Steps, matches)
	}
	if crosses("217") {
		row := fixture.requireRow(t, "device_authentication_challenges/"+fixture.ChallengeID.String())
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		    ('{"setup_enrolment_id":null,"setup_authentication_generation":null}'::jsonb || $1::text::jsonb)::text`, row.want).Scan(&row.want); err != nil {
			t.Fatalf("add expected null setup evidence for %s: %v", row.key, err)
		}
	}
	if crosses("241") {
		row := fixture.requireRow(t, "mdm_agent_device_correlations/"+fixture.CorrelationID.String())
		row.addedNullKey = "authority_epoch"
	}
	if crosses("266") {
		row := fixture.requireRow(t, "device_authentication_challenges/"+fixture.ChallengeID.String())
		// Keep the full old application projection and also compare the complete
		// owner row, including both defaults. Never expose the pin to the app.
		row.splitChallengeReadback()
	}
	return fixture
}

func (fixture Fixture) requireRow(t *testing.T, key string) *rowSnapshot {
	t.Helper()
	i := slices.IndexFunc(fixture.rows, func(row rowSnapshot) bool { return row.key == key })
	if i < 0 {
		t.Fatalf("missing fixture snapshot for %s", key)
	}
	return &fixture.rows[i]
}

func rowFields(t *testing.T, key, snapshot string) map[string]json.RawMessage {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(snapshot), &fields); err != nil || fields == nil {
		t.Fatalf("decode fixture row %s as a JSON object: %v", key, err)
	}
	return fields
}

// captureRows takes canonical JSONB snapshots immediately after inserting
// each fixture row. These rows are all expected to survive byte-for-byte at
// the logical JSON level: a migration may not silently change an omitted
// custody field, relationship, timestamp, ciphertext, or evidence value.
func captureRows(ctx context.Context, t *testing.T, harness *testdb.Harness, fixture Fixture) []rowSnapshot {
	t.Helper()
	pool := harness.ApplicationPool()
	challenge := rowSnapshot{key: "device_authentication_challenges/" + fixture.ChallengeID.String(), query: `SELECT to_jsonb(t)::text FROM device_authentication_challenges t WHERE id = $1`, args: []any{fixture.ChallengeID}}
	// From step 267 the predecessor already includes 266. Inspect the schema,
	// not a failed app read: a missing grant must still fail the proof.
	var paired bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_attribute
		WHERE attrelid='public.device_authentication_challenges'::regclass AND attname='proposal_kind' AND NOT attisdropped)`).Scan(&paired); err != nil {
		t.Fatalf("inspect challenge shape: %v", err)
	}
	if paired {
		challenge.splitChallengeReadback()
	}
	rows := []rowSnapshot{
		// Only 042/043's added columns are excluded. Every pre-existing device
		// column, including the sole retained legacy version, stays in equality.
		{key: "mdm_devices/" + fixture.DeviceChannel, query: `SELECT (to_jsonb(t) - 'platform' - 'model_family' - 'shared_ipad' - 'authentication_generation')::text FROM mdm_devices t WHERE device_channel_id = $1`, args: []any{fixture.DeviceChannel}},
		{key: "mdm_users/" + fixture.UserChannel, query: `SELECT to_jsonb(t)::text FROM mdm_users t WHERE user_channel_id = $1 AND device_channel_id = $2`, args: []any{fixture.UserChannel, fixture.DeviceChannel}},
		{key: "mdm_enrolments/" + fixture.DeviceEnrolmentID.String(), query: `SELECT (to_jsonb(t) - 'ade')::text FROM mdm_enrolments t WHERE id = $1`, args: []any{fixture.DeviceEnrolmentID}},
		{key: "mdm_enrolments/" + fixture.UserEnrolmentID.String(), query: `SELECT (to_jsonb(t) - 'ade')::text FROM mdm_enrolments t WHERE id = $1`, args: []any{fixture.UserEnrolmentID}},
		{key: "mdm_push_custody/" + fixture.CustodyID.String(), query: `SELECT to_jsonb(t)::text FROM mdm_push_custody t WHERE custody_id = $1`, args: []any{fixture.CustodyID}},
		// Migration 015 adds approval-provenance columns. Remove them from the
		// preservation projection because they do not exist in older snapshots;
		// the migration-specific contract separately pins their defaults and
		// constraints. The key custody columns are left out for the same reason:
		// TestEnrolmentCustodyMigration pins their values on an upgraded row.
		{key: "managed_endpoints/" + fixture.EndpointID.String(), query: `SELECT (to_jsonb(t) - 'enrollment_approval_source' - 'enrollment_authorization_use_id' - 'device_identity_custody' - 'device_identity_custody_class')::text FROM managed_endpoints t WHERE id = $1`, args: []any{fixture.EndpointID}},
		{key: "device_keys/" + fixture.KeyID.String(), query: `SELECT to_jsonb(t)::text FROM device_keys t WHERE id = $1`, args: []any{fixture.KeyID}},
		challenge,
		{key: "device_sessions/" + fixture.SessionID.String(), query: `SELECT to_jsonb(t)::text FROM device_sessions t WHERE id = $1`, args: []any{fixture.SessionID}},
		{key: "mdm_agent_device_correlations/" + fixture.CorrelationID.String(), query: `SELECT to_jsonb(t)::text FROM mdm_agent_device_correlations t WHERE id = $1`, args: []any{fixture.CorrelationID}},
	}
	for index := range rows {
		if err := pool.QueryRow(ctx, rows[index].query, rows[index].args...).Scan(&rows[index].want); err != nil {
			t.Fatalf("capture fixture row %s: %v", rows[index].key, err)
		}
		if rows[index].privateChallenge != "" {
			rows[index].assertPrivateChallenge(ctx, t, harness)
		}
	}
	return rows
}

// AssertCustodyAndBindings fails the test if any seeded custody or binding row
// changed after a migration.
func AssertCustodyAndBindings(ctx context.Context, t *testing.T, harness *testdb.Harness, fixture Fixture) {
	t.Helper()
	pool := harness.ApplicationPool()
	for _, row := range fixture.rows {
		var got string
		if err := pool.QueryRow(ctx, row.query, row.args...).Scan(&got); err != nil {
			t.Fatalf("read preserved fixture row %s: %v", row.key, err)
		}
		if row.privateChallenge != "" {
			row.assertPrivateChallenge(ctx, t, harness)
		}
		if row.addedNullKey == "" {
			if got != row.want {
				t.Fatalf("fixture row %s changed\n got: %s\nwant: %s", row.key, got, row.want)
			}
			continue
		}
		// Compare every field of the canonical JSONB row, including the new
		// key. A missing key or non-null value is not equivalent to null.
		wantFields := rowFields(t, row.key, row.want)
		if _, present := wantFields[row.addedNullKey]; !present {
			wantFields[row.addedNullKey] = json.RawMessage("null")
		}
		if !maps.EqualFunc(rowFields(t, row.key, got), wantFields, func(got, want json.RawMessage) bool { return bytes.Equal(got, want) }) {
			t.Fatalf("fixture row %s changed\n got: %s\nwant: %s with missing %s filled by null", row.key, got, row.want, row.addedNullKey)
		}
	}
	// A historical branch may predate 042/043. When present, assert each added
	// column by name without dropping any legacy column from the row proof.
	var addedColumnsValid bool
	if err := pool.QueryRow(ctx, `SELECT
	  (NOT (to_jsonb(d) ? 'platform') OR to_jsonb(d)->'platform' = 'null'::jsonb)
	  AND (NOT (to_jsonb(d) ? 'model_family') OR to_jsonb(d)->'model_family' = 'null'::jsonb)
	  AND (NOT (to_jsonb(d) ? 'authentication_generation') OR to_jsonb(d)->'authentication_generation' = 'null'::jsonb)
	  AND (NOT (to_jsonb(d) ? 'shared_ipad') OR to_jsonb(d)->'shared_ipad' = 'false'::jsonb)
	  AND NOT EXISTS (SELECT 1 FROM mdm_enrolments e WHERE e.device_channel_id=$1
	    AND to_jsonb(e) ? 'ade' AND to_jsonb(e)->'ade' IS DISTINCT FROM 'false'::jsonb)
	FROM mdm_devices d WHERE d.device_channel_id=$1`, fixture.DeviceChannel).Scan(&addedColumnsValid); err != nil || !addedColumnsValid {
		t.Fatalf("added canonical columns did not retain quarantine/defaults: %t err=%v", addedColumnsValid, err)
	}
	var custodyVersion int16
	var custodyCiphertext, custodyDigest []byte
	if err := pool.QueryRow(ctx, `SELECT custody_version, key_ciphertext, public_key_digest FROM mdm_push_custody WHERE custody_id = $1`, fixture.CustodyID).Scan(&custodyVersion, &custodyCiphertext, &custodyDigest); err != nil {
		t.Fatalf("read preserved push custody: %v", err)
	}
	if custodyVersion != 1 || !bytes.Equal(custodyCiphertext, []byte("migration-fingerprint-ciphertext")) || !bytes.Equal(custodyDigest, bytes.Repeat([]byte{0x03}, 32)) {
		t.Fatalf("push custody changed: version=%d ciphertext=%x digest=%x", custodyVersion, custodyCiphertext, custodyDigest)
	}
	var enrolmentCount, bindingCount, sessionCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolments WHERE (id = $1 AND normalised_id = $2) OR (id = $3 AND normalised_id = $4)`, fixture.DeviceEnrolmentID, fixture.DeviceChannel, fixture.UserEnrolmentID, fixture.DeviceChannel+":"+fixture.UserChannel).Scan(&enrolmentCount); err != nil || enrolmentCount != 2 {
		t.Fatalf("enrolment preservation count=%d err=%v", enrolmentCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_agent_device_correlations WHERE device_channel_id = $1 AND agent_device_id = $2 AND status = 'verified' AND confidence = 'verified'`, fixture.DeviceChannel, fixture.EndpointID).Scan(&bindingCount); err != nil || bindingCount != 1 {
		t.Fatalf("MDM endpoint binding preservation count=%d err=%v", bindingCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM device_sessions WHERE id = $1 AND device_id = $2 AND key_id = $3 AND status = 'active'`, fixture.SessionID, fixture.EndpointID, fixture.KeyID).Scan(&sessionCount); err != nil || sessionCount != 1 {
		t.Fatalf("endpoint session preservation count=%d err=%v", sessionCount, err)
	}
	var endpointID uuid.UUID
	var endpointName, endpointStatus string
	if err := pool.QueryRow(ctx, `SELECT id, name, status FROM managed_endpoints WHERE id = $1`, fixture.EndpointID).Scan(&endpointID, &endpointName, &endpointStatus); err != nil {
		t.Fatalf("read preserved endpoint: %v", err)
	}
	if endpointID != fixture.EndpointID || endpointName != fixture.EndpointName || endpointStatus != "active" {
		t.Fatalf("endpoint changed: id=%s name=%q status=%q", endpointID, endpointName, endpointStatus)
	}
}

// CatalogFingerprint returns the canonical PostgreSQL catalog shape of the
// public schema. It contains no table data.
func CatalogFingerprint(ctx context.Context, t *testing.T, harness *testdb.Harness) []byte {
	t.Helper()
	var canonical bytes.Buffer
	for index, query := range catalogQueries {
		rows, err := harness.MigrationPool().Query(ctx, query)
		if err != nil {
			t.Fatalf("read PostgreSQL catalog query %d: %v", index, err)
		}
		for rows.Next() {
			var definition string
			if err := rows.Scan(&definition); err != nil {
				rows.Close()
				t.Fatalf("scan PostgreSQL catalog row: %v", err)
			}
			canonical.WriteString(definition)
			canonical.WriteByte('\n')
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatalf("iterate PostgreSQL catalog query %d: %v", index, err)
		}
		rows.Close()
	}
	return canonical.Bytes()
}

var catalogQueries = []string{
	`SELECT jsonb_build_array('relation', n.nspname, c.relname, c.relkind, c.relpersistence, c.reloptions, c.relispartition, COALESCE(pg_get_partkeydef(c.oid), ''), COALESCE(pg_get_expr(c.relpartbound, c.oid, true), ''), c.relrowsecurity, c.relforcerowsecurity, c.relreplident, pg_get_userbyid(c.relowner), COALESCE(CASE WHEN c.relkind IN ('v', 'm') THEN pg_get_viewdef(c.oid, true) END, ''))::text
	 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') ORDER BY 1`,
	`SELECT jsonb_build_array('column', n.nspname, c.relname, a.attnum, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attidentity, a.attgenerated, COALESCE(pg_get_expr(d.adbin, d.adrelid, true), ''), COALESCE(coll.collname, 'default'))::text
	 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	 LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum LEFT JOIN pg_catalog.pg_collation coll ON coll.oid = a.attcollation AND a.attcollation <> 0
	 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') AND a.attnum > 0 AND NOT a.attisdropped ORDER BY 1`,
	`SELECT jsonb_build_array('constraint', n.nspname, c.relname, con.conname, con.contype, pg_get_constraintdef(con.oid, true), con.condeferrable, con.condeferred, con.convalidated)::text
	 FROM pg_catalog.pg_constraint con JOIN pg_catalog.pg_class c ON c.oid = con.conrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	 WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('index', n.nspname, table_class.relname, index_class.relname, pg_get_indexdef(i.indexrelid, 0, true), i.indisunique, i.indisprimary, i.indisvalid, i.indisready, i.indislive)::text
	 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class table_class ON table_class.oid = i.indrelid JOIN pg_catalog.pg_class index_class ON index_class.oid = i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid = table_class.relnamespace
	 WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('relation_acl', n.nspname, c.relname, CASE acl.grantor WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantor) END, CASE acl.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END, acl.privilege_type, acl.is_grantable)::text
	 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault(CASE WHEN c.relkind = 'S' THEN 'S'::"char" ELSE 'r'::"char" END, c.relowner))) acl
	 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') ORDER BY 1`,
	`SELECT jsonb_build_array('column_acl', n.nspname, c.relname, a.attname, CASE acl.grantor WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantor) END, CASE acl.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END, acl.privilege_type, acl.is_grantable)::text
	 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(a.attacl) acl
	 WHERE n.nspname = 'public' AND a.attnum > 0 AND NOT a.attisdropped ORDER BY 1`,
	`SELECT jsonb_build_array('schema_acl', n.nspname, CASE acl.grantor WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantor) END, CASE acl.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END, acl.privilege_type, acl.is_grantable)::text
	 FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n'::"char", n.nspowner))) acl WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('function', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid), p.prokind, p.provolatile, p.proparallel, p.prosecdef, pg_get_userbyid(p.proowner), pg_get_functiondef(p.oid))::text
	 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('function_acl', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid), CASE acl.grantor WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantor) END, CASE acl.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END, acl.privilege_type, acl.is_grantable)::text
	 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f'::"char", p.proowner))) acl WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('trigger', n.nspname, c.relname, t.tgname, pg_get_triggerdef(t.oid, true), t.tgenabled)::text
	 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND NOT t.tgisinternal ORDER BY 1`,
	`SELECT jsonb_build_array('enum', n.nspname, typ.typname, enum.enumlabel, enum.enumsortorder, pg_get_userbyid(typ.typowner))::text
	 FROM pg_catalog.pg_type typ JOIN pg_catalog.pg_namespace n ON n.oid = typ.typnamespace JOIN pg_catalog.pg_enum enum ON enum.enumtypid = typ.oid WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('domain', n.nspname, typ.typname, pg_catalog.format_type(typ.typbasetype, typ.typtypmod), typ.typnotnull, COALESCE(pg_get_expr(typ.typdefaultbin, 0, true), ''), pg_get_userbyid(typ.typowner))::text
	 FROM pg_catalog.pg_type typ JOIN pg_catalog.pg_namespace n ON n.oid = typ.typnamespace WHERE n.nspname = 'public' AND typ.typtype = 'd' ORDER BY 1`,
	`SELECT jsonb_build_array('domain_constraint', n.nspname, typ.typname, con.conname, pg_get_constraintdef(con.oid, true), con.convalidated)::text
	 FROM pg_catalog.pg_constraint con JOIN pg_catalog.pg_type typ ON typ.oid = con.contypid JOIN pg_catalog.pg_namespace n ON n.oid = typ.typnamespace WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('type_acl', n.nspname, typ.typname, CASE acl.grantor WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantor) END, CASE acl.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END, acl.privilege_type, acl.is_grantable)::text
	 FROM pg_catalog.pg_type typ JOIN pg_catalog.pg_namespace n ON n.oid = typ.typnamespace CROSS JOIN LATERAL aclexplode(COALESCE(typ.typacl, acldefault('T'::"char", typ.typowner))) acl WHERE n.nspname = 'public' AND typ.typtype IN ('d', 'e') ORDER BY 1`,
	`SELECT jsonb_build_array('sequence', n.nspname, c.relname, seq.seqstart, seq.seqincrement, seq.seqmax, seq.seqmin, seq.seqcache, seq.seqcycle)::text
	 FROM pg_catalog.pg_sequence seq JOIN pg_catalog.pg_class c ON c.oid = seq.seqrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('policy', n.nspname, c.relname, pol.polname, pol.polpermissive, pol.polcmd, ARRAY(SELECT CASE role_oid WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(role_oid) END FROM unnest(pol.polroles) role_oid ORDER BY CASE role_oid WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(role_oid) END), COALESCE(pg_get_expr(pol.polqual, pol.polrelid, true), ''), COALESCE(pg_get_expr(pol.polwithcheck, pol.polrelid, true), ''))::text
	 FROM pg_catalog.pg_policy pol JOIN pg_catalog.pg_class c ON c.oid = pol.polrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' ORDER BY 1`,
	`SELECT jsonb_build_array('default_acl', pg_get_userbyid(defaclrole), COALESCE(n.nspname, ''), defaclobjtype, CASE acl.grantor WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantor) END, CASE acl.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END, acl.privilege_type, acl.is_grantable)::text
	 FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace CROSS JOIN LATERAL aclexplode(d.defaclacl) acl WHERE d.defaclnamespace = 0 OR n.nspname = 'public' ORDER BY 1`,
}
