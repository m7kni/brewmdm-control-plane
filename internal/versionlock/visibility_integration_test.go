package versionlock

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	endpointpkg "github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDriftReadsCurrentInventory(t *testing.T) {
	source, err := schema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	pool := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("seed drift fixture: %v", err)
		}
	}
	actor, sessionID, brewfile := uuid.New(), uuid.New(), uuid.New()
	// The endpoint with optional drift rows sorts before the headless endpoint.
	endpoint := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	headless := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	token, csrf := sha256.Sum256([]byte("drift-fixture-token")), sha256.Sum256([]byte("drift-fixture-csrf"))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'general',$3,$4,now(),now(),'infinity','infinity')`, sessionID, actor, token[:], csrf[:])
	testdb.SignIn(ctx, t, pool, sessionID)
	exec(`INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at)
		VALUES($1,'Drift fixture','{}',$2,$3,now(),now())`, brewfile, bytes.Repeat([]byte{0xaa}, 32), actor)
	for _, id := range []uuid.UUID{endpoint, headless} {
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix)
			VALUES($1,$3,'test','active',$2,1,now(),'macos','/opt/homebrew')`, id, actor, "Drift fixture "+id.String())
	}
	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missing", "malformed", "ambiguous", "conflicting", "no-revision", "empty"} {
		manifest.Formulae = append(manifest.Formulae, Formula{Identity: "homebrew/core/" + name, Version: "1.0", Bottles: manifest.Formulae[0].Bottles})
	}
	service := NewService(pool)
	stored, err := service.Generate(ctx, GenerateInput{BrewfileID: brewfile.String(), ActorID: actor.String(), Manifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignAssignment(Assignment{
		SchemaID: AssignmentSchemaID, SchemaVersion: 1, Semantic: AdvisoryDesiredState, RequiredConsumerCapability: VisibilityCapabilityV1,
		EffectiveRevision: 1, ManifestDigest: stored.Digest, SnapshotID: manifest.Snapshot.ID, IssuedAt: manifest.CreatedAt,
	}, "drift-fixture", key)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{endpoint, headless} {
		if err := service.Assign(ctx, id.String(), signed); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO policy_device_heads(device_id,highest_effective_revision) VALUES($1,1)`, id)
	}

	// Unchanged reports advance the head but leave the package projection on the history observation.
	head, history, orphan := uuid.New(), uuid.New(), uuid.New()
	collected := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC) // Predates the assignment; this is not a receipt.
	baseline := collected.Add(-time.Hour)
	for _, id := range []uuid.UUID{endpoint, headless} {
		exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
			VALUES($1,'\xaa','gzip',1,now())`, id)
	}
	for _, obs := range []struct {
		device, id uuid.UUID
		at         time.Time
		outcome    string
	}{
		{endpoint, history, baseline, "baseline"}, {endpoint, head, collected, "advanced-unchanged"}, {headless, orphan, collected, "baseline"},
	} {
		exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,
			agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
			VALUES($1,$2,$3,now(),$3,now(),'1','1','fixture','\xaa',true,$4)`, obs.device, obs.id, obs.at, obs.outcome)
	}
	exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
		VALUES($1,$2,$3,$4,'fixture','[]',now())`, endpoint, head, history, collected)
	for _, row := range []struct{ kind, tap, name, facts string }{
		{"formula", "homebrew/core", "curl", `{"installed":[{"version":"8.8.0_1"}]}`},
		{"formula", "homebrew/core", "sqlite", `{"installed":[{"version":"3.46.0_2"}]}`},
		{"formula", "homebrew/core", "no-revision", `{"installed":[{"version":"1.0"}]}`},
		{"formula", "homebrew/core", "conflicting", `{"installed":[{"version":"1.0"},{"version":"2.0"}]}`},
		{"formula", "homebrew/core", "malformed", `{"installed":[{"version":"1.0"},{"version":"1.0_1_2"}]}`},
		{"formula", "homebrew/core", "empty", `{"installed":[],"currentVersion":"1.0"}`},
		{"formula", "homebrew/core", "ambiguous", `{"installed":[{"version":"1.0"}]}`},
		{"formula", "", "ambiguous", `{"installed":[{"version":"1.0"}]}`},
		{"formula", "homebrew/core", "unexpected", `{"installed":[{"version":"2026-03-19"}]}`},
		{"formula", "other/tap", "missing", `{"installed":[{"version":"1.0"}]}`},
		{"formula", "other/tap", "curl", `{"installed":[{"version":"9.0"}]}`},
		{"cask", "homebrew/cask", "missing", `{"installedVersion":"1.0"}`},
	} {
		exec(`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
			VALUES($1,$2,$3,$4,$5,$6,$7)`, endpoint, row.kind, row.tap, row.name, history, baseline, row.facts)
	}
	exec(`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		VALUES($1,'formula','homebrew/core','orphan',$2,$3,'{"installed":[{"version":"1.0"}]}')`, headless, orphan, collected)

	visibility := NewVisibilityService(pool, 50)
	session := auth.Session{ID: sessionID.String(), UserID: actor.String(), Scope: auth.GeneralSession}
	items, err := visibility.Drift(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]DriftStatus{
		"curl": DriftExact, "sqlite": DriftDifferent, "missing": DriftMissing, "unexpected": DriftUnexpected,
		"ambiguous": DriftUnproven, "malformed": DriftUnproven, "no-revision": DriftExact, "conflicting": DriftDifferent, "empty": DriftUnproven,
	}
	if len(items) != len(expected)+len(manifest.Formulae) {
		t.Errorf("got %d drift rows, want %d", len(items), len(expected)+len(manifest.Formulae))
	}
	seen := map[[2]string]bool{}
	for _, item := range items {
		key := [2]string{item.EndpointID, item.Identity}
		if seen[key] {
			t.Errorf("duplicate drift row: %v", key)
		}
		seen[key] = true
		switch item.EndpointID {
		case endpoint.String():
			if want := expected[strings.TrimPrefix(item.Identity, "homebrew/core/")]; item.Status != want {
				t.Errorf("%s drift=%s, want %s", item.Identity, item.Status, want)
			}
			assertDriftObservation(t, item, head.String(), collected)
		case headless.String():
			if item.Status != DriftUnproven || item.Identity == "homebrew/core/orphan" {
				t.Errorf("headless endpoint reported evidence: %+v", item)
			}
			assertDriftObservation(t, item, "", time.Time{})
		default:
			t.Errorf("unexpected endpoint: %v", item.EndpointID)
		}
	}

	t.Run("assigned rows survive overflow across endpoints", func(t *testing.T) {
		exec(`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
			SELECT $1,'formula','homebrew/core','aa-' || lpad(n::text, 2, '0'),$2,$3,
				CASE WHEN n=1 THEN '{"installed":[]}'::jsonb ELSE '{"installed":[{"version":"1.0"}]}'::jsonb END
			FROM generate_series(1, 52) AS n`, endpoint, history, baseline)
		t.Cleanup(func() {
			exec(`DELETE FROM device_homebrew_inventory_current_packages WHERE device_id=$1 AND token LIKE 'aa-%'`, endpoint)
		})
		limited, err := visibility.Drift(ctx, session)
		if err != nil || len(limited) != 50 {
			t.Fatalf("overflow: %d rows, %v", len(limited), err)
		}
		assigned := map[[2]string]DriftStatus{}
		for _, formula := range manifest.Formulae {
			assigned[[2]string{endpoint.String(), formula.Identity}] = expected[strings.TrimPrefix(formula.Identity, "homebrew/core/")]
			assigned[[2]string{headless.String(), formula.Identity}] = DriftUnproven
		}
		prefix := len(assigned)
		for _, item := range limited[:prefix] {
			key := [2]string{item.EndpointID, item.Identity}
			if want, ok := assigned[key]; !ok || item.Status != want {
				continue
			}
			delete(assigned, key)
		}
		if len(assigned) != 0 {
			t.Errorf("assigned verdicts absent from priority prefix: %v", assigned)
		}
		if item := limited[prefix]; item.Identity != "homebrew/core/aa-01" || item.Status != DriftUnproven {
			t.Errorf("first optional row after assigned verdicts = %+v, want aa-01 unproven", item)
		}
		if item := limited[49]; item.Identity != "homebrew/core/aa-34" || item.Status != DriftUnexpected {
			t.Errorf("last row within cap = %+v, want aa-34 unexpected", item)
		}
	})

	// A core package not backed by the head's history observation makes
	// the projection incomplete, not a missing package or an exact match.
	exec(`UPDATE device_homebrew_inventory_current_packages SET observation_id=$1 WHERE device_id=$2 AND token='sqlite'`, head, endpoint)
	items, err = visibility.Drift(ctx, session)
	if err != nil || len(items) != 2*len(manifest.Formulae) {
		t.Fatalf("mismatched projection: %d rows, %v", len(items), err)
	}
	for _, item := range items {
		if item.Status != DriftUnproven {
			t.Errorf("mismatched projection reported %s for %s", item.Status, item.Identity)
		}
		if item.EndpointID == endpoint.String() {
			assertDriftObservation(t, item, head.String(), collected)
		}
	}

	t.Run("reads straddle an assignment replacement", func(t *testing.T) {
		exec(`UPDATE device_homebrew_inventory_current_packages SET observation_id=$1 WHERE device_id=$2 AND token='sqlite'`, history, endpoint)
		before, err := visibility.Drift(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		replacement := manifest
		replacement.ManifestID = uuid.NewString()
		replacement.Snapshot.ID = "snapshot-drift-replacement"
		replacement.Formulae = append([]Formula(nil), manifest.Formulae...)
		for i := range replacement.Formulae {
			if replacement.Formulae[i].Identity == "homebrew/core/curl" {
				replacement.Formulae[i].Version = "9.0"
			}
		}
		newManifest, err := service.Generate(ctx, GenerateInput{BrewfileID: brewfile.String(), ActorID: actor.String(), Manifest: replacement})
		if err != nil {
			t.Fatal(err)
		}
		next := signed.Assignment
		next.EffectiveRevision, next.ManifestDigest, next.SnapshotID = 2, newManifest.Digest, replacement.Snapshot.ID
		newAssignment, err := SignAssignment(next, "drift-fixture", key)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Assign(ctx, endpoint.String(), newAssignment); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE policy_device_heads SET highest_effective_revision=2 WHERE device_id=$1`, endpoint)
		if err := service.RecordReceipt(ctx, endpoint.String(), Receipt{
			SchemaID: ReceiptSchemaID, SchemaVersion: 1, ReceiptID: uuid.NewString(), EffectiveRevision: 2,
			ManifestDigest: newManifest.Digest, Outcome: "applied", OccurredAt: replacement.CreatedAt,
		}); err != nil {
			t.Fatal(err)
		}
		assignments, err := visibility.Assignments(ctx, session)
		if err != nil || len(assignments) != 2 {
			t.Fatalf("current assignments: %+v, %v", assignments, err)
		}
		if got := assignments[0]; got.EndpointID != endpoint.String() || got.ManifestDigest != newManifest.Digest || got.EffectiveRevision != 2 || got.AppliedReceiptAt != nil {
			t.Fatalf("separate assignments read did not see revision 2, or promoted an unsigned receipt: %+v", got)
		}
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public, err := private.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		fingerprint := sha256.Sum256(public)
		var instance uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
			t.Fatal(err)
		}
		keyID, challenge := uuid.New(), uuid.New()
		deviceToken := sha256.Sum256([]byte("version lock visibility device token"))
		exec(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',now())`, keyID, endpoint, public)
		exec(`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at) VALUES($1,$2,$3,$4,$4,'device-session','consumed',now(),now()+interval '1 hour')`, challenge, endpoint, keyID, deviceToken[:])
		exec(`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',now(),now(),now()+interval '1 hour',now()+interval '2 hours')`, uuid.New(), endpoint, keyID, challenge, deviceToken[:])
		value, _ := signedReceipt(t, signedReceiptSeedValue{instance: instance, endpoint: endpoint, key: keyID, private: private, fingerprint: fingerprint[:]}, uuid.New())
		value.EffectiveRevision, value.ManifestDigest = 2, newManifest.Digest
		if _, err := service.AcceptApplicationReceipt(ctx, endpointpkg.SessionTokenDigest(deviceToken[:]), signedReceiptRaw(t, private, value)); err != nil {
			t.Fatal(err)
		}
		assignments, err = visibility.Assignments(ctx, session)
		receiptTime, _ := time.Parse(time.RFC3339Nano, value.OccurredAt)
		if err != nil || len(assignments) != 2 || assignments[0].AppliedReceiptAt == nil || !assignments[0].AppliedReceiptAt.Equal(receiptTime) {
			t.Fatalf("signed applied receipt not read: %+v, %v", assignments, err)
		}
		after, err := visibility.Drift(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		for _, snapshot := range []struct {
			items    []DriftVisibility
			digest   string
			revision uint64
			status   DriftStatus
		}{{before, stored.Digest, 1, DriftExact}, {after, newManifest.Digest, 2, DriftDifferent}} {
			found := false
			for _, item := range snapshot.items {
				if item.EndpointID == headless.String() {
					assertDriftComparator(t, item, stored.Digest, 1)
					continue
				}
				assertDriftComparator(t, item, snapshot.digest, snapshot.revision)
				if item.Identity == "homebrew/core/curl" {
					found = true
					if item.Status != snapshot.status {
						t.Errorf("revision %d curl drift=%s, want %s", snapshot.revision, item.Status, snapshot.status)
					}
					assertDriftObservation(t, item, head.String(), collected)
				}
			}
			if !found {
				t.Errorf("revision %d missing curl drift", snapshot.revision)
			}
		}
		// A successor without a lock must not present the older desired state
		// as current, even though the older assignment and receipt still exist.
		exec(`UPDATE policy_device_heads SET highest_effective_revision=3 WHERE device_id=$1`, endpoint)
		cleared, err := visibility.Assignments(ctx, session)
		if err != nil || len(cleared) != 1 || cleared[0].EndpointID != headless.String() {
			t.Fatalf("obsolete assignment still visible: %+v, %v", cleared, err)
		}
		drift, err := visibility.Drift(ctx, session)
		if err != nil || len(drift) != len(manifest.Formulae) {
			t.Fatalf("obsolete assignment still used for drift: %+v, %v", drift, err)
		}
		for _, row := range drift {
			if row.EndpointID != headless.String() {
				t.Errorf("obsolete drift row: %+v", row)
			}
		}
	})
}

func assertDriftComparator(t *testing.T, item DriftVisibility, digest string, revision uint64) {
	t.Helper()
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		ManifestDigest    string `json:"manifestDigest"`
		EffectiveRevision uint64 `json:"effectiveRevision"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.ManifestDigest != digest || wire.EffectiveRevision != revision {
		t.Errorf("%s compared manifest %q at revision %d, want %q at revision %d", item.Identity, wire.ManifestDigest, wire.EffectiveRevision, digest, revision)
	}
}

func assertDriftObservation(t *testing.T, item DriftVisibility, id string, collected time.Time) {
	t.Helper()
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"observationId": "null", "collectedAt": "null", "observedAt": "null"}
	if id != "" {
		want["observationId"] = `"` + id + `"`
		want["collectedAt"] = `"` + collected.Format(time.RFC3339) + `"`
		want["observedAt"] = want["collectedAt"]
	}
	for name, value := range want {
		if string(fields[name]) != value {
			t.Errorf("%s %s=%s, want %s", item.Identity, name, fields[name], value)
		}
	}
}
