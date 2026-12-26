package devicefacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestReportPersistsReplayAndAdvancesCurrentFacts(t *testing.T) {
	ctx := context.Background()
	harness := startSchema(t)
	token, deviceID := seedAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	first := factBytes(t, time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC), "24.6.0")

	committed, err := service.Report(ctx, endpoint.SessionTokenDigest(token), first)
	if err != nil || committed.Status != "committed" || !committed.BecameCurrent {
		t.Fatalf("first Report() = %#v, %v", committed, err)
	}
	replayed, err := service.Report(ctx, endpoint.SessionTokenDigest(token), first)
	if err != nil || replayed.Status != "replayed" || replayed.ObservationID != committed.ObservationID {
		t.Fatalf("replayed Report() = %#v, %v", replayed, err)
	}
	second := factBytes(t, time.Date(2026, 8, 11, 12, 1, 0, 0, time.UTC), "25.0.0")
	advanced, err := service.Report(ctx, endpoint.SessionTokenDigest(token), second)
	if err != nil || advanced.Status != "committed" || !advanced.BecameCurrent {
		t.Fatalf("advanced Report() = %#v, %v", advanced, err)
	}
	current, err := service.currentForDevice(ctx, deviceID.String())
	common, _ := current.Facts.Common()
	if err != nil || common.OperatingSystem.Version != "25.0.0" || current.ObservationID != advanced.ObservationID {
		t.Fatalf("currentForDevice() = %#v, %v", current, err)
	}
	var observations, heads int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_fact_observations), (SELECT count(*) FROM device_fact_heads)`).Scan(&observations, &heads); err != nil {
		t.Fatal(err)
	}
	if observations != 2 || heads != 1 {
		t.Fatalf("observations=%d heads=%d", observations, heads)
	}
}

func TestConcurrentReportsResolveReplayAndTimestampConflict(t *testing.T) {
	ctx := context.Background()
	harness := startSchema(t)
	firstToken, deviceID := seedAuthority(ctx, t, harness)
	secondToken := seedAdditionalSession(ctx, t, harness, deviceID, bytes.Repeat([]byte{0x43}, 32))
	service := NewService(harness.ApplicationPool())
	collectedAt := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)

	t.Run("identical content becomes one commit and one replay", func(t *testing.T) {
		raw := factBytes(t, collectedAt, "24.6.0")
		results, errs := reportConcurrently(ctx, service, []endpoint.SessionTokenDigest{firstToken, secondToken}, [][]byte{raw, raw})
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("Report() errors = %v", errs)
		}
		statuses := map[string]int{results[0].Status: 1}
		statuses[results[1].Status]++
		if statuses["committed"] != 1 || statuses["replayed"] != 1 || results[0].ObservationID != results[1].ObservationID {
			t.Fatalf("results = %#v", results)
		}
	})

	t.Run("different content at one timestamp conflicts", func(t *testing.T) {
		later := collectedAt.Add(time.Minute)
		results, errs := reportConcurrently(ctx, service, []endpoint.SessionTokenDigest{firstToken, secondToken}, [][]byte{factBytes(t, later, "25.0.0"), factBytes(t, later, "25.1.0")})
		committed, conflicts := 0, 0
		for index := range results {
			if errs[index] == nil && results[index].Status == "committed" {
				committed++
			}
			if errors.Is(errs[index], ErrConflict) {
				conflicts++
			}
		}
		if committed != 1 || conflicts != 1 {
			t.Fatalf("results = %#v, errors = %v", results, errs)
		}
	})
}

type factsHeadSnapshot struct {
	observationID           uuid.UUID
	collectedAt, acceptedAt time.Time
}

type factsObservationSnapshot struct {
	id                      uuid.UUID
	collectedAt, acceptedAt time.Time
	digest                  []byte
}

func TestReportRefusesCollectedAtBeyondFutureSkewBound(t *testing.T) {
	ctx := context.Background()
	harness := startSchema(t)
	token, deviceID := seedAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	clock := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return clock }
	bound := time.Duration(protocol.DeviceFactsV1MaximumFutureSkewSeconds) * time.Second
	db := harness.ApplicationPool()
	head := func() factsHeadSnapshot {
		t.Helper()
		var snapshot factsHeadSnapshot
		if err := db.QueryRow(ctx, `SELECT observation_id, collected_at, accepted_at FROM device_fact_heads WHERE device_id = $1`, deviceID).Scan(&snapshot.observationID, &snapshot.collectedAt, &snapshot.acceptedAt); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	observations := func() []factsObservationSnapshot {
		t.Helper()
		rows, err := db.Query(ctx, `SELECT id, collected_at, accepted_at, content_digest FROM device_fact_observations WHERE device_id = $1 ORDER BY collected_at`, deviceID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var snapshots []factsObservationSnapshot
		for rows.Next() {
			var snapshot factsObservationSnapshot
			if err := rows.Scan(&snapshot.id, &snapshot.collectedAt, &snapshot.acceptedAt, &snapshot.digest); err != nil {
				t.Fatal(err)
			}
			snapshots = append(snapshots, snapshot)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return snapshots
	}

	legitimate, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factBytes(t, clock, "24.6.0"))
	if err != nil || legitimate.Status != "committed" || !legitimate.BecameCurrent {
		t.Fatalf("legitimate Report() = %#v, %v", legitimate, err)
	}
	headBefore, observationsBefore := head(), observations()

	refused, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factBytes(t, clock.Add(bound+time.Second), "99.0.0"))
	if !errors.Is(err, ErrCollectedAtInFuture) || refused != (ReportResult{}) {
		t.Fatalf("Report(+bound+1s) = %#v, %v; want ErrCollectedAtInFuture", refused, err)
	}
	if got := head(); got != headBefore {
		t.Fatalf("head after refusal = %#v, want %#v", got, headBefore)
	}
	observationsAfter := observations()
	if len(observationsAfter) != len(observationsBefore) || observationsAfter[0].id != observationsBefore[0].id || !observationsAfter[0].collectedAt.Equal(observationsBefore[0].collectedAt) || !observationsAfter[0].acceptedAt.Equal(observationsBefore[0].acceptedAt) || !bytes.Equal(observationsAfter[0].digest, observationsBefore[0].digest) {
		t.Fatalf("observations after refusal = %#v, want %#v", observationsAfter, observationsBefore)
	}
	current, err := service.currentForDevice(ctx, deviceID.String())
	common, _ := current.Facts.Common()
	if err != nil || current.ObservationID != legitimate.ObservationID || common.OperatingSystem.Version != "24.6.0" {
		t.Fatalf("currentForDevice() after refusal = %#v, %v", current, err)
	}

	// The refused report left nothing behind, so the next legitimate report
	// still advances the head.
	clock = clock.Add(time.Minute)
	later, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factBytes(t, clock, "25.0.0"))
	if err != nil || later.Status != "committed" || !later.BecameCurrent {
		t.Fatalf("later legitimate Report() = %#v, %v", later, err)
	}

	near, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factBytes(t, clock.Add(bound-time.Second), "25.1.0"))
	if err != nil || near.Status != "committed" || !near.BecameCurrent || !near.CollectedAt.Equal(clock.Add(bound-time.Second)) {
		t.Fatalf("Report(+bound-1s) = %#v, %v; want committed and current", near, err)
	}
	exact, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factBytes(t, clock.Add(bound), "25.2.0"))
	if err != nil || exact.Status != "committed" || !exact.BecameCurrent || !exact.CollectedAt.Equal(clock.Add(bound)) {
		t.Fatalf("Report(+bound exactly) = %#v, %v; want committed and current", exact, err)
	}
	if got := len(observations()); got != 4 {
		t.Fatalf("observations = %d, want 4", got)
	}
}

func reportConcurrently(ctx context.Context, service *Service, tokens []endpoint.SessionTokenDigest, payloads [][]byte) ([]ReportResult, []error) {
	results := make([]ReportResult, len(tokens))
	errs := make([]error, len(tokens))
	ready := make(chan struct{})
	var wait sync.WaitGroup
	wait.Add(len(tokens))
	for index := range tokens {
		go func(index int) {
			defer wait.Done()
			<-ready
			results[index], errs[index] = service.Report(ctx, tokens[index], payloads[index])
		}(index)
	}
	close(ready)
	wait.Wait()
	return results, errs
}

func factBytes(t *testing.T, collectedAt time.Time, version string) []byte {
	t.Helper()
	architecture := "arm64"
	model, serial := "Mac15,6", "SERIAL"
	facts := protocol.DeviceFactsV1{
		HashRevision:    "brewmdm.device-facts/v1",
		CollectedAt:     collectedAt.Format(time.RFC3339),
		OperatingSystem: protocol.DeviceOperatingSystemV1{Name: "macOS", Version: version, Build: "24G90"},
		Hardware:        protocol.DeviceHardwareV1{Architecture: architecture, ModelIdentifier: &model, SerialNumber: &serial},
		Runtime:         protocol.DeviceRuntimeV1{},
		Security:        protocol.DeviceSecurityV1{},
	}
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func startSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness) ([]byte, uuid.UUID) {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	token := bytes.Repeat([]byte{0x42}, 32)
	db := harness.ApplicationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'facts endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("facts-public-key")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`, challengeID, deviceID, keyID, []byte("facts-challenge"), []byte("facts-body")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, deviceID, keyID, challengeID, token); err != nil {
		t.Fatal(err)
	}
	return token, deviceID
}

func seedAdditionalSession(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID uuid.UUID, token []byte) endpoint.SessionTokenDigest {
	t.Helper()
	var keyID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM device_keys WHERE device_id = $1 AND status = 'active'`, deviceID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	challengeID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`, challengeID, deviceID, keyID, []byte("facts-second-challenge"), []byte("facts-second-body")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, deviceID, keyID, challengeID, token); err != nil {
		t.Fatal(err)
	}
	return endpoint.SessionTokenDigest(token)
}

// The stored reading is the macOS device-facts vocabulary. An owner read of a
// Linux endpoint reports it as not found rather than rendering it as Linux
// facts; a Mac's read is unchanged.
func TestCurrentWithholdsAMacOSShapedReadingFromALinuxEndpoint(t *testing.T) {
	ctx := context.Background()
	harness := startSchema(t)
	token, deviceID := seedAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	if _, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factBytes(t, time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC), "24.6.0")); err != nil {
		t.Fatal(err)
	}
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, digest[:], append([]byte("csrf"), digest[:28]...)); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	session := auth.Session{ID: sessionID, UserID: userID, Scope: authz.SessionScope("general")}
	if _, err := service.Current(ctx, session, deviceID.String()); err != nil {
		t.Fatalf("macOS Current() error = %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Current(ctx, session, deviceID.String()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Linux Current() error = %v, want ErrNotFound", err)
	}
}
